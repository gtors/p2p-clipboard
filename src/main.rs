mod clipboard;
mod network;

use crate::clipboard::{
    apply_to_clipboard, content_hash, try_read_clipboard, ClipboardContent, ContentHash,
};
use clap::Parser;
use clipboard_master::{CallbackResult, ClipboardHandler, Master};
use env_logger::Env;
use log::{debug, error};
use std::io;
use tokio::sync::{mpsc, oneshot};

struct Handler {
    sender: mpsc::Sender<ClipboardContent>,
    last_hash: Option<ContentHash>,
}

impl ClipboardHandler for Handler {
    fn on_clipboard_change(&mut self) -> CallbackResult {
        let Some(content) = try_read_clipboard() else {
            return CallbackResult::Next;
        };
        let hash = content_hash(&content);
        if self.last_hash.as_ref() == Some(&hash) {
            debug!("Clipboard content unchanged, skipping publish");
            return CallbackResult::Next;
        }
        self.last_hash = Some(hash);
        if let Err(err) = self.sender.try_send(content) {
            error!("Failed to forward clipboard change to network: {err}");
        }
        CallbackResult::Next
    }

    fn on_clipboard_error(&mut self, error: io::Error) -> CallbackResult {
        error!("Clipboard monitor error: {}", error);
        CallbackResult::Next
    }

    fn sleep_interval(&self) -> core::time::Duration {
        core::time::Duration::from_millis(1000)
    }
}

#[derive(Parser, Debug)]
#[command(version = env!("CARGO_PKG_VERSION"), author = env!("CARGO_PKG_AUTHORS"), about = env!("CARGO_PKG_DESCRIPTION"))]
struct Args {
    /// The remote peer to connect to on boot up.
    #[arg(short, long, num_args = 2, value_names = ["IP:PORT", "PEER_ID"])]
    connect: Option<Vec<String>>,
    /// Path to custom private key. The key should be an ED25519 private key in PEM format.
    #[arg(short, long, value_name = "PATH")]
    key: Option<String>,
    /// Local address to listen on.
    #[arg(short, long, value_name = "IP:PORT")]
    listen: Option<String>,
    /// Pre-shared key. Only nodes with same key can connect to each other.
    #[arg(short, long)]
    psk: Option<String>,
    /// If set, no mDNS broadcasts will be made.
    #[arg(short, long)]
    no_mdns: bool,
}

fn create_clipboard_monitor(sender: mpsc::Sender<ClipboardContent>) -> Master<Handler> {
    let handler = Handler {
        sender,
        last_hash: None,
    };
    let master = Master::new(handler);
    return master.unwrap();
}

async fn channel_proxy(
    mut rx: mpsc::Receiver<ClipboardContent>,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
             Some(content) = rx.recv() => {
                apply_to_clipboard(&content);
                match &content {
                    ClipboardContent::Text(text) => {
                        debug!("Proxy received text ({} bytes)", text.len());
                    }
                    ClipboardContent::Image(img) => {
                        debug!("Proxy received image ({}x{}, {} PNG bytes)", img.width, img.height, img.png.len());
                    }
                }
            },
            _ = &mut shutdown => {
                debug!("Proxy shutdown received");
                return;
            },
        }
    }
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(Env::default().default_filter_or("info"))
        .target(env_logger::Target::Stdout)
        .init();
    let Args {
        connect,
        key,
        listen,
        psk,
        no_mdns,
    } = Args::parse();
    loop {
        let (from_clipboard_tx, from_clipboard_rx) = mpsc::channel::<ClipboardContent>(32);
        let (to_clipboard_tx, to_clipboard_rx) = mpsc::channel::<ClipboardContent>(32);
        let (shutdown_proxy_tx, shutdown_proxy_rx) = oneshot::channel::<()>();
        let (shutdown_channel_tx, shutdown_channel_rx) = oneshot::channel();
        let _ = tokio::spawn(channel_proxy(to_clipboard_rx, shutdown_proxy_rx));
        std::thread::spawn(move || {
            let mut monitor = create_clipboard_monitor(from_clipboard_tx);
            let shutdown = monitor.shutdown_channel();
            let _ = shutdown_channel_tx.send(shutdown);
            monitor.run()
        });
        let result = network::start_network(
            from_clipboard_rx,
            to_clipboard_tx,
            connect.clone(),
            key.clone(),
            listen.clone(),
            psk.clone(),
            no_mdns,
        )
        .await;
        if let Err(error_in_network) = result {
            error!("Fatal Error: {}", error_in_network);
            std::process::exit(1);
        }
        shutdown_channel_rx.await.unwrap().signal();
        let _ = shutdown_proxy_tx.send(());
    }
}
