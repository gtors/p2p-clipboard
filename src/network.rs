use crate::clipboard::{
    announce_from_content, content_hash, deserialize_announce, serialize_announce, Announce,
    ClipboardContent, ContentHash, ImagePayload, IMAGE_PROTOCOL,
};
use async_trait::async_trait;
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use futures::prelude::*;
use futures::{AsyncReadExt, AsyncWriteExt};
use hex_literal::hex;
use libp2p::gossipsub::{Behaviour, PublishError};
use libp2p::kad::QueryResult;
use libp2p::request_response::{
    Behaviour as RequestResponseBehaviour, Codec as RequestResponseCodec,
    Event as RequestResponseEvent, Message as RequestResponseMessage, ProtocolSupport,
};
use libp2p::swarm::ConnectionError;
use libp2p::{
    gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId, ValidationMode},
    identify,
    identity::{Keypair, PublicKey},
    kad::{self, store::MemoryStore},
    multiaddr::Protocol,
    swarm::{self, NetworkBehaviour, StreamProtocol, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, Swarm,
};
use libp2p_mdns as mdns;
use libp2p_tls as tls;
use log::{debug, error, info, warn};
use machine_uid;
use std::collections::{hash_map::DefaultHasher, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io;
use std::sync::{Arc, Mutex};
use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, SystemTime},
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{mpsc, oneshot};

#[derive(NetworkBehaviour)]
struct P2pClipboardBehaviour {
    gossipsub: Behaviour<CompressionTransform>,
    kademlia: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    mdns: mdns::tokio::Behaviour,
    request_response: RequestResponseBehaviour<ImageCodec>,
}

#[derive(Clone, Eq, Hash, PartialEq, Debug)]
struct PeerEndpointCache {
    peer_id: PeerId,
    address: Multiaddr,
}

#[derive(Clone, Eq, Hash, PartialEq, Debug)]
struct ConnectionRetryTask {
    target: PeerEndpointCache,
    retry_count: usize,
}

#[derive(Default, Clone)]
struct CompressionTransform;

#[derive(Debug, Clone, Default)]
struct ImageCodec;

// Not used directly, we will derive new keys using machine ID from this key.
// We have to do this to have a stable Peer ID when no key is specified by the user.
const ID_SEED: [u8; 118] = hex!("2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a4d43344341514177425159444b3256774243494549444c3968565958485271304f48386f774a72363169416a45385a52614263363254373761723564397339670a2d2d2d2d2d454e442050524956415445204b45592d2d2d2d2d");

type ImageStore = Arc<Mutex<HashMap<ContentHash, Vec<u8>>>>;

#[async_trait]
impl RequestResponseCodec for ImageCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut len_bytes = [0u8; 4];
        io.read_exact(&mut len_bytes).await?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        let mut buf = vec![0u8; len];
        io.read_exact(&mut buf).await?;
        Ok(buf)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut len_bytes = [0u8; 4];
        io.read_exact(&mut len_bytes).await?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        let mut buf = vec![0u8; len];
        io.read_exact(&mut buf).await?;
        Ok(buf)
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        let len = (req.len() as u32).to_le_bytes();
        io.write_all(&len).await?;
        io.write_all(&req).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        let len = (res.len() as u32).to_le_bytes();
        io.write_all(&len).await?;
        io.write_all(&res).await?;
        io.close().await?;
        Ok(())
    }
}

impl gossipsub::DataTransform for CompressionTransform {
    fn inbound_transform(
        &self,
        raw_message: gossipsub::RawMessage,
    ) -> Result<gossipsub::Message, std::io::Error> {
        let buf: Vec<u8> = zstd::decode_all(&*raw_message.data)?;
        Ok(gossipsub::Message {
            source: raw_message.source,
            data: buf,
            sequence_number: raw_message.sequence_number,
            topic: raw_message.topic,
        })
    }

    fn outbound_transform(
        &self,
        _topic: &gossipsub::TopicHash,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, std::io::Error> {
        let compressed_bytes = zstd::encode_all(&*data, 0)?;
        debug!("Compressed size {}", compressed_bytes.len());
        Ok(compressed_bytes)
    }
}

async fn retry_waiting_thread(
    mut rx: UnboundedReceiver<ConnectionRetryTask>,
    callback: UnboundedSender<PeerEndpointCache>,
    mut shutdown: oneshot::Receiver<()>,
) {
    async fn delayed_callback(
        callback: UnboundedSender<PeerEndpointCache>,
        delay: Duration,
        task: PeerEndpointCache,
    ) {
        tokio::time::sleep(delay).await;
        let _ = callback.send(task);
    }
    loop {
        tokio::select! {
            Some(task) = rx.recv() => {
                let seconds = task.retry_count.checked_pow(2).unwrap_or(0) + 1;
                let payload = task.target;
                tokio::spawn(delayed_callback(callback.clone(), Duration::from_secs(seconds as u64), payload));
            },
            _ = &mut shutdown => {
                debug!("Connection retry waiting thread shutdown received");
                return;
            },
        }
    }
}

pub async fn start_network(
    rx: mpsc::Receiver<ClipboardContent>,
    tx: mpsc::Sender<ClipboardContent>,
    connect_arg: Option<Vec<String>>,
    key_arg: Option<String>,
    listen_arg: Option<String>,
    psk: Option<String>,
    disable_mdns: bool,
) -> Result<(), Box<dyn Error>> {
    let id_keys = match key_arg {
        Some(arg) => {
            let pem = std::fs::read_to_string(arg)?;
            let mut verifying_key_bytes = SigningKey::from_pkcs8_pem(&pem)?.to_bytes();
            Keypair::ed25519_from_bytes(&mut verifying_key_bytes)?
        }
        None => {
            let id: String = machine_uid::get()?;
            let mut key_bytes =
                SigningKey::from_pkcs8_pem(std::str::from_utf8(&ID_SEED)?)?.to_bytes();
            let key = Keypair::ed25519_from_bytes(&mut key_bytes)?;
            let mut new_key = key
                .derive_secret(id.as_ref())
                .expect("can derive secret for ed25519");
            Keypair::ed25519_from_bytes(&mut new_key)?
        }
    };
    let peer_id = PeerId::from(id_keys.public());
    info!("Local peer id: {}", peer_id.to_base58());

    // Create a Gossipsub topic
    let gossipsub_topic = IdentTopic::new("p2p_clipboard");

    // get optional boot address and peerId
    let (boot_addr, boot_peer_id) = match connect_arg {
        Some(arg) => {
            if arg.len() == 2 {
                let peer_id = arg[1].clone().parse::<PeerId>();
                let addr_input = arg[0].clone();
                let sock_addr = parse_ipv4_with_port(Some(addr_input));
                let multiaddr = match sock_addr {
                    Ok((ip, port)) => Ok(format!("/ip4/{}/tcp/{}", ip, port)
                        .parse::<Multiaddr>()
                        .unwrap()),
                    Err(_) => Err(()),
                }
                .unwrap_or_else(|_| {
                    error!("Connect address is not a valid socket address");
                    std::process::exit(1);
                });
                (Some(multiaddr), peer_id.ok())
            } else {
                (None, None)
            }
        }
        None => (None, None),
    };

    let image_store: ImageStore = Arc::new(Mutex::new(HashMap::new()));

    // Create a Swarm to manage peers and events.
    let mut swarm: Swarm<P2pClipboardBehaviour> = {
        let mut chat_behaviour = P2pClipboardBehaviour {
            gossipsub: create_gossipsub_behavior(id_keys.clone()),
            kademlia: create_kademlia_behavior(peer_id),
            identify: create_identify_behavior(id_keys.public()),
            mdns: create_mdns_behavior(peer_id, psk.clone(), disable_mdns),
            request_response: create_request_response_behavior(),
        };

        // subscribes to our topic
        chat_behaviour
            .gossipsub
            .subscribe(&gossipsub_topic)
            .unwrap();

        libp2p::SwarmBuilder::with_existing_identity(id_keys)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                tls::Config::new_with_psk(psk),
                yamux::Config::default,
            )?
            .with_behaviour(|_key| chat_behaviour)?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build()
    };

    swarm
        .behaviour_mut()
        .kademlia
        .set_mode(Some(kad::Mode::Server));

    let multiaddr = match listen_arg {
        Some(socket_addr_string) => {
            if let Ok((ip, port)) = parse_ipv4_with_port(Some(socket_addr_string)) {
                Ok(format!("/ip4/{}/tcp/{}", ip, port))
            } else {
                Err(())
            }
        }
        None => Ok("/ip4/0.0.0.0/tcp/0".to_string()),
    }
    .unwrap_or_else(|_| {
        error!("Listen address is not a valid socket address");
        std::process::exit(1);
    });

    let _ = swarm.listen_on(multiaddr.parse()?).unwrap_or_else(|_| {
        error!("Cannot listen on specified address");
        std::process::exit(1);
    });

    let boot_node = {
        if let Some(boot_addr) = boot_addr {
            debug!("Will dial {}", &boot_addr);
            swarm
                .behaviour_mut()
                .kademlia
                .add_address(&boot_peer_id.unwrap(), boot_addr.clone());
            let _ = swarm.dial(boot_addr.clone());
            let _ = swarm.disconnect_peer_id(boot_peer_id.unwrap());
            Some(PeerEndpointCache {
                peer_id: boot_peer_id.unwrap(),
                address: boot_addr.clone(),
            })
        } else {
            None
        }
    };
    let (retry_queue_tx, retry_queue_rx) = mpsc::unbounded_channel::<ConnectionRetryTask>();
    let (retry_callback_queue_tx, retry_callback_queue_rx) =
        mpsc::unbounded_channel::<PeerEndpointCache>();
    let (shutdown_channel_tx, shutdown_channel_rx) = oneshot::channel::<()>();
    let _retry_handle = tokio::spawn(retry_waiting_thread(
        retry_queue_rx,
        retry_callback_queue_tx,
        shutdown_channel_rx,
    ));
    let swarm_handle = tokio::spawn(run(
        swarm,
        gossipsub_topic,
        rx,
        tx,
        boot_node,
        retry_queue_tx,
        retry_callback_queue_rx,
        image_store,
    ));
    swarm_handle.await?;
    let _ = shutdown_channel_tx.send(());
    Ok(())
}

async fn run(
    mut swarm: Swarm<P2pClipboardBehaviour>,
    gossipsub_topic: IdentTopic,
    mut rx: mpsc::Receiver<ClipboardContent>,
    tx: mpsc::Sender<ClipboardContent>,
    boot_node: Option<PeerEndpointCache>,
    retry_queue_tx: UnboundedSender<ConnectionRetryTask>,
    mut retry_callback_queue_rx: UnboundedReceiver<PeerEndpointCache>,
    image_store: ImageStore,
) {
    let mut endpoint_cache: VecDeque<PeerEndpointCache> = VecDeque::new();
    let mut unique_endpoints: HashSet<PeerEndpointCache> = HashSet::new();
    let mut current_listen_addresses: HashSet<Multiaddr> = HashSet::new();
    let mut announced_identities: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    let mut failing_connections: HashMap<PeerEndpointCache, ConnectionRetryTask> = HashMap::new();
    // Track which peer we asked which image hash from, so the response can be matched.
    let mut pending_image_requests: HashSet<(PeerId, ContentHash)> = HashSet::new();

    let mut t = SystemTime::now();
    let mut sleep;
    loop {
        let to_publish = {
            sleep = Box::pin(tokio::time::sleep(Duration::from_secs(30)).fuse());
            tokio::select! {
                Some(content) = rx.recv() => {
                    if let ClipboardContent::Image(img) = &content {
                        let hash = content_hash(&content);
                        if let Ok(mut store) = image_store.lock() {
                            store.insert(hash, img.png.clone());
                        } else {
                            warn!("Image store mutex poisoned; skipping cache insert");
                        }
                    }
                    let announce = announce_from_content(&content);
                    let bytes = serialize_announce(&announce);
                    debug!("Publishing local clipboard announce ({} bytes)", bytes.len());
                    Some((gossipsub_topic.clone(), bytes))
                },
                event = swarm.select_next_some() => match event {
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::Gossipsub(ref gossip_event)) => {
                        if let gossipsub::Event::Message {
                            propagation_source: peer_id,
                            message_id: id,
                            message,
                        } = gossip_event
                        {
                            debug!(
                                "Got gossipsub message {} with id {} from peer {}",
                                String::from_utf8_lossy(&message.data),
                                id,
                                peer_id
                            );
                            match deserialize_announce(&message.data) {
                                Ok(Announce::Text { text, .. }) => {
                                    if let Err(err) = tx.send(ClipboardContent::Text(text)).await {
                                        warn!("Failed to forward received text to clipboard: {err}");
                                    }
                                }
                                Ok(Announce::Image { hash, width, height, png_size }) => {
                                    debug!(
                                        "Image announce from {}: {}x{}, {} PNG bytes",
                                        peer_id, width, height, png_size
                                    );
                                    if pending_image_requests.insert((*peer_id, hash)) {
                                        swarm
                                            .behaviour_mut()
                                            .request_response
                                            .send_request(peer_id, hash.to_vec());
                                    }
                                }
                                Err(err) => {
                                    warn!("Failed to deserialize clipboard announce: {err}");
                                }
                            }
                        }
                        None
                    }
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::RequestResponse(event)) => {
                        match event {
                            RequestResponseEvent::Message { peer, message, .. } => match message {
                                RequestResponseMessage::Request { request, channel, .. } => {
                                    if request.len() != 32 {
                                        warn!(
                                            "Image request from {peer} has invalid length {} (expected 32); not responding",
                                            request.len()
                                        );
                                    } else {
                                        let mut hash = [0u8; 32];
                                        hash.copy_from_slice(&request);
                                        let response_bytes = match image_store.lock() {
                                            Ok(store) => store.get(&hash).cloned(),
                                            Err(err) => {
                                                warn!("Image store mutex poisoned: {err}");
                                                None
                                            }
                                        };
                                        match response_bytes {
                                            Some(png) => {
                                                if let Err(returned) = swarm
                                                    .behaviour_mut()
                                                    .request_response
                                                    .send_response(channel, png)
                                                {
                                                    warn!("Failed to send image response to {peer}; response dropped ({} bytes)", returned.len());
                                                }
                                            }
                                            None => {
                                                warn!("Image request from {peer} for unknown hash; not responding");
                                            }
                                        }
                                    }
                                }
                                RequestResponseMessage::Response { response, .. } => {
                                    match png_dimensions(&response) {
                                        Ok((width, height)) => {
                                            pending_image_requests.retain(|(p, _)| p != &peer);
                                            let payload = ImagePayload {
                                                width,
                                                height,
                                                png: response,
                                            };
                                            if let Err(err) = tx.send(ClipboardContent::Image(payload)).await {
                                                warn!("Failed to forward received image to clipboard: {err}");
                                            }
                                        }
                                        Err(err) => {
                                            warn!("Failed to read PNG header from response of {peer}: {err}; dropping image");
                                        }
                                    }
                                }
                            },
                            RequestResponseEvent::OutboundFailure { peer, error, .. } => {
                                warn!("Image request to {peer} failed: {error:?}");
                                pending_image_requests.retain(|(p, _)| p != &peer);
                            }
                            RequestResponseEvent::InboundFailure { peer, error, .. } => {
                                warn!("Image response to {peer} failed: {error:?}");
                            }
                            RequestResponseEvent::ResponseSent { .. } => {}
                        }
                        None
                    }
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::Identify(ref identify_event)) => {
                        match identify_event {
                            identify::Event::Received {
                                connection_id: _,
                                peer_id,
                                info:
                                    identify::Info {
                                        listen_addrs,
                                        ..
                                    },
                            } => {
                                let old_addrs = announced_identities.insert(
                                    *peer_id,
                                    listen_addrs.clone()
                                );
                                if let Some(old_vec) = old_addrs {
                                    let new: HashSet<Multiaddr> = listen_addrs.iter().cloned().collect();
                                    let old: HashSet<Multiaddr> = old_vec.iter().cloned().collect();
                                    let changes = old.difference(&new);
                                    for addr in changes {
                                        debug!("Removing expired addr {addr} trough identify");
                                        swarm.behaviour_mut().kademlia.remove_address(&peer_id, addr);
                                    }
                                }
                                for addr in listen_addrs {
                                    debug!("received addr {addr} trough identify");
                                    if !is_multiaddr_local(addr) {
                                        swarm.behaviour_mut().kademlia.add_address(&peer_id, addr.clone());
                                    }
                                }
                            }
                            _ => {
                                debug!("got other identify event");
                            }
                        }
                        None
                    }
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::Kademlia(ref kad_event)) => {
                        match kad_event {
                            kad::Event::RoutingUpdated {peer, ..} => {
                                debug!("Routing updated for {:#?}", peer);
                            },
                            kad::Event::OutboundQueryProgressed {
                                result: QueryResult::GetClosestPeers(result),
                                ..
                            } => {
                            match result {
                                Ok(kad::GetClosestPeersOk { key: _, peers }) => {
                                    if !peers.is_empty() {
                                        debug!("Query finished with closest peers: {:#?}", peers);
                                        for peer in peers {
                                            debug!("Got peer {:?}", peer);
                                        }
                                    } else {
                                        error!("Query finished with no closest peers.")
                                    }
                                }
                                Err(kad::GetClosestPeersError::Timeout { peers, .. }) => {
                                    if !peers.is_empty() {
                                        error!("Query timed out with closest peers: {:#?}", peers);
                                        for peer in peers {
                                            debug!("Got peer {:?}", peer);
                                        }
                                    } else {
                                        error!("Query timed out with no closest peers.");
                                    }
                                }
                            };
                        }
                            _ => {}
                        }
                        None
                    }
                    SwarmEvent::NewListenAddr { ref address, .. } => {
                        info!("Local node is listening on {address}");
                        let non_local_addr_count = current_listen_addresses
                            .iter()
                            .filter(|&addr| !is_multiaddr_local(addr))
                            .count();
                        current_listen_addresses.insert(address.clone());
                        let mut peers_to_push: Vec<PeerId> = Vec::new();
                        if let Some(boot_node_clone) = boot_node.as_ref() {
                            peers_to_push.push(boot_node_clone.peer_id.clone());
                        }
                        swarm.behaviour_mut().identify.push(peers_to_push.clone());
                        let connected_peers = swarm.connected_peers();
                        let connected_peers_count = connected_peers.count();
                        debug!("Connected to {connected_peers_count} peers");
                        if let None = boot_node.as_ref() {
                            info!("No boot node specified. Waiting for connection.");
                        } else if connected_peers_count == 0 || non_local_addr_count == 0 {
                            debug!("No connected peers or recovered from no network, we need to manually re-dial to the boot node");
                            if let Some(real_boot_node) = boot_node.as_ref() {
                                let _ = swarm.dial(real_boot_node.address.clone());
                            }
                        }
                        let _ = swarm.behaviour_mut().kademlia.bootstrap();
                        None
                    }
                    SwarmEvent::ExpiredListenAddr { ref address, .. } => {
                        warn!("Local node no longer listening on {address}");
                        current_listen_addresses.remove(address);
                        let non_local_addr_count = current_listen_addresses
                            .iter()
                            .filter(|&addr| !is_multiaddr_local(addr))
                            .count();
                        let mut peers_to_push: Vec<PeerId> = Vec::new();
                        if let Some(boot_node_clone) = boot_node.as_ref() {
                            peers_to_push.push(boot_node_clone.peer_id.clone());
                        }
                        swarm.behaviour_mut().identify.push(peers_to_push.clone());
                        if non_local_addr_count > 0 {
                            if let Some(real_boot_node) = boot_node.as_ref() {
                                let retry_task = match failing_connections.get(&real_boot_node) {
                                    Some(task) => task.clone(),
                                    None => ConnectionRetryTask {
                                        target: real_boot_node.clone(),
                                        retry_count: 0,
                                    }
                                };
                                failing_connections.insert(real_boot_node.clone(), retry_task.clone());
                                let _ = retry_queue_tx.send(retry_task);
                            }
                        }
                        None
                    }
                    SwarmEvent::ConnectionEstablished {
                        ref peer_id,
                        ref endpoint,
                        ..
                    } => {
                        let real_address = get_non_p2p_multiaddr(endpoint.get_remote_address().clone());
                        let cache = PeerEndpointCache {
                            peer_id: peer_id.clone(),
                            address: real_address.clone(),
                        };
                        debug!("Adding endpoint {real_address} to cache");
                        if !unique_endpoints.insert(cache.clone()) {
                            debug!("endpoint {real_address} already in cache, reordering");
                            endpoint_cache.retain(|existing_item| existing_item != &cache);
                        } else {
                            info!("Connected to peer {}", peer_id);
                        }
                        failing_connections.retain(|c, _| c.peer_id != *peer_id);
                        endpoint_cache.push_front(cache);
                        None
                    }
                    SwarmEvent::ConnectionClosed { ref peer_id, ref cause,ref endpoint, ref num_established, .. } => {
                        if *num_established == 0 {
                            warn!("Peer {} has disconnected", peer_id);
                            unique_endpoints.retain(|x| x.peer_id != *peer_id);
                            endpoint_cache.retain(|x| x.peer_id != *peer_id);
                        }
                        if let Some(connection_error) = cause.as_ref().clone() {
                            unique_endpoints.retain(|x| x.address != *endpoint.get_remote_address());
                            endpoint_cache.retain(|x| x.address != *endpoint.get_remote_address());
                            match connection_error {
                                ConnectionError::IO(_io_error) => {
                                    let addr = endpoint.get_remote_address();
                                    if endpoint.is_dialer() {
                                        let failed_connection = PeerEndpointCache {
                                            address: addr.clone(),
                                            peer_id: peer_id.clone(),
                                        };
                                        let retry_task = match failing_connections.get(&failed_connection) {
                                            Some(task) => task.clone(),
                                            None => ConnectionRetryTask {
                                                target: failed_connection.clone(),
                                                retry_count: 0,
                                            }
                                        };
                                        failing_connections.insert(failed_connection, retry_task.clone());
                                        let _ = retry_queue_tx.send(retry_task);
                                    }
                                }
                                _ => {}
                            }
                        }
                        None
                    }
                    SwarmEvent::OutgoingConnectionError {
                        ref peer_id,
                        ref error,
                        connection_id,
                    } => {
                        debug!("OutgoingConnectionError to {peer_id:?} on {connection_id:?} - {error:?}");
                        let should_clean_peer = match error {
                            swarm::DialError::Transport(errors) => {
                                debug!("Dial errors len : {:?}", errors.len());
                                let mut non_recoverable = false;
                                for (addr, err) in errors {
                                    debug!("OutgoingTransport error : {err:?}");
                                    match err {
                                        libp2p::TransportError::MultiaddrNotSupported(addr) => {
                                            error!("Multiaddr not supported : {addr:?}");
                                            non_recoverable = true
                                        }
                                        libp2p::TransportError::Other(err) => {
                                            let should_hold_and_retry = ["NetworkUnreachable", "Timeout"];
                                            if let Some(inner) = err.get_ref() {
                                                let error_msg = format!("{inner:?}");
                                                debug!("Problematic error encountered: {inner:?}");
                                                if let Some(peer) = peer_id {
                                                    let failed_connection = PeerEndpointCache {
                                                        address: addr.clone(),
                                                        peer_id: peer.clone(),
                                                    };
                                                    if should_hold_and_retry.iter().any(|err| error_msg.contains(err)) {
                                                        let retry_task = match failing_connections.get(&failed_connection) {
                                                            Some(task) => task.clone(),
                                                            None => ConnectionRetryTask {
                                                                target: failed_connection.clone(),
                                                                retry_count: 0,
                                                            }
                                                        };
                                                        failing_connections.insert(failed_connection, retry_task.clone());
                                                        let _ = retry_queue_tx.send(retry_task);
                                                    } else {
                                                        unique_endpoints.retain(|endpoint| endpoint.address != *addr);
                                                        endpoint_cache.retain(|endpoint| endpoint.address != *addr);
                                                        failing_connections.remove(&failed_connection);
                                                        swarm.behaviour_mut().kademlia.remove_address(peer, addr);
                                                    }
                                                }
                                            };
                                        }
                                    }
                                }
                                non_recoverable
                            }
                            swarm::DialError::NoAddresses => {
                                error!("OutgoingConnectionError: No address provided");
                                true
                            }
                            swarm::DialError::Aborted => {
                                error!("OutgoingConnectionError: Aborted");
                                false
                            }
                            swarm::DialError::DialPeerConditionFalse(_) => {
                                error!("OutgoingConnectionError: DialPeerConditionFalse");
                                false
                            }
                            swarm::DialError::LocalPeerId { .. } => {
                                error!("OutgoingConnectionError: LocalPeerId: We are dialing ourselves");
                                true
                            }
                            swarm::DialError::WrongPeerId { obtained, address } => {
                                error!("OutgoingConnectionError: WrongPeerId: obtained: {obtained:?}, address: {address:?}");
                                true
                            }
                            swarm::DialError::Denied { cause } => {
                                error!("OutgoingConnectionError: Denied: {cause:?}");
                                true
                            }
                        };

                        if should_clean_peer {
                            if let Some(dead_peer) = peer_id
                            {
                                warn!("Cleaning out dead peer {dead_peer:?}");
                                unique_endpoints.retain(|endpoint| endpoint.peer_id != *dead_peer);
                                endpoint_cache.retain(|endpoint| endpoint.peer_id != *dead_peer);
                                swarm.behaviour_mut().kademlia.remove_peer(dead_peer);
                            }
                        }
                        None
                    }
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                        for (_peer_id, addr) in list {
                            debug!("mDNS discovered a new peer: {_peer_id}");
                            let _ = swarm.dial(addr.clone());
                        }
                        None
                    },
                    SwarmEvent::Behaviour(P2pClipboardBehaviourEvent::Mdns(mdns::Event::Expired(list))) => {
                        for (peer_id, addr) in list {
                            debug!("mDNS expired a peer: {peer_id}");
                            swarm.behaviour_mut().kademlia.remove_address(&peer_id, &addr);
                        }
                        None
                    },
                    _ => {None}
                },
                Some(failing_connection) = retry_callback_queue_rx.recv() => {
                    if let Some(retry_task) = failing_connections.get_mut(&failing_connection) {
                        let is_network_ok = {
                            let non_local_listener_count = current_listen_addresses
                                .iter()
                                .filter(|&addr| !is_multiaddr_local(addr))
                                .count();
                            if swarm.connected_peers().count() > 0 {
                                true
                            } else if non_local_listener_count > 0 {
                                let link_local_listener_count = current_listen_addresses
                                .iter()
                                .filter(|&addr| is_multiaddr_link_local(addr))
                                .count();
                                if is_multiaddr_link_local(&retry_task.target.address) {
                                    if link_local_listener_count == 0 {
                                        debug!("Connecting to link-local address {}, but we don't have any link-local addresses.", retry_task.target.address);
                                        false
                                    } else {
                                        true
                                    }
                                } else {
                                    if link_local_listener_count < non_local_listener_count {
                                        true
                                    } else {
                                        debug!("Connecting to address {}, but all we have are link-local addresses.", retry_task.target.address);
                                        false
                                    }
                                }
                            } else {
                                false
                            }
                        };
                        let is_task_ok = retry_task.retry_count <= 3;
                        let already_connected = swarm.is_connected(&retry_task.target.peer_id);
                        if !is_network_ok {
                            debug!("We don't have working network connections yet, waiting.");
                            let _ = retry_queue_tx.send(retry_task.clone());
                        } else if !is_task_ok {
                            error!("Connect to {} with {} failed too many times, give up.", retry_task.target.peer_id, retry_task.target.address);
                            failing_connections.remove(&failing_connection);
                        } else if already_connected {
                            debug!("Already connected to {}, stop retrying.", retry_task.target.peer_id);
                            failing_connections.remove(&failing_connection);
                        } else {
                            retry_task.retry_count += 1;
                            let _ = swarm.dial(retry_task.target.address.clone());
                        }
                    }
                    None
                },
                _ = &mut sleep => {
                    debug!("Long idle detected, doing periodic jobs");
                    let stale_peers: Vec<_> = swarm.behaviour_mut().gossipsub.all_peers()
                        .filter(|(_, topics)| topics.is_empty())
                        .map(|(peer, _)| peer.clone())
                        .collect();
                    for peer in stale_peers {
                        let _ = &swarm.disconnect_peer_id(peer);
                    }
                    if let Some(boot) = boot_node.as_ref() {
                        let all_peers = swarm.connected_peers();
                        let should_redial_boot_node = all_peers.count() < 1;
                        if should_redial_boot_node {
                            let _ = swarm.dial(boot.address.clone());
                        }
                    }
                    let self_id = *swarm.local_peer_id();
                    swarm.behaviour_mut().kademlia.get_closest_peers(self_id);
                    None
                }
            }
        };
        let d = SystemTime::now()
            .duration_since(t)
            .unwrap_or_else(|_| Duration::from_secs(0));
        t = SystemTime::now();
        if d > Duration::from_secs(60) {
            warn!("Handler completed longer than expected, restarting swarm");
            return;
        }
        if let Some((topic, bytes)) = to_publish {
            if let Err(err) = swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic.clone(), bytes)
            {
                match err {
                    PublishError::Duplicate => {}
                    _ => {
                        error!("Error publishing message: {}", err);
                    }
                }
            }
        }
    }
}

fn png_dimensions(png_bytes: &[u8]) -> io::Result<(u32, u32)> {
    let decoder = png::Decoder::new(png_bytes);
    let reader = decoder.read_info()?;
    let info = reader.info();
    Ok((info.width, info.height))
}

fn create_gossipsub_behavior(id_keys: Keypair) -> Behaviour<CompressionTransform> {
    let message_id_fn = |message: &gossipsub::Message| {
        let mut s = DefaultHasher::new();
        message.data.hash(&mut s);
        MessageId::from(s.finish().to_string())
    };

    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(10))
        .validation_mode(ValidationMode::Strict)
        .message_id_fn(message_id_fn)
        .do_px()
        .build()
        .expect("Valid config");
    Behaviour::new_with_transform(
        MessageAuthenticity::Signed(id_keys),
        gossipsub_config,
        CompressionTransform,
    )
    .expect("Correct configuration")
}

fn create_kademlia_behavior(local_peer_id: PeerId) -> kad::Behaviour<MemoryStore> {
    let mut cfg = kad::Config::default();
    cfg.set_query_timeout(Duration::from_secs(5 * 60));
    let store = MemoryStore::new(local_peer_id);
    kad::Behaviour::with_config(local_peer_id, store, cfg)
}

fn create_identify_behavior(local_public_key: PublicKey) -> identify::Behaviour {
    identify::Behaviour::new(identify::Config::new(
        "/p2pclipboard/1.0.0".into(),
        local_public_key,
    ))
}

fn create_request_response_behavior() -> RequestResponseBehaviour<ImageCodec> {
    let protocol = StreamProtocol::new(IMAGE_PROTOCOL);
    let cfg = libp2p::request_response::Config::default()
        .with_request_timeout(Duration::from_secs(60));
    RequestResponseBehaviour::with_codec(ImageCodec, [(protocol, ProtocolSupport::Full)], cfg)
}

fn create_mdns_behavior(
    local_peer_id: PeerId,
    pre_shared_key: Option<String>,
    disable_mdns: bool,
) -> mdns::Behaviour<mdns::tokio::Tokio> {
    let mut mdns_config = mdns::Config::default();
    let fingerprint = match pre_shared_key {
        Some(psk) => {
            let mut seed_key_bytes =
                SigningKey::from_pkcs8_pem(std::str::from_utf8(&ID_SEED).unwrap())
                    .unwrap()
                    .to_bytes();
            let seed_key = Keypair::ed25519_from_bytes(&mut seed_key_bytes).unwrap();
            Some(Vec::from(
                seed_key
                    .derive_secret(psk.as_ref())
                    .expect("can derive secret for ed25519"),
            ))
        }
        None => None,
    };
    mdns_config.service_fingerprint = fingerprint;
    mdns_config.disabled = disable_mdns;
    mdns::tokio::Behaviour::new(mdns_config, local_peer_id).expect("mdns correct")
}

fn parse_ipv4_with_port(input: Option<String>) -> Result<(Ipv4Addr, u16), &'static str> {
    if let Some(input_str) = input {
        let parts: Vec<&str> = input_str.split(':').collect();

        if parts.len() == 2 {
            let socket_address: Result<SocketAddrV4, _> = input_str.parse();
            match socket_address {
                Ok(socket) => Ok((*socket.ip(), socket.port())),
                Err(_) => Err("Invalid input format"),
            }
        } else if parts.len() == 1 {
            let ip_addr: Result<Ipv4Addr, _> = parts[0].parse();
            match ip_addr {
                Ok(ip) => Ok((ip, 0)),
                _ => Err("Invalid IP address or port number"),
            }
        } else {
            Err("Invalid input format")
        }
    } else {
        Err("Input is None")
    }
}

fn get_non_p2p_multiaddr(mut origin_addr: Multiaddr) -> Multiaddr {
    while origin_addr.iter().count() > 2 {
        let _ = origin_addr.pop();
    }
    return origin_addr;
}

fn is_multiaddr_link_local(addr: &Multiaddr) -> bool {
    if let Protocol::Ip4(ip) = addr.iter().collect::<Vec<_>>()[0] {
        return ip.is_link_local();
    }
    return false;
}

fn is_multiaddr_local(addr: &Multiaddr) -> bool {
    addr.iter().collect::<Vec<_>>()[0] == Protocol::Ip4(Ipv4Addr::new(127, 0, 0, 1))
}
