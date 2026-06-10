use arboard::Clipboard;
use log::{debug, warn};
use sha2::{Digest, Sha256};
use std::io;

pub type ContentHash = [u8; 32];

pub const IMAGE_PROTOCOL: &str = "/p2pclipboard-image/1.0.0";

#[derive(Debug, Clone)]
pub struct ImagePayload {
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ClipboardContent {
    Text(String),
    Image(ImagePayload),
}

#[derive(Debug, Clone)]
pub enum Announce {
    Text {
        hash: ContentHash,
        text: String,
    },
    Image {
        hash: ContentHash,
        width: u32,
        height: u32,
        png_size: u32,
    },
}

pub fn content_hash(content: &ClipboardContent) -> ContentHash {
    let mut hasher = Sha256::new();
    match content {
        ClipboardContent::Text(text) => {
            hasher.update(b"TEXT");
            hasher.update(text.as_bytes());
        }
        ClipboardContent::Image(img) => {
            hasher.update(b"IMAGE");
            hasher.update(img.png.as_slice());
        }
    }
    hasher.finalize().into()
}

pub fn announce_from_content(content: &ClipboardContent) -> Announce {
    let hash = content_hash(content);
    match content {
        ClipboardContent::Text(text) => Announce::Text {
            hash,
            text: text.clone(),
        },
        ClipboardContent::Image(img) => Announce::Image {
            hash,
            width: img.width,
            height: img.height,
            png_size: img.png.len() as u32,
        },
    }
}

pub fn serialize_announce(announce: &Announce) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match announce {
        Announce::Text { hash, text } => {
            out.push(0x01);
            out.extend_from_slice(hash);
            let len = text.len() as u32;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        Announce::Image {
            hash,
            width,
            height,
            png_size,
        } => {
            out.push(0x02);
            out.extend_from_slice(hash);
            out.extend_from_slice(&width.to_le_bytes());
            out.extend_from_slice(&height.to_le_bytes());
            out.extend_from_slice(&png_size.to_le_bytes());
        }
    }
    out
}

pub fn deserialize_announce(data: &[u8]) -> Result<Announce, AnnounceError> {
    if data.is_empty() {
        return Err(AnnounceError::Empty);
    }
    let kind = data[0];
    let rest = &data[1..];
    match kind {
        0x01 => {
            if rest.len() < 32 + 4 {
                return Err(AnnounceError::Truncated);
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&rest[..32]);
            let len = u32::from_le_bytes(rest[32..36].try_into().unwrap()) as usize;
            let body = &rest[36..];
            if body.len() < len {
                return Err(AnnounceError::Truncated);
            }
            let text = String::from_utf8(body[..len].to_vec())
                .map_err(|_| AnnounceError::InvalidUtf8)?;
            Ok(Announce::Text { hash, text })
        }
        0x02 => {
            if rest.len() < 32 + 12 {
                return Err(AnnounceError::Truncated);
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&rest[..32]);
            let width = u32::from_le_bytes(rest[32..36].try_into().unwrap());
            let height = u32::from_le_bytes(rest[36..40].try_into().unwrap());
            let png_size = u32::from_le_bytes(rest[40..44].try_into().unwrap());
            Ok(Announce::Image {
                hash,
                width,
                height,
                png_size,
            })
        }
        _ => Err(AnnounceError::UnknownKind(kind)),
    }
}

#[derive(Debug)]
pub enum AnnounceError {
    Empty,
    Truncated,
    InvalidUtf8,
    UnknownKind(u8),
}

impl std::fmt::Display for AnnounceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnnounceError::Empty => write!(f, "empty announce"),
            AnnounceError::Truncated => write!(f, "truncated announce"),
            AnnounceError::InvalidUtf8 => write!(f, "invalid utf-8 in text announce"),
            AnnounceError::UnknownKind(b) => write!(f, "unknown announce kind 0x{b:02x}"),
        }
    }
}

impl std::error::Error for AnnounceError {}

pub fn try_read_clipboard() -> Option<ClipboardContent> {
    let mut ctx = Clipboard::new().ok()?;
    if let Ok(img) = ctx.get_image() {
        let width = img.width as u32;
        let height = img.height as u32;
        let rgba: Vec<u8> = img.into_owned_bytes().into_owned();
        match encode_rgba_to_png(width, height, &rgba) {
            Ok(png) => {
                return Some(ClipboardContent::Image(ImagePayload {
                    width,
                    height,
                    png,
                }))
            }
            Err(err) => {
                warn!("Failed to encode clipboard image to PNG: {err}");
            }
        }
    }
    match ctx.get_text() {
        Ok(text) => Some(ClipboardContent::Text(text)),
        Err(err) => {
            debug!("Clipboard has no text either: {err}");
            None
        }
    }
}

pub fn apply_to_clipboard(content: &ClipboardContent) {
    let mut ctx = match Clipboard::new() {
        Ok(ctx) => ctx,
        Err(err) => {
            warn!("Failed to access clipboard for writing: {err}");
            return;
        }
    };
    match content {
        ClipboardContent::Text(text) => {
            if let Err(err) = ctx.set_text(text.clone()) {
                warn!("Failed to set clipboard text: {err}");
            }
        }
        ClipboardContent::Image(img) => match decode_png_to_rgba(&img.png) {
            Ok((width, height, rgba)) => {
                let data = arboard::ImageData {
                    width: width as usize,
                    height: height as usize,
                    bytes: rgba.into(),
                };
                if let Err(err) = ctx.set_image(data) {
                    warn!("Failed to set clipboard image: {err}");
                }
            }
            Err(err) => warn!("Failed to decode received PNG: {err}"),
        },
    }
}

pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(rgba)?;
    }
    Ok(out)
}

pub fn decode_png_to_rgba(png_bytes: &[u8]) -> io::Result<(u32, u32, Vec<u8>)> {
    let decoder = png::Decoder::new(png_bytes);
    let mut reader = decoder.read_info()?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf)?;
    let bytes = &buf[..info.buffer_size()];
    Ok((info.width, info.height, bytes.to_vec()))
}
