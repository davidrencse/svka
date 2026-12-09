#[cfg(windows)]
mod ffi_pipe;

use std::fmt;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use svka_model::NetworkEvent;

#[cfg(windows)]
pub use ffi_pipe::{
    PeerCheck, PipeError, PipeListener, PipeStream, account_sid, connect, current_user_sid,
    service_pid,
};

pub const PROTOCOL_VERSION: u32 = 1;
pub const BUILD_ID: &str = env!("CARGO_PKG_VERSION");
pub const MAX_FRAME: usize = 1 << 20;
pub const MAX_PACKET_BYTES: usize = 262_144;
pub const PACKET_BATCH_BYTES: usize = 128 * 1024;
pub const PACKET_BATCH_MAX: usize = 512;
pub const BATCH_TARGET_BYTES: usize = 256 * 1024;
pub const BATCH_MAX_EVENTS: usize = 1024;
pub const COLLECTOR_PIPE: &str = r"\\.\pipe\svka-collector";
pub const API_PIPE: &str = r"\\.\pipe\svka";
pub const COLLECTOR_SERVICE: &str = "svka-collectord";
pub const DAEMON_SERVICE: &str = "svkad";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Collector,
    Daemon,
    Client,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol_version: u32,
    pub build_id: String,
    pub role: Role,
}

impl Hello {
    #[must_use]
    pub fn new(role: Role) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            build_id: BUILD_ID.to_owned(),
            role,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitationReport {
    pub source: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorHealth {
    pub account: String,
    pub events_sent: u64,
    pub events_dropped: u64,
    pub trace_events_discarded_while_disconnected: u64,
    pub connections: u64,
    pub limitations: Vec<LimitationReport>,
    #[serde(default)]
    pub packets_relayed: u64,
    #[serde(default)]
    pub packets_dropped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub at_ms: u64,
    #[serde(default)]
    pub wall_ns: u64,
    pub link_type: u32,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            text.push(char::from(DIGITS[usize::from(byte >> 4)]));
            text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        serializer.serialize_str(&text)
    }

    fn nibble(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        let digits = text.as_bytes();
        if digits.len() % 2 != 0 || digits.len() > super::MAX_PACKET_BYTES * 2 {
            return Err(D::Error::custom(
                "packet bytes must be an even length hex string of at most 256 KiB",
            ));
        }
        digits
            .chunks_exact(2)
            .map(|pair| {
                nibble(pair[0])
                    .zip(nibble(pair[1]))
                    .map(|(high, low)| high << 4 | low)
                    .ok_or_else(|| {
                        D::Error::custom(
                            "packet bytes contain a character that is not lowercase hex",
                        )
                    })
            })
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct PacketBatcher {
    packets: Vec<Packet>,
    bytes: usize,
}

impl PacketBatcher {
    pub fn push(&mut self, packet: Packet) -> Option<Vec<Packet>> {
        if packet.data.len() > MAX_PACKET_BYTES {
            return None;
        }
        self.bytes += packet.data.len();
        self.packets.push(packet);
        (self.bytes >= PACKET_BATCH_BYTES || self.packets.len() >= PACKET_BATCH_MAX)
            .then(|| self.take())
    }

    pub fn take(&mut self) -> Vec<Packet> {
        self.bytes = 0;
        std::mem::take(&mut self.packets)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Hello(Hello),
    Batch {
        events: Vec<NetworkEvent>,
    },
    Health(CollectorHealth),
    Goodbye {
        reason: String,
    },
    Packets {
        interface: u32,
        packets: Vec<Packet>,
    },
    Request {
        method: String,
    },
    Response {
        ok: bool,
        body: Value,
    },
}

#[derive(Debug)]
pub enum FrameError {
    Closed,
    Io(io::ErrorKind),
    TooLarge(usize),
    Empty,
    Malformed(String),
}

impl FrameError {
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Io(_) => "io",
            Self::TooLarge(_) => "too_large",
            Self::Empty => "empty",
            Self::Malformed(_) => "malformed",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(formatter, "peer closed the connection"),
            Self::Io(kind) => write!(formatter, "pipe i/o failed: {kind}"),
            Self::TooLarge(length) => write!(
                formatter,
                "frame of {length} bytes is over the {MAX_FRAME} byte limit"
            ),
            Self::Empty => write!(formatter, "empty frame"),
            Self::Malformed(reason) => write!(formatter, "malformed frame: {reason}"),
        }
    }
}

impl std::error::Error for FrameError {}

fn io_error(error: &io::Error) -> FrameError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe => FrameError::Closed,
        kind => FrameError::Io(kind),
    }
}

pub fn encode(message: &Message) -> Result<Vec<u8>, FrameError> {
    let body =
        serde_json::to_vec(message).map_err(|error| FrameError::Malformed(error.to_string()))?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let length = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn write_frame(writer: &mut dyn Write, message: &Message) -> Result<(), FrameError> {
    let frame = encode(message)?;
    writer.write_all(&frame).map_err(|error| io_error(&error))?;
    writer.flush().map_err(|error| io_error(&error))
}

pub fn read_frame(reader: &mut dyn Read) -> Result<Message, FrameError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|error| io_error(&error))?;
    let length = usize::try_from(u32::from_le_bytes(header)).unwrap_or(usize::MAX);
    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge(length));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|error| io_error(&error))?;
    serde_json::from_slice(&body).map_err(|error| FrameError::Malformed(error.to_string()))
}

#[derive(Debug)]
pub enum HandshakeError {
    Frame(FrameError),
    NotHello,
    Version { ours: u32, theirs: u32 },
    Build { ours: String, theirs: String },
    Role { expected: Role, found: Role },
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(formatter, "handshake failed: {error}"),
            Self::NotHello => write!(formatter, "peer did not start with hello"),
            Self::Version { ours, theirs } => write!(
                formatter,
                "protocol version {theirs} does not match ours {ours}"
            ),
            Self::Build { ours, theirs } => {
                write!(formatter, "build {theirs} does not match ours {ours}")
            }
            Self::Role { expected, found } => {
                write!(
                    formatter,
                    "peer role {found:?} where {expected:?} was expected"
                )
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

pub fn check_hello(ours: &Hello, theirs: &Hello, expected: Role) -> Result<(), HandshakeError> {
    if theirs.protocol_version != ours.protocol_version {
        return Err(HandshakeError::Version {
            ours: ours.protocol_version,
            theirs: theirs.protocol_version,
        });
    }
    if theirs.build_id != ours.build_id {
        return Err(HandshakeError::Build {
            ours: ours.build_id.clone(),
            theirs: theirs.build_id.clone(),
        });
    }
    if theirs.role != expected {
        return Err(HandshakeError::Role {
            expected,
            found: theirs.role,
        });
    }
    Ok(())
}

pub fn handshake<S: Read + Write>(
    stream: &mut S,
    role: Role,
    expected: Role,
) -> Result<Hello, HandshakeError> {
    let ours = Hello::new(role);
    write_frame(stream, &Message::Hello(ours.clone())).map_err(HandshakeError::Frame)?;
    let Message::Hello(theirs) = read_frame(stream).map_err(HandshakeError::Frame)? else {
        return Err(HandshakeError::NotHello);
    };
    if let Err(error) = check_hello(&ours, &theirs, expected) {
        let _ = write_frame(
            stream,
            &Message::Goodbye {
                reason: error.to_string(),
            },
        );
        return Err(error);
    }
    Ok(theirs)
}

#[derive(Default)]
pub struct Batcher {
    events: Vec<NetworkEvent>,
    bytes: usize,
    pub oversized: u64,
}

impl Batcher {
    pub fn push(&mut self, event: NetworkEvent) -> Option<Message> {
        let size = serde_json::to_vec(&event).map_or(usize::MAX, |bytes| bytes.len());
        if size > MAX_FRAME - 64 {
            self.oversized = self.oversized.saturating_add(1);
            return None;
        }
        let full = !self.events.is_empty()
            && (self.bytes + size > BATCH_TARGET_BYTES || self.events.len() >= BATCH_MAX_EVENTS);
        let ready = if full { self.take() } else { None };
        self.bytes += size + 1;
        self.events.push(event);
        ready
    }

    pub fn take(&mut self) -> Option<Message> {
        if self.events.is_empty() {
            return None;
        }
        self.bytes = 0;
        Some(Message::Batch {
            events: std::mem::take(&mut self.events),
        })
    }
}
