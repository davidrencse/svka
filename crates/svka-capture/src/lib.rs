use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use svka_parse::{Network, Transport, parse_ethernet};

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_dpapi;

#[cfg(windows)]
pub use ffi_dpapi::Dpapi;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_wpcap;

#[cfg(windows)]
pub use ffi_wpcap::{Device, Session, Wpcap};

pub mod stream;

pub const MAGIC: &[u8; 8] = b"SVKACAP1";
pub const KEY_FILE: &str = "data-key";
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;
pub const MAX_PACKET: usize = 262_144;
pub const MAX_SEGMENTS: usize = 65_536;
pub const DEFAULT_SIZE_CAP: u64 = 4 << 30;
pub const DEFAULT_AGE_CAP_NS: u64 = 24 * 3_600 * 1_000_000_000;
const SEGMENT_PREFIX: &str = "segment-";
const SEGMENT_SUFFIX: &str = ".svkacap";
const HEADER_BYTES: u64 = 8 + 8;

#[derive(Debug)]
pub enum CaptureError {
    Io(String),
    Key(String),
    Corrupt { segment: String, reason: String },
    TooLarge(usize),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(reason) => write!(formatter, "capture store i/o failed: {reason}"),
            Self::Key(reason) => write!(formatter, "capture store key: {reason}"),
            Self::Corrupt { segment, reason } => {
                write!(formatter, "capture segment {segment} is corrupt: {reason}")
            }
            Self::TooLarge(size) => write!(
                formatter,
                "packet of {size} bytes exceeds the 256 KiB limit"
            ),
        }
    }
}

impl std::error::Error for CaptureError {}

fn io(error: &std::io::Error) -> CaptureError {
    CaptureError::Io(error.to_string())
}

pub trait KeyWrap {
    fn wrap(&self, key: &[u8; 32]) -> Result<Vec<u8>, CaptureError>;
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<[u8; 32], CaptureError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    pub size_bytes: u64,
    pub age_ns: u64,
    pub segment_bytes: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Self::new(DEFAULT_SIZE_CAP, DEFAULT_AGE_CAP_NS)
    }
}

impl Caps {
    #[must_use]
    pub fn new(size_bytes: u64, age_ns: u64) -> Self {
        Self {
            size_bytes,
            age_ns,
            segment_bytes: (size_bytes / 16).clamp(64 << 10, 256 << 20),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlowHash(pub [u8; 16]);

#[must_use]
pub fn flow_hash(frame: &[u8]) -> Option<FlowHash> {
    let parsed = parse_ethernet(frame).ok()?;
    let (source, destination, transport) = match &parsed.network {
        Network::Ipv4 { header, transport } => (
            std::net::IpAddr::V4(header.source),
            std::net::IpAddr::V4(header.destination),
            transport,
        ),
        Network::Ipv6 { header, transport } => (
            std::net::IpAddr::V6(header.source),
            std::net::IpAddr::V6(header.destination),
            transport,
        ),
        _ => return None,
    };
    let (protocol, source_port, destination_port) = match transport {
        Transport::Tcp {
            source_port,
            destination_port,
            ..
        } => (6u8, *source_port, *destination_port),
        Transport::Udp {
            source_port,
            destination_port,
            ..
        } => (17u8, *source_port, *destination_port),
        _ => return None,
    };
    Some(flow_key(
        protocol,
        (source, source_port),
        (destination, destination_port),
    ))
}

#[must_use]
pub fn flow_key(
    protocol: u8,
    first: (std::net::IpAddr, u16),
    second: (std::net::IpAddr, u16),
) -> FlowHash {
    let (low, high) = if first <= second {
        (first, second)
    } else {
        (second, first)
    };
    let text = format!("{protocol}|{}|{}|{}|{}", low.0, low.1, high.0, high.1);
    let digest = blake3::hash(text.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    FlowHash(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub timestamp_ns: u64,
    pub interface: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub name: String,
    pub bytes: u64,
    pub packets: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    #[serde(skip)]
    pub flows: BTreeSet<FlowHash>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreHealth {
    pub segments: usize,
    pub bytes: u64,
    pub packets_written: u64,
    pub segments_deleted_for_age: u64,
    pub segments_deleted_for_size: u64,
    pub limitations: Vec<String>,
}

struct Writer {
    file: File,
    index: u64,
}

pub struct CaptureStore {
    directory: PathBuf,
    cipher: XChaCha20Poly1305,
    caps: Caps,
    segments: VecDeque<SegmentInfo>,
    writer: Option<Writer>,
    next_segment: u64,
    pub health: StoreHealth,
}

fn random<const N: usize>() -> Result<[u8; N], CaptureError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| CaptureError::Key(error.to_string()))?;
    Ok(bytes)
}

fn segment_names(directory: &Path) -> Result<Vec<(u64, PathBuf)>, CaptureError> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).map_err(|error| io(&error))? {
        let entry = entry.map_err(|error| io(&error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(number) = name
            .strip_prefix(SEGMENT_PREFIX)
            .and_then(|rest| rest.strip_suffix(SEGMENT_SUFFIX))
            .and_then(|digits| digits.parse::<u64>().ok())
        {
            found.push((number, entry.path()));
        }
    }
    found.sort();
    Ok(found)
}

fn segment_file(number: u64) -> String {
    format!("{SEGMENT_PREFIX}{number:016}{SEGMENT_SUFFIX}")
}

fn associated(segment: u64, index: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&segment.to_le_bytes());
    out[8..].copy_from_slice(&index.to_le_bytes());
    out
}

fn encode(packet: &Packet) -> Vec<u8> {
    let mut plain = Vec::with_capacity(packet.data.len() + 12);
    plain.extend_from_slice(&packet.timestamp_ns.to_le_bytes());
    plain.extend_from_slice(&packet.interface.to_le_bytes());
    plain.extend_from_slice(&packet.data);
    plain
}

fn decode(plain: &[u8]) -> Option<Packet> {
    if plain.len() < 12 {
        return None;
    }
    let timestamp_ns = u64::from_le_bytes(plain[..8].try_into().ok()?);
    let interface = u32::from_le_bytes(plain[8..12].try_into().ok()?);
    Some(Packet {
        timestamp_ns,
        interface,
        data: plain[12..].to_vec(),
    })
}

fn read_segment(
    cipher: &XChaCha20Poly1305,
    path: &Path,
    each: impl FnMut(Packet),
) -> Result<SegmentInfo, CaptureError> {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let bytes = fs::metadata(path).map_err(|error| io(&error))?.len();
    let reader = BufReader::new(File::open(path).map_err(|error| io(&error))?);
    let mut info = decode_records(cipher, reader, &name, each)?;
    info.bytes = bytes;
    Ok(info)
}

pub fn decode_segment(key: &[u8; 32], bytes: &[u8]) -> Result<u64, CaptureError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    decode_records(&cipher, bytes, "input", |_| {}).map(|info| info.packets)
}

fn decode_records(
    cipher: &XChaCha20Poly1305,
    mut reader: impl Read,
    name: &str,
    mut each: impl FnMut(Packet),
) -> Result<SegmentInfo, CaptureError> {
    let name = name.to_owned();
    let corrupt = |reason: &str| CaptureError::Corrupt {
        segment: name.clone(),
        reason: reason.to_owned(),
    };
    let mut header = [0u8; 16];
    reader
        .read_exact(&mut header)
        .map_err(|_| corrupt("header truncated"))?;
    if &header[..8] != MAGIC {
        return Err(corrupt("not an svka capture segment"));
    }
    let number = u64::from_le_bytes(header[8..].try_into().map_err(|_| corrupt("header"))?);
    let mut info = SegmentInfo {
        name: name.clone(),
        bytes: 0,
        packets: 0,
        first_ns: u64::MAX,
        last_ns: 0,
        flows: BTreeSet::new(),
    };
    let mut index = 0u64;
    loop {
        let mut length = [0u8; 4];
        match reader.read_exact(&mut length) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(io(&error)),
        }
        let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
        if !(NONCE_BYTES + TAG_BYTES + 12..=MAX_PACKET + NONCE_BYTES + TAG_BYTES + 12)
            .contains(&length)
        {
            return Err(corrupt("record length out of range"));
        }
        let mut record = vec![0u8; length];
        if reader.read_exact(&mut record).is_err() {
            break;
        }
        let (nonce, sealed) = record.split_at(NONCE_BYTES);
        let aad = associated(number, index);
        let plain = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| corrupt("record failed authentication"))?;
        let packet = decode(&plain).ok_or_else(|| corrupt("record too short"))?;
        info.packets += 1;
        info.first_ns = info.first_ns.min(packet.timestamp_ns);
        info.last_ns = info.last_ns.max(packet.timestamp_ns);
        if let Some(flow) = flow_hash(&packet.data) {
            info.flows.insert(flow);
        }
        each(packet);
        index += 1;
    }
    if info.packets == 0 {
        info.first_ns = 0;
    }
    Ok(info)
}

impl CaptureStore {
    pub fn open(directory: &Path, caps: Caps, wrap: &dyn KeyWrap) -> Result<Self, CaptureError> {
        fs::create_dir_all(directory).map_err(|error| io(&error))?;
        let key_path = directory.join(KEY_FILE);
        let key = match fs::read(&key_path) {
            Ok(wrapped) => wrap.unwrap_key(&wrapped)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = random::<32>()?;
                let wrapped = wrap.wrap(&key)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&key_path)
                    .map_err(|error| io(&error))?;
                file.write_all(&wrapped).map_err(|error| io(&error))?;
                file.sync_all().map_err(|error| io(&error))?;
                key
            }
            Err(error) => return Err(io(&error)),
        };
        let cipher = XChaCha20Poly1305::new((&key).into());
        let mut segments = VecDeque::new();
        let mut health = StoreHealth::default();
        let mut next_segment = 0;
        for (number, path) in segment_names(directory)? {
            next_segment = number + 1;
            match read_segment(&cipher, &path, |_| {}) {
                Ok(info) => segments.push_back(info),
                Err(error) => {
                    health
                        .limitations
                        .push(format!("{error}; the segment was removed"));
                    fs::remove_file(&path).map_err(|error| io(&error))?;
                }
            }
        }
        let mut store = Self {
            directory: directory.to_path_buf(),
            cipher,
            caps,
            segments,
            writer: None,
            next_segment,
            health,
        };
        store.refresh();
        Ok(store)
    }

    fn refresh(&mut self) {
        self.health.segments = self.segments.len();
        self.health.bytes = self.segments.iter().map(|segment| segment.bytes).sum();
    }

    fn start_segment(&mut self, timestamp_ns: u64) -> Result<(), CaptureError> {
        let number = self.next_segment;
        self.next_segment += 1;
        let name = segment_file(number);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.directory.join(&name))
            .map_err(|error| io(&error))?;
        file.write_all(MAGIC).map_err(|error| io(&error))?;
        file.write_all(&number.to_le_bytes())
            .map_err(|error| io(&error))?;
        self.segments.push_back(SegmentInfo {
            name,
            bytes: HEADER_BYTES,
            packets: 0,
            first_ns: timestamp_ns,
            last_ns: timestamp_ns,
            flows: BTreeSet::new(),
        });
        self.writer = Some(Writer { file, index: 0 });
        Ok(())
    }

    fn enforce(&mut self, now_ns: u64) -> Result<(), CaptureError> {
        while self.segments.len() > 1 {
            let Some(oldest) = self.segments.front() else {
                break;
            };
            let total: u64 = self.segments.iter().map(|segment| segment.bytes).sum();
            let expired = now_ns.saturating_sub(oldest.last_ns) > self.caps.age_ns;
            let oversize = total > self.caps.size_bytes;
            if !expired && !oversize {
                break;
            }
            let removed = self
                .segments
                .pop_front()
                .ok_or_else(|| CaptureError::Io("segment list empty".to_owned()))?;
            fs::remove_file(self.directory.join(&removed.name)).map_err(|error| io(&error))?;
            if expired {
                self.health.segments_deleted_for_age += 1;
            } else {
                self.health.segments_deleted_for_size += 1;
                if now_ns.saturating_sub(removed.first_ns) < self.caps.age_ns
                    && self.health.limitations.len() < 64
                {
                    self.health.limitations.push(format!(
                        "segment {} was deleted for the size cap before its age cap; packets from {} to {} ns are gone",
                        removed.name, removed.first_ns, removed.last_ns
                    ));
                }
            }
        }
        self.refresh();
        Ok(())
    }

    pub fn append(&mut self, packet: &Packet) -> Result<(), CaptureError> {
        if packet.data.len() > MAX_PACKET {
            return Err(CaptureError::TooLarge(packet.data.len()));
        }
        let rotate = self.segments.back().is_none_or(|segment| {
            segment.bytes >= self.caps.segment_bytes
                || packet.timestamp_ns.saturating_sub(segment.first_ns) > self.caps.age_ns / 8
        }) || self.writer.is_none();
        if rotate {
            if self.segments.len() >= MAX_SEGMENTS {
                return Err(CaptureError::Io("too many segments".to_owned()));
            }
            self.start_segment(packet.timestamp_ns)?;
        }
        let number = self.next_segment - 1;
        let Some(writer) = self.writer.as_mut() else {
            return Err(CaptureError::Io("no open segment".to_owned()));
        };
        let nonce = random::<NONCE_BYTES>()?;
        let aad = associated(number, writer.index);
        let plain = encode(packet);
        let sealed = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| CaptureError::Key("encryption failed".to_owned()))?;
        let length = u32::try_from(NONCE_BYTES + sealed.len())
            .map_err(|_| CaptureError::TooLarge(plain.len()))?;
        let mut record = Vec::with_capacity(4 + NONCE_BYTES + sealed.len());
        record.extend_from_slice(&length.to_le_bytes());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&sealed);
        writer.file.write_all(&record).map_err(|error| io(&error))?;
        writer.index += 1;
        if let Some(segment) = self.segments.back_mut() {
            segment.bytes += u64::try_from(record.len()).unwrap_or(u64::MAX);
            segment.packets += 1;
            segment.first_ns = segment.first_ns.min(packet.timestamp_ns);
            segment.last_ns = segment.last_ns.max(packet.timestamp_ns);
            if let Some(flow) = flow_hash(&packet.data) {
                segment.flows.insert(flow);
            }
        }
        self.health.packets_written += 1;
        self.enforce(packet.timestamp_ns)
    }

    pub fn flush(&mut self) -> Result<(), CaptureError> {
        if let Some(writer) = self.writer.as_mut() {
            writer.file.sync_data().map_err(|error| io(&error))?;
        }
        Ok(())
    }

    #[must_use]
    pub fn segments(&self) -> Vec<SegmentInfo> {
        self.segments.iter().cloned().collect()
    }

    pub fn read(
        &mut self,
        from_ns: u64,
        to_ns: u64,
        flow: Option<FlowHash>,
    ) -> Result<Vec<Packet>, CaptureError> {
        self.flush()?;
        let mut out = Vec::new();
        for segment in &self.segments {
            if segment.last_ns < from_ns || segment.first_ns > to_ns {
                continue;
            }
            if flow.is_some_and(|flow| !segment.flows.contains(&flow)) {
                continue;
            }
            read_segment(
                &self.cipher,
                &self.directory.join(&segment.name),
                |packet| {
                    if packet.timestamp_ns >= from_ns
                        && packet.timestamp_ns <= to_ns
                        && flow.is_none_or(|flow| flow_hash(&packet.data) == Some(flow))
                    {
                        out.push(packet);
                    }
                },
            )?;
        }
        Ok(out)
    }

    pub fn purge(self) -> Result<usize, CaptureError> {
        let directory = self.directory.clone();
        drop(self);
        let mut removed = 0;
        for (_, path) in segment_names(&directory)? {
            fs::remove_file(&path).map_err(|error| io(&error))?;
            removed += 1;
        }
        let key = directory.join(KEY_FILE);
        if key.exists() {
            fs::remove_file(&key).map_err(|error| io(&error))?;
            removed += 1;
        }
        Ok(removed)
    }
}
