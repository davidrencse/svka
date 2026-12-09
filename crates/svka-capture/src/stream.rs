use std::io::{Read, Write};

use crate::{CaptureError, MAX_PACKET};

pub const STREAM_MAGIC: &[u8; 8] = b"SVKAPKT1";
pub const HEARTBEAT_LINK: u32 = u32::MAX;

#[must_use]
pub const fn heartbeat() -> StreamPacket {
    StreamPacket {
        timestamp_ns: 0,
        link_type: HEARTBEAT_LINK,
        data: Vec::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamPacket {
    pub timestamp_ns: u64,
    pub link_type: u32,
    pub data: Vec<u8>,
}

pub fn write_header(writer: &mut impl Write) -> Result<(), CaptureError> {
    writer
        .write_all(STREAM_MAGIC)
        .map_err(|error| CaptureError::Io(error.to_string()))
}

pub fn write_packet(writer: &mut impl Write, packet: &StreamPacket) -> Result<(), CaptureError> {
    if packet.data.len() > MAX_PACKET {
        return Err(CaptureError::TooLarge(packet.data.len()));
    }
    let length =
        u32::try_from(packet.data.len()).map_err(|_| CaptureError::TooLarge(packet.data.len()))?;
    let mut record = Vec::with_capacity(16 + packet.data.len());
    record.extend_from_slice(&packet.timestamp_ns.to_le_bytes());
    record.extend_from_slice(&packet.link_type.to_le_bytes());
    record.extend_from_slice(&length.to_le_bytes());
    record.extend_from_slice(&packet.data);
    writer
        .write_all(&record)
        .map_err(|error| CaptureError::Io(error.to_string()))
}

pub struct StreamReader<R> {
    reader: R,
    started: bool,
}

impl<R: Read> StreamReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            started: false,
        }
    }

    pub fn next_packet(&mut self) -> Result<Option<StreamPacket>, CaptureError> {
        let corrupt = |reason: &str| CaptureError::Corrupt {
            segment: "packet stream".to_owned(),
            reason: reason.to_owned(),
        };
        if !self.started {
            let mut magic = [0u8; 8];
            match self.reader.read_exact(&mut magic) {
                Ok(()) if &magic == STREAM_MAGIC => self.started = true,
                Ok(()) => return Err(corrupt("not an svka packet stream")),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(error) => return Err(CaptureError::Io(error.to_string())),
            }
        }
        let mut header = [0u8; 16];
        let mut filled = 0;
        while filled < header.len() {
            match self.reader.read(&mut header[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(CaptureError::Io(error.to_string())),
            }
        }
        if filled == 0 {
            return Ok(None);
        }
        if filled < header.len() {
            return Err(corrupt("packet header truncated"));
        }
        let timestamp_ns =
            u64::from_le_bytes(header[..8].try_into().map_err(|_| corrupt("header"))?);
        let link_type =
            u32::from_le_bytes(header[8..12].try_into().map_err(|_| corrupt("header"))?);
        let length = usize::try_from(u32::from_le_bytes(
            header[12..].try_into().map_err(|_| corrupt("header"))?,
        ))
        .unwrap_or(usize::MAX);
        if length > MAX_PACKET {
            return Err(corrupt("packet longer than 256 KiB"));
        }
        let mut data = vec![0u8; length];
        self.reader
            .read_exact(&mut data)
            .map_err(|_| corrupt("packet truncated"))?;
        Ok(Some(StreamPacket {
            timestamp_ns,
            link_type,
            data,
        }))
    }
}
