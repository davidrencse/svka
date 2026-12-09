use serde::{Deserialize, Serialize};

use crate::{Frame, ParseError, parse_ethernet, parse_null};

pub const MAX_CAPTURED_PACKET: usize = 262_144;
pub const MAX_INTERFACES: usize = 64;
const PCAP_MICROS: u32 = 0xa1b2_c3d4;
const PCAP_NANOS: u32 = 0xa1b2_3c4d;
const SECTION_HEADER: u32 = 0x0a0d_0d0a;
const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkType {
    Ethernet,
    Null,
    Raw,
    Other(u16),
}

impl LinkType {
    #[must_use]
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Ethernet,
            0 => Self::Null,
            101 | 12 | 14 => Self::Raw,
            other => Self::Other(u16::try_from(other & 0xffff).unwrap_or(u16::MAX)),
        }
    }

    pub fn parse(self, data: &[u8]) -> Result<Frame, ParseError> {
        match self {
            Self::Ethernet => parse_ethernet(data),
            Self::Null => parse_null(data),
            Self::Raw => {
                let family: u32 = match data.first().map(|byte| byte >> 4) {
                    Some(4) => 2,
                    Some(6) => 24,
                    _ => return Err(ParseError::BadVersion),
                };
                let mut framed = family.to_le_bytes().to_vec();
                framed.extend_from_slice(data);
                parse_null(&framed)
            }
            Self::Other(_) => Err(ParseError::BadVersion),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedPacket {
    pub interface: u32,
    pub link: LinkType,
    pub timestamp_ns: u64,
    pub original_length: u32,
    pub data: Vec<u8>,
}

enum Format {
    Pcap {
        big_endian: bool,
        nanos: bool,
        link: LinkType,
    },
    PcapNg {
        big_endian: bool,
        interfaces: Vec<(LinkType, u64)>,
    },
}

pub struct CaptureReader<'a> {
    data: &'a [u8],
    position: usize,
    format: Format,
    failed: bool,
}

fn u16_at(data: &[u8], offset: usize, big_endian: bool) -> Result<u16, ParseError> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ParseError::Truncated)?;
    Ok(if big_endian {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    })
}

fn u32_at(data: &[u8], offset: usize, big_endian: bool) -> Result<u32, ParseError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ParseError::Truncated)?;
    Ok(if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}

fn resolution(options: &[u8], big_endian: bool) -> u64 {
    let mut position = 0;
    while position + 4 <= options.len() {
        let Ok(code) = u16_at(options, position, big_endian) else {
            break;
        };
        let Ok(length) = u16_at(options, position + 2, big_endian) else {
            break;
        };
        let length = usize::from(length);
        if code == 0 {
            break;
        }
        if code == 9 && length == 1 {
            let Some(value) = options.get(position + 4) else {
                break;
            };
            let exponent = u32::from(value & 0x7f);
            return if value & 0x80 == 0 {
                10u64.checked_pow(exponent).unwrap_or(1_000_000)
            } else {
                1u64.checked_shl(exponent).unwrap_or(1_000_000)
            };
        }
        position += 4 + length.div_ceil(4) * 4;
    }
    1_000_000
}

impl<'a> CaptureReader<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, ParseError> {
        let little = u32_at(data, 0, false)?;
        let big = u32_at(data, 0, true)?;
        if little == SECTION_HEADER {
            let order = u32_at(data, 8, false)?;
            let big_endian = match order {
                BYTE_ORDER_MAGIC => false,
                _ if u32_at(data, 8, true)? == BYTE_ORDER_MAGIC => true,
                _ => return Err(ParseError::BadVersion),
            };
            return Ok(Self {
                data,
                position: 0,
                format: Format::PcapNg {
                    big_endian,
                    interfaces: Vec::new(),
                },
                failed: false,
            });
        }
        let (big_endian, nanos) = match (little, big) {
            (PCAP_MICROS, _) => (false, false),
            (PCAP_NANOS, _) => (false, true),
            (_, PCAP_MICROS) => (true, false),
            (_, PCAP_NANOS) => (true, true),
            _ => return Err(ParseError::BadVersion),
        };
        let link = LinkType::from_code(u32_at(data, 20, big_endian)? & 0x0fff_ffff);
        Ok(Self {
            data,
            position: 24,
            format: Format::Pcap {
                big_endian,
                nanos,
                link,
            },
            failed: false,
        })
    }

    fn next_pcap(&mut self) -> Result<Option<CapturedPacket>, ParseError> {
        let Format::Pcap {
            big_endian,
            nanos,
            link,
        } = self.format
        else {
            return Err(ParseError::BadVersion);
        };
        if self.position >= self.data.len() {
            return Ok(None);
        }
        let seconds = u64::from(u32_at(self.data, self.position, big_endian)?);
        let fraction = u64::from(u32_at(self.data, self.position + 4, big_endian)?);
        let captured = usize::try_from(u32_at(self.data, self.position + 8, big_endian)?)
            .map_err(|_| ParseError::BadLength)?;
        let original_length = u32_at(self.data, self.position + 12, big_endian)?;
        if captured > MAX_CAPTURED_PACKET {
            return Err(ParseError::BadLength);
        }
        let start = self.position + 16;
        let data = self
            .data
            .get(start..start + captured)
            .ok_or(ParseError::Truncated)?;
        self.position = start + captured;
        let fraction_ns = if nanos { fraction } else { fraction * 1_000 };
        Ok(Some(CapturedPacket {
            interface: 0,
            link,
            timestamp_ns: seconds
                .saturating_mul(1_000_000_000)
                .saturating_add(fraction_ns),
            original_length,
            data: data.to_vec(),
        }))
    }

    fn next_pcapng(&mut self) -> Result<Option<CapturedPacket>, ParseError> {
        loop {
            if self.position >= self.data.len() {
                return Ok(None);
            }
            let Format::PcapNg {
                big_endian,
                interfaces,
            } = &mut self.format
            else {
                return Err(ParseError::BadVersion);
            };
            let big_endian = *big_endian;
            let block_type = u32_at(self.data, self.position, big_endian)?;
            let length = usize::try_from(u32_at(self.data, self.position + 4, big_endian)?)
                .map_err(|_| ParseError::BadLength)?;
            if length < 12 || !length.is_multiple_of(4) || length > MAX_CAPTURED_PACKET + 4096 {
                return Err(ParseError::BadLength);
            }
            let block = self
                .data
                .get(self.position..self.position + length)
                .ok_or(ParseError::Truncated)?;
            self.position += length;
            let body = &block[8..length - 4];
            match block_type {
                SECTION_HEADER => interfaces.clear(),
                1 => {
                    if interfaces.len() >= MAX_INTERFACES {
                        return Err(ParseError::TooManyHeaders);
                    }
                    let link = LinkType::from_code(u32::from(u16_at(body, 0, big_endian)?));
                    let per_second = resolution(body.get(8..).unwrap_or(&[]), big_endian);
                    interfaces.push((link, per_second));
                }
                6 => {
                    let interface = u32_at(body, 0, big_endian)?;
                    let high = u64::from(u32_at(body, 4, big_endian)?);
                    let low = u64::from(u32_at(body, 8, big_endian)?);
                    let captured = usize::try_from(u32_at(body, 12, big_endian)?)
                        .map_err(|_| ParseError::BadLength)?;
                    let original_length = u32_at(body, 16, big_endian)?;
                    let data = body.get(20..20 + captured).ok_or(ParseError::Truncated)?;
                    let (link, per_second) = *interfaces
                        .get(usize::try_from(interface).map_err(|_| ParseError::BadLength)?)
                        .ok_or(ParseError::BadOption)?;
                    let ticks = (high << 32) | low;
                    let per_second = per_second.max(1);
                    let seconds = ticks / per_second;
                    let remainder = ticks % per_second;
                    let fraction_ns = u64::try_from(
                        u128::from(remainder) * 1_000_000_000 / u128::from(per_second),
                    )
                    .unwrap_or(0);
                    return Ok(Some(CapturedPacket {
                        interface,
                        link,
                        timestamp_ns: seconds
                            .saturating_mul(1_000_000_000)
                            .saturating_add(fraction_ns),
                        original_length,
                        data: data.to_vec(),
                    }));
                }
                3 => {
                    let (link, _) = *interfaces.first().ok_or(ParseError::BadOption)?;
                    let original_length = u32_at(body, 0, big_endian)?;
                    let available = body.len() - 4;
                    let captured =
                        available.min(usize::try_from(original_length).unwrap_or(available));
                    return Ok(Some(CapturedPacket {
                        interface: 0,
                        link,
                        timestamp_ns: 0,
                        original_length,
                        data: body[4..4 + captured].to_vec(),
                    }));
                }
                _ => {}
            }
        }
    }
}

impl Iterator for CaptureReader<'_> {
    type Item = Result<CapturedPacket, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let result = match self.format {
            Format::Pcap { .. } => self.next_pcap(),
            Format::PcapNg { .. } => self.next_pcapng(),
        };
        match result {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => None,
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

#[must_use]
pub fn write_pcap(packets: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PCAP_NANOS.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (timestamp_ns, data) in packets {
        let seconds = u32::try_from(timestamp_ns / 1_000_000_000).unwrap_or(u32::MAX);
        let nanos = u32::try_from(timestamp_ns % 1_000_000_000).unwrap_or(0);
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&seconds.to_le_bytes());
        out.extend_from_slice(&nanos.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}
