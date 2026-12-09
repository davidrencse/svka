use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::cursor::Cursor;
use crate::{MAX_DNS_QUESTIONS, MAX_DNS_RECORDS, MAX_NAME_BYTES, MAX_NAME_JUMPS, ParseError, hex};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
    pub record_type: u16,
    pub class: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RecordData {
    A { address: Ipv4Addr },
    Aaaa { address: Ipv6Addr },
    Cname { name: String },
    Ns { name: String },
    Ptr { name: String },
    Opt { udp_payload_size: u16 },
    Other { length: u16, prefix: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authority: Vec<DnsRecord>,
    pub additional: Vec<DnsRecord>,
    pub records_declared: u32,
}

impl DnsMessage {
    #[must_use]
    pub fn authoritative(&self) -> bool {
        self.flags & 0x0400 != 0
    }

    #[must_use]
    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    #[must_use]
    pub fn recursion_desired(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    #[must_use]
    pub fn recursion_available(&self) -> bool {
        self.flags & 0x0080 != 0
    }

    #[must_use]
    pub fn authentic_data(&self) -> bool {
        self.flags & 0x0020 != 0
    }
}

fn name(message: &[u8], start: usize) -> Result<(String, usize), ParseError> {
    let mut out = String::new();
    let mut position = start;
    let mut end = None;
    let mut jumps = 0usize;
    let mut wire_length = 1usize;
    loop {
        let length = *message.get(position).ok_or(ParseError::Truncated)?;
        match length & 0xc0 {
            0x00 => {
                if length == 0 {
                    let after = end.unwrap_or(position + 1);
                    if out.is_empty() {
                        out.push('.');
                    }
                    return Ok((out, after));
                }
                let label_start = position + 1;
                let label = message
                    .get(label_start..label_start + usize::from(length))
                    .ok_or(ParseError::Truncated)?;
                wire_length += 1 + usize::from(length);
                if wire_length > MAX_NAME_BYTES {
                    return Err(ParseError::NameTooLong);
                }
                for byte in label {
                    match byte {
                        b'.' | b'\\' => {
                            out.push('\\');
                            out.push(char::from(*byte));
                        }
                        byte if byte.is_ascii_graphic() => {
                            out.push(char::from(byte.to_ascii_lowercase()));
                        }
                        byte => {
                            out.push('\\');
                            out.push(char::from(b'0' + byte / 100));
                            out.push(char::from(b'0' + byte / 10 % 10));
                            out.push(char::from(b'0' + byte % 10));
                        }
                    }
                }
                out.push('.');
                position = label_start + usize::from(length);
            }
            0xc0 => {
                let low = *message.get(position + 1).ok_or(ParseError::Truncated)?;
                let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                if end.is_none() {
                    end = Some(position + 2);
                }
                jumps += 1;
                if jumps > MAX_NAME_JUMPS || target >= position {
                    return Err(ParseError::NameLoop);
                }
                position = target;
            }
            _ => return Err(ParseError::BadOption),
        }
    }
}

fn record(message: &[u8], cursor: &mut Cursor<'_>) -> Result<DnsRecord, ParseError> {
    let (owner, after) = name(message, cursor.position())?;
    cursor.skip(after - cursor.position())?;
    let record_type = cursor.u16()?;
    let class = cursor.u16()?;
    let ttl = cursor.u32()?;
    let length = cursor.u16()?;
    let start = cursor.position();
    let rdata = cursor.take(usize::from(length))?;
    let data = match record_type {
        1 if rdata.len() == 4 => RecordData::A {
            address: Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]),
        },
        28 if rdata.len() == 16 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(rdata);
            RecordData::Aaaa {
                address: Ipv6Addr::from(bytes),
            }
        }
        1 | 28 => return Err(ParseError::BadLength),
        5 | 2 | 12 => {
            let (target, target_end) = name(message, start)?;
            if target_end > start + usize::from(length) {
                return Err(ParseError::BadLength);
            }
            match record_type {
                5 => RecordData::Cname { name: target },
                2 => RecordData::Ns { name: target },
                _ => RecordData::Ptr { name: target },
            }
        }
        41 => RecordData::Opt {
            udp_payload_size: class,
        },
        _ => RecordData::Other {
            length,
            prefix: hex(&rdata[..rdata.len().min(32)]),
        },
    };
    Ok(DnsRecord {
        name: owner,
        record_type,
        class,
        ttl,
        data,
    })
}

pub fn parse_dns(message: &[u8]) -> Result<DnsMessage, ParseError> {
    let mut cursor = Cursor::new(message);
    let id = cursor.u16()?;
    let flags = cursor.u16()?;
    let counts = [cursor.u16()?, cursor.u16()?, cursor.u16()?, cursor.u16()?];
    let records_declared = counts.iter().map(|count| u32::from(*count)).sum();
    if usize::from(counts[0]) > MAX_DNS_QUESTIONS {
        return Err(ParseError::TooManyRecords);
    }
    let mut questions = Vec::with_capacity(usize::from(counts[0]));
    for _ in 0..counts[0] {
        let (question_name, after) = name(message, cursor.position())?;
        cursor.skip(after - cursor.position())?;
        questions.push(DnsQuestion {
            name: question_name,
            record_type: cursor.u16()?,
            class: cursor.u16()?,
        });
    }
    let mut sections: [Vec<DnsRecord>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut parsed = 0usize;
    for (section, count) in sections.iter_mut().zip(&counts[1..]) {
        for _ in 0..*count {
            parsed += 1;
            if parsed > MAX_DNS_RECORDS {
                return Err(ParseError::TooManyRecords);
            }
            section.push(record(message, &mut cursor)?);
        }
    }
    let [answers, authority, additional] = sections;
    Ok(DnsMessage {
        id,
        flags,
        response: flags & 0x8000 != 0,
        opcode: u8::try_from((flags >> 11) & 0x0f).unwrap_or(0),
        rcode: u8::try_from(flags & 0x000f).unwrap_or(0),
        questions,
        answers,
        authority,
        additional,
        records_declared,
    })
}
