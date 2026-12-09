mod capture;
mod cursor;
mod dhcp;
mod dns;
mod link;
mod ndp;

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

pub use capture::{
    CaptureReader, CapturedPacket, LinkType, MAX_CAPTURED_PACKET, MAX_INTERFACES, write_pcap,
};
pub use dhcp::{ClasslessRoute, Dhcpv4, Dhcpv6, parse_dhcpv4, parse_dhcpv6};
pub use dns::{DnsMessage, DnsQuestion, DnsRecord, RecordData, parse_dns};
pub use link::{
    Application, Arp, ArpKind, Frame, Icmpv4, Ipv4Header, Ipv6Header, Network, Transport,
    parse_ethernet, parse_null,
};
pub use ndp::{Icmpv6, NdpOption, PrefixInfo, RouterPreference, parse_icmpv6};

pub const MAX_DNS_RECORDS: usize = 64;
pub const MAX_DNS_QUESTIONS: usize = 8;
pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_NAME_JUMPS: usize = 16;
pub const MAX_OPTIONS: usize = 64;
pub const MAX_ADDRESSES: usize = 16;
pub const MAX_EXTENSION_HEADERS: usize = 8;
pub const MAX_VLAN_TAGS: usize = 2;
pub const MAX_TEXT_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseError {
    Truncated,
    BadVersion,
    BadLength,
    BadHardware,
    BadCookie,
    BadOption,
    NameLoop,
    NameTooLong,
    TooManyRecords,
    TooManyHeaders,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Truncated => "truncated",
            Self::BadVersion => "bad_version",
            Self::BadLength => "bad_length",
            Self::BadHardware => "bad_hardware",
            Self::BadCookie => "bad_cookie",
            Self::BadOption => "bad_option",
            Self::NameLoop => "name_loop",
            Self::NameTooLong => "name_too_long",
            Self::TooManyRecords => "too_many_records",
            Self::TooManyHeaders => "too_many_headers",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Mac(pub [u8; 6]);

impl Mac {
    #[must_use]
    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xff; 6]
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    #[must_use]
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                formatter.write_str(":")?;
            }
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl From<Mac> for String {
    fn from(value: Mac) -> Self {
        value.to_string()
    }
}

impl TryFrom<String> for Mac {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut bytes = [0u8; 6];
        let mut parts = value.split([':', '-']);
        for byte in &mut bytes {
            let part = parts.next().ok_or(ParseError::BadLength)?;
            if part.len() != 2 {
                return Err(ParseError::BadLength);
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| ParseError::BadLength)?;
        }
        if parts.next().is_some() {
            return Err(ParseError::BadLength);
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseCounters {
    pub parsed: u64,
    pub failed: BTreeMap<ParseError, u64>,
    pub application_failed: BTreeMap<ParseError, u64>,
}

impl ParseCounters {
    pub fn record(&mut self, result: &Result<Frame, ParseError>) {
        match result {
            Ok(frame) => {
                self.parsed += 1;
                if let Some(error) = frame.application_error() {
                    *self.application_failed.entry(error).or_default() += 1;
                }
            }
            Err(error) => *self.failed.entry(*error).or_default() += 1,
        }
    }
}

pub(crate) fn text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes.iter().take(MAX_TEXT_BYTES) {
        if byte.is_ascii_graphic() || *byte == b' ' {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "\\{byte:03}");
        }
    }
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(MAX_TEXT_BYTES) * 2);
    for byte in bytes.iter().take(MAX_TEXT_BYTES) {
        out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    out
}
