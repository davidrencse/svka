use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::cursor::Cursor;
use crate::{MAX_ADDRESSES, MAX_OPTIONS, Mac, ParseError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterPreference {
    Low,
    Medium,
    High,
    Reserved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixInfo {
    pub prefix: Ipv6Addr,
    pub prefix_length: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_seconds: u32,
    pub preferred_seconds: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "option", rename_all = "snake_case")]
pub enum NdpOption {
    SourceLinkAddress {
        mac: Mac,
    },
    TargetLinkAddress {
        mac: Mac,
    },
    Prefix(PrefixInfo),
    Mtu {
        mtu: u32,
    },
    RecursiveDns {
        lifetime_seconds: u32,
        servers: Vec<Ipv6Addr>,
    },
    DnsSearchList {
        length: u16,
    },
    Other {
        kind: u8,
        length: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "message", rename_all = "snake_case")]
pub enum Icmpv6 {
    RouterSolicitation {
        options: Vec<NdpOption>,
    },
    RouterAdvertisement {
        current_hop_limit: u8,
        managed: bool,
        other: bool,
        preference: RouterPreference,
        router_lifetime_seconds: u16,
        reachable_millis: u32,
        retransmit_millis: u32,
        options: Vec<NdpOption>,
    },
    NeighborSolicitation {
        target: Ipv6Addr,
        options: Vec<NdpOption>,
    },
    NeighborAdvertisement {
        router: bool,
        solicited: bool,
        override_flag: bool,
        target: Ipv6Addr,
        options: Vec<NdpOption>,
    },
    Redirect {
        target: Ipv6Addr,
        destination: Ipv6Addr,
        options: Vec<NdpOption>,
    },
    Other {
        kind: u8,
        code: u8,
    },
}

impl Icmpv6 {
    #[must_use]
    pub fn options(&self) -> &[NdpOption] {
        match self {
            Self::RouterSolicitation { options }
            | Self::RouterAdvertisement { options, .. }
            | Self::NeighborSolicitation { options, .. }
            | Self::NeighborAdvertisement { options, .. }
            | Self::Redirect { options, .. } => options,
            Self::Other { .. } => &[],
        }
    }

    #[must_use]
    pub fn link_address(&self) -> Option<Mac> {
        self.options().iter().find_map(|option| match option {
            NdpOption::SourceLinkAddress { mac } | NdpOption::TargetLinkAddress { mac } => {
                Some(*mac)
            }
            _ => None,
        })
    }
}

fn mac_option(data: &[u8]) -> Result<Mac, ParseError> {
    let bytes: [u8; 6] = data
        .get(..6)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ParseError::BadOption)?;
    Ok(Mac(bytes))
}

fn option(kind: u8, data: &[u8]) -> Result<NdpOption, ParseError> {
    let length = u16::try_from(data.len() + 2).map_err(|_| ParseError::BadOption)?;
    let mut cursor = Cursor::new(data);
    Ok(match kind {
        1 => NdpOption::SourceLinkAddress {
            mac: mac_option(data)?,
        },
        2 => NdpOption::TargetLinkAddress {
            mac: mac_option(data)?,
        },
        3 => {
            let prefix_length = cursor.u8()?;
            let flags = cursor.u8()?;
            let valid_seconds = cursor.u32()?;
            let preferred_seconds = cursor.u32()?;
            cursor.skip(4)?;
            let prefix = cursor.ipv6()?;
            if prefix_length > 128 {
                return Err(ParseError::BadOption);
            }
            NdpOption::Prefix(PrefixInfo {
                prefix,
                prefix_length,
                on_link: flags & 0x80 != 0,
                autonomous: flags & 0x40 != 0,
                valid_seconds,
                preferred_seconds,
            })
        }
        5 => {
            cursor.skip(2)?;
            NdpOption::Mtu { mtu: cursor.u32()? }
        }
        25 => {
            cursor.skip(2)?;
            let lifetime_seconds = cursor.u32()?;
            let rest = cursor.rest();
            if !rest.len().is_multiple_of(16) {
                return Err(ParseError::BadOption);
            }
            let servers = rest
                .chunks_exact(16)
                .take(MAX_ADDRESSES)
                .map(|chunk| {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(chunk);
                    Ipv6Addr::from(bytes)
                })
                .collect();
            NdpOption::RecursiveDns {
                lifetime_seconds,
                servers,
            }
        }
        31 => NdpOption::DnsSearchList { length },
        _ => NdpOption::Other { kind, length },
    })
}

fn options(cursor: &mut Cursor<'_>) -> Result<Vec<NdpOption>, ParseError> {
    let mut out = Vec::new();
    while cursor.remaining() > 0 {
        let kind = cursor.u8()?;
        let units = cursor.u8()?;
        if units == 0 {
            return Err(ParseError::BadOption);
        }
        let data = cursor.take(usize::from(units) * 8 - 2)?;
        if out.len() >= MAX_OPTIONS {
            return Err(ParseError::TooManyRecords);
        }
        out.push(option(kind, data)?);
    }
    Ok(out)
}

pub fn parse_icmpv6(message: &[u8]) -> Result<Icmpv6, ParseError> {
    let mut cursor = Cursor::new(message);
    let kind = cursor.u8()?;
    let code = cursor.u8()?;
    cursor.skip(2)?;
    Ok(match kind {
        133 => {
            cursor.skip(4)?;
            Icmpv6::RouterSolicitation {
                options: options(&mut cursor)?,
            }
        }
        134 => {
            let current_hop_limit = cursor.u8()?;
            let flags = cursor.u8()?;
            let router_lifetime_seconds = cursor.u16()?;
            let reachable_millis = cursor.u32()?;
            let retransmit_millis = cursor.u32()?;
            Icmpv6::RouterAdvertisement {
                current_hop_limit,
                managed: flags & 0x80 != 0,
                other: flags & 0x40 != 0,
                preference: match (flags >> 3) & 0x03 {
                    0 => RouterPreference::Medium,
                    1 => RouterPreference::High,
                    3 => RouterPreference::Low,
                    _ => RouterPreference::Reserved,
                },
                router_lifetime_seconds,
                reachable_millis,
                retransmit_millis,
                options: options(&mut cursor)?,
            }
        }
        135 => {
            cursor.skip(4)?;
            let target = cursor.ipv6()?;
            Icmpv6::NeighborSolicitation {
                target,
                options: options(&mut cursor)?,
            }
        }
        136 => {
            let flags = cursor.u8()?;
            cursor.skip(3)?;
            let target = cursor.ipv6()?;
            Icmpv6::NeighborAdvertisement {
                router: flags & 0x80 != 0,
                solicited: flags & 0x40 != 0,
                override_flag: flags & 0x20 != 0,
                target,
                options: options(&mut cursor)?,
            }
        }
        137 => {
            cursor.skip(4)?;
            let target = cursor.ipv6()?;
            let destination = cursor.ipv6()?;
            Icmpv6::Redirect {
                target,
                destination,
                options: options(&mut cursor)?,
            }
        }
        _ => Icmpv6::Other { kind, code },
    })
}
