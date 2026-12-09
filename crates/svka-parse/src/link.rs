use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::cursor::Cursor;
use crate::{
    Dhcpv4, Dhcpv6, DnsMessage, Icmpv6, MAX_EXTENSION_HEADERS, MAX_VLAN_TAGS, Mac, ParseError,
    parse_dhcpv4, parse_dhcpv6, parse_dns, parse_icmpv6,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArpKind {
    Request,
    Reply,
    GratuitousRequest,
    GratuitousReply,
    Probe,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arp {
    pub kind: ArpKind,
    pub operation: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "message", rename_all = "snake_case")]
pub enum Icmpv4 {
    Redirect {
        code: u8,
        gateway: Ipv4Addr,
        original_destination: Option<Ipv4Addr>,
    },
    Other {
        kind: u8,
        code: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Header {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub ttl: u8,
    pub protocol: u8,
    pub fragment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Header {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub hop_limit: u8,
    pub next_header: u8,
    pub fragment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "application", rename_all = "snake_case")]
pub enum Application {
    Dns(DnsMessage),
    Dhcpv4(Dhcpv4),
    Dhcpv6(Dhcpv6),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum Transport {
    Udp {
        source_port: u16,
        destination_port: u16,
        payload_length: u16,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        application: Option<Box<Application>>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        application_error: Option<ParseError>,
    },
    Tcp {
        source_port: u16,
        destination_port: u16,
        flags: u8,
        payload_length: u16,
    },
    Icmpv4(Icmpv4),
    Icmpv6(Icmpv6),
    Fragment,
    Other {
        protocol: u8,
    },
    Malformed {
        error: ParseError,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "network", rename_all = "snake_case")]
pub enum Network {
    Arp(Arp),
    Ipv4 {
        header: Ipv4Header,
        transport: Transport,
    },
    Ipv6 {
        header: Ipv6Header,
        transport: Transport,
    },
    Other {
        ethertype: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub source_mac: Option<Mac>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub destination_mac: Option<Mac>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub vlans: Vec<u16>,
    pub network: Network,
}

impl Frame {
    #[must_use]
    pub fn transport(&self) -> Option<&Transport> {
        match &self.network {
            Network::Ipv4 { transport, .. } | Network::Ipv6 { transport, .. } => Some(transport),
            _ => None,
        }
    }

    #[must_use]
    pub fn application_error(&self) -> Option<ParseError> {
        match self.transport()? {
            Transport::Udp {
                application_error, ..
            } => *application_error,
            Transport::Malformed { error } => Some(*error),
            _ => None,
        }
    }
}

fn arp(cursor: &mut Cursor<'_>) -> Result<Arp, ParseError> {
    let hardware = cursor.u16()?;
    let protocol = cursor.u16()?;
    let hardware_length = cursor.u8()?;
    let protocol_length = cursor.u8()?;
    if hardware != 1 || protocol != 0x0800 || hardware_length != 6 || protocol_length != 4 {
        return Err(ParseError::BadHardware);
    }
    let operation = cursor.u16()?;
    let sender_mac = cursor.mac()?;
    let sender_ip = cursor.ipv4()?;
    let target_mac = cursor.mac()?;
    let target_ip = cursor.ipv4()?;
    let gratuitous = sender_ip == target_ip;
    let kind = match operation {
        1 if sender_ip.is_unspecified() => ArpKind::Probe,
        1 if gratuitous => ArpKind::GratuitousRequest,
        1 => ArpKind::Request,
        2 if gratuitous => ArpKind::GratuitousReply,
        2 => ArpKind::Reply,
        _ => ArpKind::Other,
    };
    Ok(Arp {
        kind,
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

fn udp(payload: &[u8]) -> Result<Transport, ParseError> {
    let mut cursor = Cursor::new(payload);
    let source_port = cursor.u16()?;
    let destination_port = cursor.u16()?;
    let length = cursor.u16()?;
    cursor.skip(2)?;
    if usize::from(length) < 8 {
        return Err(ParseError::BadLength);
    }
    let available = cursor.rest();
    let body = &available[..available.len().min(usize::from(length) - 8)];
    let ports = [source_port, destination_port];
    let parsed = if ports.contains(&53) || ports.contains(&5353) || ports.contains(&5355) {
        Some(parse_dns(body).map(Application::Dns))
    } else if ports.contains(&67) || ports.contains(&68) {
        Some(parse_dhcpv4(body).map(Application::Dhcpv4))
    } else if ports.contains(&546) || ports.contains(&547) {
        Some(parse_dhcpv6(body).map(Application::Dhcpv6))
    } else {
        None
    };
    let (application, application_error) = match parsed {
        Some(Ok(application)) => (Some(Box::new(application)), None),
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
    };
    Ok(Transport::Udp {
        source_port,
        destination_port,
        payload_length: length - 8,
        application,
        application_error,
    })
}

fn tcp(payload: &[u8]) -> Result<Transport, ParseError> {
    let mut cursor = Cursor::new(payload);
    let source_port = cursor.u16()?;
    let destination_port = cursor.u16()?;
    cursor.skip(8)?;
    let offset = usize::from(cursor.u8()? >> 4) * 4;
    let flags = cursor.u8()?;
    if offset < 20 {
        return Err(ParseError::BadLength);
    }
    let payload_length = u16::try_from(payload.len().saturating_sub(offset)).unwrap_or(u16::MAX);
    Ok(Transport::Tcp {
        source_port,
        destination_port,
        flags,
        payload_length,
    })
}

fn icmpv4(payload: &[u8]) -> Result<Transport, ParseError> {
    let mut cursor = Cursor::new(payload);
    let kind = cursor.u8()?;
    let code = cursor.u8()?;
    cursor.skip(2)?;
    if kind != 5 {
        return Ok(Transport::Icmpv4(Icmpv4::Other { kind, code }));
    }
    let gateway = cursor.ipv4()?;
    let original_destination = cursor
        .rest()
        .get(16..20)
        .map(|bytes| Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
    Ok(Transport::Icmpv4(Icmpv4::Redirect {
        code,
        gateway,
        original_destination,
    }))
}

fn transport(protocol: u8, payload: &[u8]) -> Transport {
    let result = match protocol {
        6 => tcp(payload),
        17 => udp(payload),
        1 => icmpv4(payload),
        58 => parse_icmpv6(payload).map(Transport::Icmpv6),
        _ => Ok(Transport::Other { protocol }),
    };
    result.unwrap_or_else(|error| Transport::Malformed { error })
}

fn ipv4(data: &[u8]) -> Result<Network, ParseError> {
    let mut cursor = Cursor::new(data);
    let first = cursor.u8()?;
    if first >> 4 != 4 {
        return Err(ParseError::BadVersion);
    }
    let header_length = usize::from(first & 0x0f) * 4;
    cursor.skip(1)?;
    let total = usize::from(cursor.u16()?);
    cursor.skip(2)?;
    let fragment_field = cursor.u16()?;
    let ttl = cursor.u8()?;
    let protocol = cursor.u8()?;
    cursor.skip(2)?;
    let source = cursor.ipv4()?;
    let destination = cursor.ipv4()?;
    if header_length < 20 || total < header_length {
        return Err(ParseError::BadLength);
    }
    let end = total.min(data.len());
    let payload = data.get(header_length..end).ok_or(ParseError::Truncated)?;
    let fragment = fragment_field & 0x1fff != 0;
    let header = Ipv4Header {
        source,
        destination,
        ttl,
        protocol,
        fragment,
    };
    let transport = if fragment {
        Transport::Fragment
    } else {
        transport(protocol, payload)
    };
    Ok(Network::Ipv4 { header, transport })
}

fn ipv6(data: &[u8]) -> Result<Network, ParseError> {
    let mut cursor = Cursor::new(data);
    let first = cursor.u8()?;
    if first >> 4 != 6 {
        return Err(ParseError::BadVersion);
    }
    cursor.skip(3)?;
    let payload_length = usize::from(cursor.u16()?);
    let mut next_header = cursor.u8()?;
    let hop_limit = cursor.u8()?;
    let source = cursor.ipv6()?;
    let destination = cursor.ipv6()?;
    let available = cursor.rest();
    let mut body = Cursor::new(&available[..available.len().min(payload_length)]);
    let mut fragment = false;
    let mut seen = 0usize;
    while matches!(next_header, 0 | 43 | 44 | 60) {
        seen += 1;
        if seen > MAX_EXTENSION_HEADERS {
            return Err(ParseError::TooManyHeaders);
        }
        let following = body.u8()?;
        let length = body.u8()?;
        if next_header == 44 {
            let offset = body.u16()?;
            body.skip(4)?;
            if offset & 0xfff8 != 0 {
                fragment = true;
            }
        } else {
            body.skip(usize::from(length) * 8 + 6)?;
        }
        next_header = following;
        if fragment {
            break;
        }
    }
    let header = Ipv6Header {
        source,
        destination,
        hop_limit,
        next_header,
        fragment,
    };
    let transport = if fragment {
        Transport::Fragment
    } else {
        transport(next_header, body.rest())
    };
    Ok(Network::Ipv6 { header, transport })
}

fn network(ethertype: u16, data: &[u8]) -> Result<Network, ParseError> {
    match ethertype {
        0x0806 => arp(&mut Cursor::new(data)).map(Network::Arp),
        0x0800 => ipv4(data),
        0x86dd => ipv6(data),
        _ => Ok(Network::Other { ethertype }),
    }
}

pub fn parse_ethernet(data: &[u8]) -> Result<Frame, ParseError> {
    let mut cursor = Cursor::new(data);
    let destination_mac = cursor.mac()?;
    let source_mac = cursor.mac()?;
    let mut ethertype = cursor.u16()?;
    let mut vlans = Vec::new();
    while matches!(ethertype, 0x8100 | 0x88a8) {
        if vlans.len() >= MAX_VLAN_TAGS {
            return Err(ParseError::TooManyHeaders);
        }
        vlans.push(cursor.u16()? & 0x0fff);
        ethertype = cursor.u16()?;
    }
    Ok(Frame {
        source_mac: Some(source_mac),
        destination_mac: Some(destination_mac),
        vlans,
        network: network(ethertype, cursor.rest())?,
    })
}

pub fn parse_null(data: &[u8]) -> Result<Frame, ParseError> {
    let mut cursor = Cursor::new(data);
    let family = u32::from_le_bytes(cursor.array()?);
    let ethertype = match family {
        2 => 0x0800,
        23 | 24 | 28 | 30 => 0x86dd,
        _ => return Err(ParseError::BadVersion),
    };
    Ok(Frame {
        source_mac: None,
        destination_mac: None,
        vlans: Vec::new(),
        network: network(ethertype, cursor.rest())?,
    })
}
