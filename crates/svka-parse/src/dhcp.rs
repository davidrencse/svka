use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::cursor::Cursor;
use crate::{MAX_ADDRESSES, MAX_OPTIONS, Mac, ParseError, hex, text};

const COOKIE: u32 = 0x6382_5363;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClasslessRoute {
    pub destination: Ipv4Addr,
    pub prefix_length: u8,
    pub router: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcpv4 {
    pub op: u8,
    pub transaction_id: u32,
    pub client_mac: Option<Mac>,
    pub client_address: Ipv4Addr,
    pub your_address: Ipv4Addr,
    pub server_address: Ipv4Addr,
    pub relay_address: Ipv4Addr,
    pub message_type: Option<u8>,
    pub server_identifier: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain_name: Option<String>,
    pub domain_search_length: Option<u16>,
    pub classless_routes: Vec<ClasslessRoute>,
    pub wpad: Option<String>,
    pub lease_seconds: Option<u32>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub option_codes: Vec<u8>,
}

impl Dhcpv4 {
    #[must_use]
    pub fn message_name(&self) -> &'static str {
        match self.message_type {
            Some(1) => "discover",
            Some(2) => "offer",
            Some(3) => "request",
            Some(4) => "decline",
            Some(5) => "ack",
            Some(6) => "nak",
            Some(7) => "release",
            Some(8) => "inform",
            Some(_) => "other",
            None => "bootp",
        }
    }
}

fn addresses(data: &[u8]) -> Result<Vec<Ipv4Addr>, ParseError> {
    if !data.len().is_multiple_of(4) {
        return Err(ParseError::BadOption);
    }
    Ok(data
        .chunks_exact(4)
        .take(MAX_ADDRESSES)
        .map(|chunk| Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]))
        .collect())
}

fn single(data: &[u8]) -> Result<Ipv4Addr, ParseError> {
    match data {
        [a, b, c, d] => Ok(Ipv4Addr::new(*a, *b, *c, *d)),
        _ => Err(ParseError::BadOption),
    }
}

fn classless(data: &[u8]) -> Result<Vec<ClasslessRoute>, ParseError> {
    let mut cursor = Cursor::new(data);
    let mut routes = Vec::new();
    while cursor.remaining() > 0 {
        let prefix_length = cursor.u8()?;
        if prefix_length > 32 {
            return Err(ParseError::BadOption);
        }
        let significant = usize::from(prefix_length.div_ceil(8));
        let mut destination = [0u8; 4];
        destination[..significant].copy_from_slice(cursor.take(significant)?);
        let gateway = cursor.ipv4()?;
        if routes.len() < MAX_ADDRESSES {
            routes.push(ClasslessRoute {
                destination: Ipv4Addr::from(destination),
                prefix_length,
                router: gateway,
            });
        }
    }
    Ok(routes)
}

pub fn parse_dhcpv4(payload: &[u8]) -> Result<Dhcpv4, ParseError> {
    let mut cursor = Cursor::new(payload);
    let op = cursor.u8()?;
    let hardware_type = cursor.u8()?;
    let hardware_length = cursor.u8()?;
    cursor.skip(1)?;
    let transaction_id = cursor.u32()?;
    cursor.skip(4)?;
    let client_address = cursor.ipv4()?;
    let your_address = cursor.ipv4()?;
    let server_address = cursor.ipv4()?;
    let relay_address = cursor.ipv4()?;
    let hardware = cursor.take(16)?;
    let client_mac = if hardware_type == 1 && hardware_length == 6 {
        let mut bytes = [0u8; 6];
        bytes.copy_from_slice(&hardware[..6]);
        Some(Mac(bytes))
    } else {
        None
    };
    cursor.skip(192)?;
    if cursor.u32()? != COOKIE {
        return Err(ParseError::BadCookie);
    }
    let mut message = Dhcpv4 {
        op,
        transaction_id,
        client_mac,
        client_address,
        your_address,
        server_address,
        relay_address,
        message_type: None,
        server_identifier: None,
        routers: Vec::new(),
        dns_servers: Vec::new(),
        domain_name: None,
        domain_search_length: None,
        classless_routes: Vec::new(),
        wpad: None,
        lease_seconds: None,
        subnet_mask: None,
        option_codes: Vec::new(),
    };
    while cursor.remaining() > 0 {
        let code = cursor.u8()?;
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let length = cursor.u8()?;
        let data = cursor.take(usize::from(length))?;
        if message.option_codes.len() >= MAX_OPTIONS {
            return Err(ParseError::TooManyRecords);
        }
        message.option_codes.push(code);
        match code {
            1 => message.subnet_mask = Some(single(data)?),
            3 => message.routers = addresses(data)?,
            6 => message.dns_servers = addresses(data)?,
            15 => message.domain_name = Some(text(data).trim_end_matches("\\000").to_owned()),
            51 => {
                message.lease_seconds = Some(u32::from_be_bytes(
                    data.try_into().map_err(|_| ParseError::BadOption)?,
                ));
            }
            53 => match data {
                [kind] => message.message_type = Some(*kind),
                _ => return Err(ParseError::BadOption),
            },
            54 => message.server_identifier = Some(single(data)?),
            119 => message.domain_search_length = Some(u16::from(length)),
            121 => message.classless_routes = classless(data)?,
            252 => message.wpad = Some(text(data).trim_end_matches("\\000").to_owned()),
            _ => {}
        }
    }
    Ok(message)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcpv6 {
    pub message_type: u8,
    pub transaction_id: u32,
    pub client_id: Option<String>,
    pub server_id: Option<String>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub domain_search_length: Option<u16>,
    pub option_codes: Vec<u16>,
}

pub fn parse_dhcpv6(payload: &[u8]) -> Result<Dhcpv6, ParseError> {
    let mut cursor = Cursor::new(payload);
    let message_type = cursor.u8()?;
    if matches!(message_type, 12 | 13) {
        return Err(ParseError::BadVersion);
    }
    let id = cursor.array::<3>()?;
    let mut message = Dhcpv6 {
        message_type,
        transaction_id: u32::from_be_bytes([0, id[0], id[1], id[2]]),
        client_id: None,
        server_id: None,
        dns_servers: Vec::new(),
        domain_search_length: None,
        option_codes: Vec::new(),
    };
    while cursor.remaining() > 0 {
        let code = cursor.u16()?;
        let length = cursor.u16()?;
        let data = cursor.take(usize::from(length))?;
        if message.option_codes.len() >= MAX_OPTIONS {
            return Err(ParseError::TooManyRecords);
        }
        message.option_codes.push(code);
        match code {
            1 => message.client_id = Some(hex(&data[..data.len().min(32)])),
            2 => message.server_id = Some(hex(&data[..data.len().min(32)])),
            23 => {
                if !data.len().is_multiple_of(16) {
                    return Err(ParseError::BadOption);
                }
                message.dns_servers = data
                    .chunks_exact(16)
                    .take(MAX_ADDRESSES)
                    .map(|chunk| {
                        let mut bytes = [0u8; 16];
                        bytes.copy_from_slice(chunk);
                        Ipv6Addr::from(bytes)
                    })
                    .collect();
            }
            24 => message.domain_search_length = Some(length),
            _ => {}
        }
    }
    Ok(message)
}
