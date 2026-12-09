use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::types::Family;

pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;
pub const KERNEL_NETWORK_KEYWORD_IPV4: u64 = 0x10;
pub const KERNEL_NETWORK_KEYWORD_IPV6: u64 = 0x20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionAction {
    Connect,
    Accept,
    Disconnect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEvent {
    pub action: ConnectionAction,
    pub pid: u32,
    pub family: Family,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: IpAddr,
    pub remote_port: u16,
    pub observed_100ns: i64,
}

#[must_use]
pub const fn kernel_network_action(event_id: u16) -> Option<(ConnectionAction, Family)> {
    match event_id {
        12 => Some((ConnectionAction::Connect, Family::Ipv4)),
        13 => Some((ConnectionAction::Disconnect, Family::Ipv4)),
        15 => Some((ConnectionAction::Accept, Family::Ipv4)),
        28 => Some((ConnectionAction::Connect, Family::Ipv6)),
        29 => Some((ConnectionAction::Disconnect, Family::Ipv6)),
        31 => Some((ConnectionAction::Accept, Family::Ipv6)),
        _ => None,
    }
}

fn bytes<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn address(data: &[u8], offset: usize, family: Family) -> Option<IpAddr> {
    match family {
        Family::Ipv4 => bytes::<4>(data, offset).map(|raw| IpAddr::V4(Ipv4Addr::from(raw))),
        Family::Ipv6 => bytes::<16>(data, offset).map(|raw| IpAddr::V6(Ipv6Addr::from(raw))),
    }
}

#[must_use]
pub fn decode_kernel_network(
    event_id: u16,
    data: &[u8],
    observed_100ns: i64,
) -> Option<ConnectionEvent> {
    let (action, family) = kernel_network_action(event_id)?;
    let width = match family {
        Family::Ipv4 => 4,
        Family::Ipv6 => 16,
    };
    let pid = u32::from_le_bytes(bytes::<4>(data, 0)?);
    let remote_address = address(data, 8, family)?;
    let local_address = address(data, 8 + width, family)?;
    let ports = 8 + 2 * width;
    let remote_port = u16::from_be_bytes(bytes::<2>(data, ports)?);
    let local_port = u16::from_be_bytes(bytes::<2>(data, ports + 2)?);
    Some(ConnectionEvent {
        action,
        pid,
        family,
        local_address,
        local_port,
        remote_address,
        remote_port,
        observed_100ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_payload() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&4242u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&[192, 0, 2, 10]);
        data.extend_from_slice(&[198, 51, 100, 7]);
        data.extend_from_slice(&443u16.to_be_bytes());
        data.extend_from_slice(&50123u16.to_be_bytes());
        data.extend_from_slice(&[0; 24]);
        data
    }

    #[test]
    fn decodes_an_ipv4_connect() {
        let event = decode_kernel_network(12, &ipv4_payload(), 7).expect("decodes");
        assert_eq!(event.action, ConnectionAction::Connect);
        assert_eq!(event.pid, 4242);
        assert_eq!(
            event.remote_address,
            "192.0.2.10".parse::<IpAddr>().expect("ip")
        );
        assert_eq!(
            event.local_address,
            "198.51.100.7".parse::<IpAddr>().expect("ip")
        );
        assert_eq!((event.remote_port, event.local_port), (443, 50123));
    }

    #[test]
    fn decodes_an_ipv6_accept() {
        let mut data = Vec::new();
        data.extend_from_slice(&9u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().expect("ip").octets());
        data.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().expect("ip").octets());
        data.extend_from_slice(&50000u16.to_be_bytes());
        data.extend_from_slice(&8080u16.to_be_bytes());
        let event = decode_kernel_network(31, &data, 0).expect("decodes");
        assert_eq!(event.action, ConnectionAction::Accept);
        assert_eq!(event.family, Family::Ipv6);
        assert_eq!(event.local_port, 8080);
        assert_eq!(
            event.remote_address,
            "2001:db8::1".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn short_or_unknown_payloads_are_rejected_without_panicking() {
        let data = ipv4_payload();
        for length in 0..20 {
            assert!(decode_kernel_network(12, &data[..length], 0).is_none());
        }
        assert!(decode_kernel_network(12, &data[..20], 0).is_some());
        assert!(decode_kernel_network(10, &data, 0).is_none());
        assert!(decode_kernel_network(28, &data[..43], 0).is_none());
    }
}
