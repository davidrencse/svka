use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::types::Family;

pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;
pub const KERNEL_NETWORK_KEYWORD_IPV4: u64 = 0x10;
pub const KERNEL_NETWORK_KEYWORD_IPV6: u64 = 0x20;
pub const DNS_CLIENT_PROVIDER: u128 = 0x1c95_126e_7eea_49a9_a3fe_a378_b03d_db4d;
pub const DNS_QUERY_COMPLETED: u16 = 3008;
pub const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;
pub const KERNEL_PROCESS_KEYWORD_PROCESS: u64 = 0x10;
pub const PROCESS_START: u16 = 1;
pub const PROCESS_STOP: u16 = 2;
const MAX_TEXT_UNITS: usize = 4096;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsQueryEvent {
    pub pid: u32,
    pub name: String,
    pub query_type: u32,
    pub options: u64,
    pub status: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<String>,
    pub observed_100ns: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessStartEvent {
    pub pid: u32,
    pub creation_100ns: u64,
    pub parent_pid: u32,
    pub session_id: u32,
    pub image_name: String,
    pub observed_100ns: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessStopEvent {
    pub pid: u32,
    pub creation_100ns: u64,
    pub exit_100ns: u64,
    pub exit_code: u32,
    pub observed_100ns: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum TraceEvent {
    Connection(ConnectionEvent),
    DnsQuery(DnsQueryEvent),
    ProcessStart(ProcessStartEvent),
    ProcessStop(ProcessStopEvent),
}

fn number<const N: usize>(value: Option<Vec<u8>>) -> Option<[u8; N]> {
    let value = value?;
    bytes::<N>(&value, 0)
}

#[must_use]
pub fn decode_kernel_process(
    event_id: u16,
    property: &dyn Fn(&str) -> Option<Vec<u8>>,
    observed_100ns: i64,
) -> Option<TraceEvent> {
    if event_id != PROCESS_START && event_id != PROCESS_STOP {
        return None;
    }
    let pid = u32::from_le_bytes(number::<4>(property("ProcessID"))?);
    let creation_100ns = u64::from_le_bytes(number::<8>(property("CreateTime"))?);
    if event_id == PROCESS_START {
        let image = property("ImageName")?;
        let (image_name, _) = text(&image, 0)?;
        return Some(TraceEvent::ProcessStart(ProcessStartEvent {
            pid,
            creation_100ns,
            parent_pid: u32::from_le_bytes(number::<4>(property("ParentProcessID"))?),
            session_id: u32::from_le_bytes(number::<4>(property("SessionID"))?),
            image_name,
            observed_100ns,
        }));
    }
    Some(TraceEvent::ProcessStop(ProcessStopEvent {
        pid,
        creation_100ns,
        exit_100ns: u64::from_le_bytes(number::<8>(property("ExitTime"))?),
        exit_code: u32::from_le_bytes(number::<4>(property("ExitCode"))?),
        observed_100ns,
    }))
}

fn text(data: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut position = offset;
    loop {
        let unit = u16::from_le_bytes(bytes::<2>(data, position)?);
        position = position.checked_add(2)?;
        if unit == 0 {
            break;
        }
        if units.len() >= MAX_TEXT_UNITS {
            return None;
        }
        units.push(unit);
    }
    Some((String::from_utf16_lossy(&units), position))
}

#[must_use]
pub fn decode_dns_query(
    event_id: u16,
    pid: u32,
    data: &[u8],
    observed_100ns: i64,
) -> Option<DnsQueryEvent> {
    if event_id != DNS_QUERY_COMPLETED {
        return None;
    }
    let (name, offset) = text(data, 0)?;
    let query_type = u32::from_le_bytes(bytes::<4>(data, offset)?);
    let options = u64::from_le_bytes(bytes::<8>(data, offset + 4)?);
    let status = u32::from_le_bytes(bytes::<4>(data, offset + 12)?);
    let results = match text(data, offset + 16) {
        Some((value, _)) => value
            .split(';')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    };
    Some(DnsQueryEvent {
        pid,
        name,
        query_type,
        options,
        status,
        results,
        observed_100ns,
    })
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

    fn wide(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn decodes_a_completed_dns_query() {
        let mut data = wide("example.com");
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0x4000u64.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&wide("192.0.2.1;192.0.2.2;"));
        let event = decode_dns_query(3008, 77, &data, 5).expect("decodes");
        assert_eq!(event.name, "example.com");
        assert_eq!((event.query_type, event.status, event.pid), (1, 0, 77));
        assert_eq!(event.results, vec!["192.0.2.1", "192.0.2.2"]);
        for length in 0..data.len() - wide("192.0.2.1;192.0.2.2;").len() {
            assert!(decode_dns_query(3008, 77, &data[..length], 5).is_none());
        }
        assert!(decode_dns_query(3009, 77, &data, 5).is_none());
        let unterminated: Vec<u8> = "x"
            .repeat(MAX_TEXT_UNITS + 1)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(decode_dns_query(3008, 1, &unterminated, 0).is_none());
    }

    #[test]
    fn decodes_process_start_and_stop_by_property_name() {
        use std::collections::BTreeMap;
        let mut start: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        start.insert("ProcessID", 120u32.to_le_bytes().to_vec());
        start.insert("CreateTime", 900u64.to_le_bytes().to_vec());
        start.insert("ParentProcessID", 4u32.to_le_bytes().to_vec());
        start.insert("SessionID", 1u32.to_le_bytes().to_vec());
        start.insert(
            "ImageName",
            wide(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"),
        );
        let lookup = |name: &str| start.get(name).cloned();
        let Some(TraceEvent::ProcessStart(event)) = decode_kernel_process(1, &lookup, 3) else {
            panic!("start decodes");
        };
        assert_eq!((event.pid, event.parent_pid, event.session_id), (120, 4, 1));
        assert_eq!(event.creation_100ns, 900);
        assert!(event.image_name.ends_with("cmd.exe"));
        for missing in [
            "ProcessID",
            "CreateTime",
            "ParentProcessID",
            "SessionID",
            "ImageName",
        ] {
            let mut partial = start.clone();
            partial.remove(missing);
            let lookup = |name: &str| partial.get(name).cloned();
            assert!(decode_kernel_process(1, &lookup, 3).is_none(), "{missing}");
        }
        let mut short = start.clone();
        short.insert("CreateTime", vec![1, 2, 3]);
        let lookup = |name: &str| short.get(name).cloned();
        assert!(decode_kernel_process(1, &lookup, 3).is_none());
        let mut stop: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        stop.insert("ProcessID", 120u32.to_le_bytes().to_vec());
        stop.insert("CreateTime", 900u64.to_le_bytes().to_vec());
        stop.insert("ExitTime", 950u64.to_le_bytes().to_vec());
        stop.insert("ExitCode", 3u32.to_le_bytes().to_vec());
        let lookup = |name: &str| stop.get(name).cloned();
        let Some(TraceEvent::ProcessStop(event)) = decode_kernel_process(2, &lookup, 4) else {
            panic!("stop decodes");
        };
        assert_eq!((event.exit_100ns, event.exit_code), (950, 3));
        assert!(decode_kernel_process(5, &lookup, 4).is_none());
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
