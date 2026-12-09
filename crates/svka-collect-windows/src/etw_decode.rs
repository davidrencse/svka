use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::types::Family;

pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;
pub const KERNEL_NETWORK_KEYWORD_IPV4: u64 = 0x10;
pub const KERNEL_NETWORK_KEYWORD_IPV6: u64 = 0x20;
pub const DNS_CLIENT_PROVIDER: u128 = 0x1c95_126e_7eea_49a9_a3fe_a378_b03d_db4d;
pub const FIREWALL_PROVIDER: u128 = 0xd1bc_9aff_2abf_4d71_9146_ecb2_a986_eb85;
pub const MAX_PROPERTIES: usize = 64;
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
    FirewallChange(FirewallChangeEvent),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallChangeEvent {
    pub event_id: u16,
    pub pid: u32,
    pub properties: std::collections::BTreeMap<String, String>,
    pub observed_100ns: i64,
}

impl FirewallChangeEvent {
    fn find(&self, needle: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(name, _)| name.to_ascii_lowercase().contains(needle))
            .map(|(_, value)| value.as_str())
    }

    #[must_use]
    pub fn modifying_application(&self) -> Option<&str> {
        self.find("modifyingapplication")
    }

    #[must_use]
    pub fn modifying_user(&self) -> Option<&str> {
        self.find("modifyinguser")
    }
}

fn sid_text(data: &[u8]) -> Option<String> {
    let revision = *data.first()?;
    let count = usize::from(*data.get(1)?);
    let authority = data.get(2..8)?;
    let mut value: u64 = 0;
    for byte in authority {
        value = (value << 8) | u64::from(*byte);
    }
    let mut text = format!("S-{revision}-{value}");
    for index in 0..count {
        let start = 8 + index * 4;
        let part = u32::from_le_bytes(bytes::<4>(data, start)?);
        text.push('-');
        text.push_str(&part.to_string());
    }
    Some(text)
}

fn hex(data: &[u8]) -> String {
    let mut text = String::new();
    for byte in data.iter().take(256) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[must_use]
pub fn render_property(in_type: u16, data: &[u8]) -> String {
    let rendered = match in_type {
        1 => text(data, 0).map(|(value, _)| value).or_else(|| {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .take(MAX_TEXT_UNITS)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }),
        2 => Some(
            String::from_utf8_lossy(&data[..data.len().min(MAX_TEXT_UNITS)])
                .trim_end_matches('\0')
                .to_owned(),
        ),
        3 => bytes::<1>(data, 0).map(|value| i8::from_le_bytes(value).to_string()),
        4 => bytes::<1>(data, 0).map(|value| value[0].to_string()),
        5 => bytes::<2>(data, 0).map(|value| i16::from_le_bytes(value).to_string()),
        6 => bytes::<2>(data, 0).map(|value| u16::from_le_bytes(value).to_string()),
        7 => bytes::<4>(data, 0).map(|value| i32::from_le_bytes(value).to_string()),
        8 | 13 => bytes::<4>(data, 0).map(|value| u32::from_le_bytes(value).to_string()),
        9 => bytes::<8>(data, 0).map(|value| i64::from_le_bytes(value).to_string()),
        10 | 17 => bytes::<8>(data, 0).map(|value| u64::from_le_bytes(value).to_string()),
        15 => bytes::<16>(data, 0).map(|value| {
            let first = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            let second = u16::from_le_bytes([value[4], value[5]]);
            let third = u16::from_le_bytes([value[6], value[7]]);
            format!(
                "{first:08x}-{second:04x}-{third:04x}-{}-{}",
                hex(&value[8..10]),
                hex(&value[10..16])
            )
        }),
        19 => sid_text(data),
        20 => bytes::<4>(data, 0).map(|value| format!("0x{:x}", u32::from_le_bytes(value))),
        21 => bytes::<8>(data, 0).map(|value| format!("0x{:x}", u64::from_le_bytes(value))),
        _ => None,
    };
    rendered.unwrap_or_else(|| format!("hex:{}", hex(data)))
}

#[must_use]
pub fn decode_firewall_change(
    event_id: u16,
    pid: u32,
    properties: &[(String, u16, Vec<u8>)],
    observed_100ns: i64,
) -> TraceEvent {
    TraceEvent::FirewallChange(FirewallChangeEvent {
        event_id,
        pid,
        properties: properties
            .iter()
            .take(MAX_PROPERTIES)
            .map(|(name, in_type, data)| (name.clone(), render_property(*in_type, data)))
            .collect(),
        observed_100ns,
    })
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
    fn firewall_properties_render_by_type_and_name_the_modifier() {
        let sid = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        assert_eq!(render_property(19, &sid), "S-1-5-32-544");
        assert_eq!(
            render_property(19, &sid[..9]),
            format!("hex:{}", hex(&sid[..9]))
        );
        assert_eq!(render_property(8, &7u32.to_le_bytes()), "7");
        assert_eq!(render_property(7, &(-2i32).to_le_bytes()), "-2");
        assert_eq!(render_property(20, &255u32.to_le_bytes()), "0xff");
        assert_eq!(render_property(4, &[9]), "9");
        assert_eq!(render_property(8, &[1, 2]), "hex:0102");
        let guid = 0x1c95_126e_7eea_49a9_a3fe_a378_b03d_db4du128;
        let mut guid_bytes = Vec::new();
        guid_bytes.extend_from_slice(&0x1c95_126eu32.to_le_bytes());
        guid_bytes.extend_from_slice(&0x7eeau16.to_le_bytes());
        guid_bytes.extend_from_slice(&0x49a9u16.to_le_bytes());
        guid_bytes.extend_from_slice(&guid.to_be_bytes()[8..]);
        assert_eq!(
            render_property(15, &guid_bytes),
            "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"
        );
        assert_eq!(render_property(1, &wide("svka-rule")), "svka-rule");
        assert_eq!(render_property(2, b"ansi"), "ansi");
        assert_eq!(render_property(99, &[0xab]), "hex:ab");
        let properties = vec![
            ("RuleName".to_owned(), 1u16, wide("svka-monitor-check")),
            ("ModifyingUser".to_owned(), 19u16, sid.to_vec()),
            (
                "ModifyingApplication".to_owned(),
                1u16,
                wide(r"C:\Windows\System32\wbem\WmiPrvSE.exe"),
            ),
        ];
        let TraceEvent::FirewallChange(change) = decode_firewall_change(2097, 1234, &properties, 9)
        else {
            panic!("firewall change");
        };
        assert_eq!(
            (change.event_id, change.pid, change.observed_100ns),
            (2097, 1234, 9)
        );
        assert_eq!(change.modifying_user(), Some("S-1-5-32-544"));
        assert!(
            change
                .modifying_application()
                .is_some_and(|path| path.ends_with("WmiPrvSE.exe"))
        );
        let many: Vec<(String, u16, Vec<u8>)> = (0..200)
            .map(|index| (format!("p{index:03}"), 8u16, vec![1, 0, 0, 0]))
            .collect();
        let TraceEvent::FirewallChange(bounded) = decode_firewall_change(1, 1, &many, 0) else {
            panic!("firewall change");
        };
        assert_eq!(bounded.properties.len(), MAX_PROPERTIES);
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
