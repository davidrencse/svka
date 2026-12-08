use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::Configuration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown,
}

impl TcpState {
    #[must_use]
    pub const fn from_mib(value: u32) -> Self {
        match value {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpEndpoint {
    pub family: Family,
    pub local_address: IpAddr,
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_scope_id: Option<u32>,
    pub remote_address: IpAddr,
    pub remote_port: u16,
    pub state: TcpState,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpEndpoint {
    pub family: Family,
    pub local_address: IpAddr,
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_scope_id: Option<u32>,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnicastAddress {
    pub address: IpAddr,
    pub prefix_length: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    pub if_index: u32,
    pub ipv6_if_index: u32,
    pub luid: u64,
    pub adapter_name: String,
    pub friendly_name: String,
    pub description: String,
    pub dns_suffix: String,
    pub if_type: u32,
    pub tunnel_type: i32,
    pub oper_status: i32,
    pub mtu: u32,
    pub physical_address: String,
    pub unicast: Vec<UnicastAddress>,
    pub gateways: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcpv4_server: Option<IpAddr>,
    pub ipv4_metric: u32,
    pub ipv6_metric: u32,
    pub transmit_link_speed: u64,
    pub receive_link_speed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub family: Family,
    pub if_index: u32,
    pub luid: u64,
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
    pub protocol: i32,
    pub origin: i32,
    pub loopback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceMetric {
    pub family: Family,
    pub if_index: u32,
    pub metric: u32,
    pub automatic_metric: bool,
    pub connected: bool,
    pub forwarding_enabled: bool,
    pub mtu: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeighborState {
    Unreachable,
    Incomplete,
    Probe,
    Delay,
    Stale,
    Reachable,
    Permanent,
    Unknown,
}

impl NeighborState {
    #[must_use]
    pub const fn from_nl(value: i32) -> Self {
        match value {
            0 => Self::Unreachable,
            1 => Self::Incomplete,
            2 => Self::Probe,
            3 => Self::Delay,
            4 => Self::Stale,
            5 => Self::Reachable,
            6 => Self::Permanent,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbor {
    pub family: Family,
    pub if_index: u32,
    pub address: IpAddr,
    pub physical_address: String,
    pub state: NeighborState,
    pub is_router: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAccess {
    Full,
    Partial,
    Denied,
    Exited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImagePathSource {
    ProcessHandle,
    KernelProcessTable,
}

#[must_use]
pub fn dos_path_from_device(path: &str, devices: &[(String, String)]) -> Option<String> {
    devices.iter().find_map(|(device, drive)| {
        let head = path.get(..device.len())?;
        let rest = path.get(device.len()..)?;
        (head.eq_ignore_ascii_case(device) && rest.starts_with('\\'))
            .then(|| format!("{drive}{rest}"))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub executable_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path_source: Option<ImagePathSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_time_100ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_container: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<String>>,
    pub access: ProcessAccess,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_failures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelRoute {
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub if_index: u32,
    pub next_hop: IpAddr,
    pub metric: u32,
    pub source_address: Option<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootIdentity {
    pub boot_id_source: String,
    pub boot_id_material: String,
    pub uptime_ms: u64,
    pub realtime_100ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableFailure {
    pub table: String,
    pub error_code: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSnapshot {
    pub collector_version: String,
    pub boot: BootIdentity,
    pub adapters: Vec<Adapter>,
    pub routes: Vec<Route>,
    pub interface_metrics: Vec<InterfaceMetric>,
    pub neighbors: Vec<Neighbor>,
    pub tcp: Vec<TcpEndpoint>,
    pub udp: Vec<UdpEndpoint>,
    pub processes: Vec<ProcessRecord>,
    pub failures: Vec<TableFailure>,
    pub configuration: Configuration,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_variables: BTreeMap<String, String>,
    pub elapsed_ms: u64,
}

pub const PATH_VARIABLES: [&str; 11] = [
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
];

#[must_use]
pub fn expand_path_variables(value: &str, variables: &BTreeMap<String, String>) -> String {
    let mut output = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            break;
        };
        let name = &after[..end];
        match variables
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            Some((_, expansion)) => {
                output.push_str(&rest[..start]);
                output.push_str(expansion);
            }
            None => output.push_str(&rest[..start + end + 2]),
        }
        rest = &after[end + 1..];
    }
    output.push_str(rest);
    output
}

#[must_use]
pub fn format_physical_address(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            text.push('-');
        }
        let _ = write!(text, "{byte:02X}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_states_follow_mib_numbering() {
        assert_eq!(TcpState::from_mib(2), TcpState::Listen);
        assert_eq!(TcpState::from_mib(5), TcpState::Established);
        assert_eq!(TcpState::from_mib(12), TcpState::DeleteTcb);
        assert_eq!(TcpState::from_mib(0), TcpState::Unknown);
        assert_eq!(TcpState::from_mib(13), TcpState::Unknown);
    }

    #[test]
    fn neighbor_states_follow_nl_numbering() {
        assert_eq!(NeighborState::from_nl(0), NeighborState::Unreachable);
        assert_eq!(NeighborState::from_nl(6), NeighborState::Permanent);
        assert_eq!(NeighborState::from_nl(-1), NeighborState::Unknown);
    }

    #[test]
    fn physical_addresses_use_windows_notation() {
        assert_eq!(format_physical_address(&[0x00, 0x1a, 0xff]), "00-1A-FF");
        assert_eq!(format_physical_address(&[]), "");
    }

    #[test]
    fn snapshots_round_trip_through_json() {
        let record = TcpEndpoint {
            family: Family::Ipv6,
            local_address: "fe80::1".parse().expect("address"),
            local_port: 443,
            local_scope_id: Some(7),
            remote_address: "2001:db8::2".parse().expect("address"),
            remote_port: 51_000,
            state: TcpState::Established,
            pid: 1234,
        };
        let text = serde_json::to_string(&record).expect("serializes");
        assert_eq!(
            serde_json::from_str::<TcpEndpoint>(&text).expect("parses"),
            record
        );
    }

    #[test]
    fn device_paths_map_to_drive_letters() {
        let devices = vec![
            (r"\Device\HarddiskVolume3".to_owned(), "C:".to_owned()),
            (r"\Device\HarddiskVolume30".to_owned(), "D:".to_owned()),
        ];
        assert_eq!(
            dos_path_from_device(
                r"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
                &devices
            ),
            Some(r"C:\Windows\System32\svchost.exe".to_owned())
        );
        assert_eq!(
            dos_path_from_device(r"\Device\HarddiskVolume30\x.exe", &devices),
            Some(r"D:\x.exe".to_owned())
        );
        assert_eq!(
            dos_path_from_device(r"\Device\Mup\server\x.exe", &devices),
            None
        );
    }
}
