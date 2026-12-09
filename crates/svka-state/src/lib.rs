pub mod flows;

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_collect_windows::{HostSnapshot, ProcessRecord, TcpState};
use svka_model::{BootId, EntityId, NetworkEntity, SourceClock, Timestamp};

const FILETIME_UNIX_OFFSET: u64 = 116_444_736_000_000_000;

#[must_use]
pub fn observed_at(snapshot: &HostSnapshot) -> Timestamp {
    let realtime_ns = snapshot
        .boot
        .realtime_100ns
        .checked_sub(FILETIME_UNIX_OFFSET)
        .and_then(|value| i64::try_from(value).ok())
        .and_then(|value| value.checked_mul(100));
    Timestamp {
        boot_id: BootId::derive(snapshot.boot.boot_id_material.as_bytes()),
        monotonic_ns: snapshot.boot.uptime_ms.saturating_mul(1_000_000),
        realtime_ns,
        source_clock: SourceClock::Boottime,
        clock_discontinuity: None,
    }
}

#[must_use]
pub fn entity_id(kind: &str, identity: &Map<String, Value>) -> EntityId {
    let canonical = format!("{kind}\u{1f}{}", Value::Object(identity.clone()));
    EntityId::derive(canonical.as_bytes())
}

fn attributes(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    pub epoch: u64,
    pub observed_at: Timestamp,
    pub entities: BTreeMap<EntityId, NetworkEntity>,
    pub processes: BTreeMap<u32, EntityId>,
    pub interfaces: BTreeMap<u32, EntityId>,
}

impl StateSnapshot {
    #[must_use]
    pub fn process(&self, pid: u32) -> Option<&EntityId> {
        self.processes.get(&pid)
    }

    #[must_use]
    pub fn interface(&self, if_index: u32) -> Option<&EntityId> {
        self.interfaces.get(&if_index)
    }

    #[must_use]
    pub fn socket(
        &self,
        transport: &str,
        local: &IpAddr,
        port: u16,
        remote: Option<(&IpAddr, u16)>,
        pid: u32,
    ) -> EntityId {
        entity_id(
            "socket",
            &socket_identity(transport, local, port, remote, self.process(pid)),
        )
    }

    fn add(&mut self, kind: &str, identity: Map<String, Value>) -> EntityId {
        let id = entity_id(kind, &identity);
        let time = self.observed_at;
        self.entities
            .entry(id.clone())
            .or_insert_with(|| NetworkEntity {
                entity_id: id.clone(),
                kind: kind.to_owned(),
                identity_attributes: identity,
                labels: BTreeMap::new(),
                trust_zone_ids: Vec::new(),
                first_seen: time,
                last_seen: time,
            });
        id
    }
}

fn socket_identity(
    transport: &str,
    local: &IpAddr,
    port: u16,
    remote: Option<(&IpAddr, u16)>,
    owner: Option<&EntityId>,
) -> Map<String, Value> {
    let tuple = match remote {
        Some((address, remote_port)) => {
            format!("{transport} {local} {port} {address} {remote_port}")
        }
        None => format!("{transport} {local} {port}"),
    };
    attributes(json!({
        "netns_id": Value::Null,
        "socket_cookie_or_tuple": tuple,
        "owner": owner.map(EntityId::as_str),
    }))
}

fn process_identity(boot: &BootId, record: &ProcessRecord) -> Map<String, Value> {
    attributes(json!({
        "boot_id": boot.to_string(),
        "pid": record.pid,
        "start_time": record.creation_time_100ns,
    }))
}

#[must_use]
pub fn build(snapshot: &HostSnapshot, epoch: u64) -> StateSnapshot {
    let observed = observed_at(snapshot);
    let mut state = StateSnapshot {
        epoch,
        observed_at: observed,
        entities: BTreeMap::new(),
        processes: BTreeMap::new(),
        interfaces: BTreeMap::new(),
    };
    for adapter in &snapshot.adapters {
        let id = state.add(
            "interface",
            attributes(json!({
                "netns_id": Value::Null,
                "ifindex": adapter.if_index,
                "permanent_hw_address_or_name": adapter.adapter_name,
            })),
        );
        state.interfaces.insert(adapter.if_index, id.clone());
        if adapter.ipv6_if_index != 0 {
            state.interfaces.insert(adapter.ipv6_if_index, id.clone());
        }
        for gateway in &adapter.gateways {
            let hardware = snapshot
                .neighbors
                .iter()
                .find(|neighbor| {
                    neighbor.address == *gateway && neighbor.if_index == adapter.if_index
                })
                .map(|neighbor| neighbor.physical_address.clone());
            state.add(
                "gateway",
                attributes(json!({
                    "interface_entity": id.as_str(),
                    "ip_address": gateway,
                    "hw_address": hardware,
                })),
            );
        }
        for server in &adapter.dns_servers {
            state.add(
                "resolver",
                attributes(json!({
                    "address": server,
                    "port": 53,
                    "transport": "udp",
                    "server_name_when_encrypted": Value::Null,
                })),
            );
        }
    }
    for record in &snapshot.processes {
        let id = state.add("process", process_identity(&observed.boot_id, record));
        state.processes.insert(record.pid, id);
        if let Some(path) = &record.image_path {
            state.add(
                "application",
                attributes(json!({
                    "executable_path": path.to_ascii_lowercase(),
                    "executable_hash_or_signer": Value::Null,
                })),
            );
        }
    }
    for entry in &snapshot.tcp {
        let remote =
            (entry.state != TcpState::Listen).then_some((&entry.remote_address, entry.remote_port));
        let owner = state.process(entry.pid).cloned();
        state.add(
            "socket",
            socket_identity(
                "tcp",
                &entry.local_address,
                entry.local_port,
                remote,
                owner.as_ref(),
            ),
        );
    }
    for entry in &snapshot.udp {
        let owner = state.process(entry.pid).cloned();
        state.add(
            "socket",
            socket_identity(
                "udp",
                &entry.local_address,
                entry.local_port,
                None,
                owner.as_ref(),
            ),
        );
    }
    state
}

#[must_use]
pub fn count_by_kind(state: &StateSnapshot) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for entity in state.entities.values() {
        *counts.entry(entity.kind.clone()).or_default() += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use svka_collect_windows::{Adapter, Family, ProcessAccess, TcpEndpoint, UnicastAddress};

    fn record(pid: u32, start: u64) -> ProcessRecord {
        ProcessRecord {
            pid,
            parent_pid: 1,
            executable_name: "app.exe".to_owned(),
            image_path: Some(r"C:\Apps\App.exe".to_owned()),
            image_path_source: None,
            creation_time_100ns: Some(start),
            user_sid: None,
            app_container: Some(false),
            services: None,
            access: ProcessAccess::Full,
            access_failures: Vec::new(),
        }
    }

    fn adapter() -> Adapter {
        Adapter {
            if_index: 6,
            ipv6_if_index: 6,
            luid: 6,
            adapter_name: "{guid}".to_owned(),
            friendly_name: "Ethernet".to_owned(),
            description: String::new(),
            dns_suffix: String::new(),
            if_type: 6,
            tunnel_type: 0,
            oper_status: 1,
            mtu: 1500,
            physical_address: String::new(),
            unicast: vec![UnicastAddress {
                address: "192.168.1.20".parse().expect("address"),
                prefix_length: 24,
            }],
            gateways: vec!["192.168.1.1".parse().expect("gateway")],
            dns_servers: vec!["192.168.1.1".parse().expect("dns")],
            dhcpv4_server: None,
            ipv4_metric: 25,
            ipv6_metric: 25,
            transmit_link_speed: 0,
            receive_link_speed: 0,
        }
    }

    fn snapshot(start: u64) -> HostSnapshot {
        let mut snapshot = HostSnapshot {
            adapters: vec![adapter()],
            processes: vec![record(100, start)],
            tcp: vec![TcpEndpoint {
                family: Family::Ipv4,
                local_address: "0.0.0.0".parse().expect("address"),
                local_port: 22,
                local_scope_id: None,
                remote_address: "0.0.0.0".parse().expect("address"),
                remote_port: 0,
                state: TcpState::Listen,
                pid: 100,
            }],
            ..HostSnapshot::default()
        };
        snapshot.boot.boot_id_material = "boot".to_owned();
        snapshot
    }

    #[test]
    fn building_twice_yields_identical_state_and_serialization() {
        let first = build(&snapshot(5), 1);
        let second = build(&snapshot(5), 1);
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string(&first).expect("serialize"),
            serde_json::to_string(&second).expect("serialize")
        );
        let kinds = count_by_kind(&first);
        for kind in [
            "interface",
            "gateway",
            "resolver",
            "process",
            "application",
            "socket",
        ] {
            assert_eq!(kinds.get(kind), Some(&1), "{kind} in {kinds:?}");
        }
    }

    #[test]
    fn reused_pid_with_a_new_start_time_is_a_new_process() {
        let before = build(&snapshot(5), 1);
        let after = build(&snapshot(9), 2);
        assert_ne!(before.process(100), after.process(100));
        assert_eq!(before.interface(6), after.interface(6));
        let socket = |state: &StateSnapshot| {
            state.socket("tcp", &"0.0.0.0".parse().expect("address"), 22, None, 100)
        };
        assert_ne!(socket(&before), socket(&after));
        assert!(before.entities.contains_key(&socket(&before)));
    }

    #[test]
    fn entity_ids_depend_on_kind_and_identity_only() {
        let identity = attributes(json!({"address": "10.0.0.1", "port": 53}));
        assert_eq!(
            entity_id("resolver", &identity),
            entity_id("resolver", &identity)
        );
        assert_ne!(
            entity_id("resolver", &identity),
            entity_id("proxy", &identity)
        );
    }
}
