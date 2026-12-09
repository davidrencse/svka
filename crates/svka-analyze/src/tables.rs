use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::{Map, Value};
use svka_model::{EventKind, EventOperation, NetworkEvent};
use svka_parse::Mac;

use crate::baseline::{MAX_BASELINE_PROFILES, NetworkBaselines, ProfileBaseline};
use crate::gateway::GatewayIdentity;
use crate::mitm::{MitmEngine, MitmReport};
use crate::resolver::{Protocol, ResolverContact};
use crate::route::RouteEntry;

const MAX_NEIGHBORS: usize = 16_384;
const MAX_ROUTES: usize = 1_024;

pub use crate::baseline::NameHash;

fn strip_guid(value: &str) -> String {
    value
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase()
}

fn row(event: &NetworkEvent) -> Option<&Map<String, Value>> {
    event
        .payload
        .get("row")
        .and_then(Value::as_object)
        .or_else(|| event.payload.get("key").and_then(Value::as_object))
}

fn interface(fields: &Map<String, Value>) -> Option<u32> {
    fields
        .get("if_index")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
}

fn address(fields: &Map<String, Value>, name: &str) -> Option<IpAddr> {
    fields.get(name)?.as_str()?.parse().ok()
}

#[derive(Default)]
pub struct TableMitm {
    pub engine: MitmEngine,
    neighbors: BTreeMap<(u32, IpAddr), Mac>,
    default_routes: BTreeMap<String, (u32, IpAddr)>,
    adapters: BTreeMap<u32, String>,
    networks: BTreeMap<String, String>,
    pending: BTreeMap<String, ProfileBaseline>,
    hasher: Option<NameHash>,
    pub ignored_rows: u64,
}

impl TableMitm {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_baselines(&mut self, baselines: NetworkBaselines, hasher: NameHash) {
        self.pending = baselines
            .profiles
            .into_iter()
            .take(MAX_BASELINE_PROFILES)
            .collect();
        self.engine
            .dhcp
            .hash_wpad_with(std::sync::Arc::clone(&hasher));
        self.hasher = Some(hasher);
        let live: Vec<String> = self.networks.values().cloned().collect();
        for name in live {
            self.seed_network(&name);
        }
    }

    fn seed_network(&mut self, name: &str) {
        let Some(hasher) = &self.hasher else {
            return;
        };
        let profile = format!("network:{name}");
        let Some(baseline) = self.pending.remove(&hasher(&profile)) else {
            return;
        };
        self.engine.gateway.seed(&profile, &baseline.gateways);
        self.engine.dhcp.seed(&profile, &baseline.dhcp_servers);
        if let Some(options) = baseline.dhcp_options {
            self.engine.dhcp.seed_options(&profile, options);
        }
        self.engine.ndp.seed(&profile, &baseline.ipv6_routers);
    }

    #[must_use]
    pub fn export_baselines(&self) -> Option<NetworkBaselines> {
        let hasher = self.hasher.as_ref()?;
        let mut baselines = NetworkBaselines::default();
        for (key, baseline) in &self.pending {
            baselines.profiles.insert(key.clone(), baseline.clone());
        }
        let mut profiles = self.engine.gateway.profiles();
        profiles.extend(self.engine.dhcp.profiles());
        profiles.extend(self.engine.ndp.profiles());
        profiles.sort();
        profiles.dedup();
        for profile in profiles {
            if !profile.starts_with("network:") || baselines.profiles.len() >= MAX_BASELINE_PROFILES
            {
                continue;
            }
            let (dhcp_servers, options) = self.engine.dhcp.known(&profile);
            let baseline = ProfileBaseline {
                gateways: self.engine.gateway.known(&profile),
                dhcp_servers,
                dhcp_options: options.and_then(|options| self.engine.dhcp.hashed_options(&options)),
                ipv6_routers: self.engine.ndp.known(&profile),
            };
            if !baseline.is_empty() {
                baselines.profiles.insert(hasher(&profile), baseline);
            }
        }
        Some(baselines)
    }

    #[must_use]
    pub fn profile_for(&self, interface: u32) -> String {
        self.adapters
            .get(&interface)
            .and_then(|adapter| self.networks.get(adapter))
            .map_or_else(
                || format!("interface:{interface}"),
                |network| format!("network:{network}"),
            )
    }

    fn interface_profile(&mut self, event: &NetworkEvent) {
        if event.payload.get("table").and_then(Value::as_str) != Some("interface_profiles") {
            return;
        }
        let Some(fields) = row(event) else {
            return;
        };
        let Some(adapter) = fields.get("adapter_id").and_then(Value::as_str) else {
            return;
        };
        let adapter = strip_guid(adapter);
        if event.operation == Some(EventOperation::Delete) {
            self.networks.remove(&adapter);
            return;
        }
        if let Some(name) = fields.get("network_name").and_then(Value::as_str)
            && (self.networks.contains_key(&adapter) || self.networks.len() < MAX_ROUTES)
        {
            self.networks.insert(adapter, name.to_owned());
            self.seed_network(name);
        }
    }

    pub fn apply(&mut self, event: &NetworkEvent) {
        let at_ms = event.time.monotonic_ns / 1_000_000;
        match event.kind {
            EventKind::Neighbor => self.neighbor(event, at_ms),
            EventKind::Route => self.route(event, at_ms),
            EventKind::Link => self.link(event),
            EventKind::FirewallRuleset => self.interface_profile(event),
            EventKind::Dns => self.dns(event, at_ms),
            EventKind::SocketLifecycle => self.connection(event, at_ms),
            EventKind::ProxyConfig => {
                if event.operation != Some(EventOperation::Delete)
                    && event.payload.get("table").and_then(Value::as_str) == Some("proxy")
                    && let Some(fields) = event.payload.get("row").and_then(Value::as_object)
                {
                    self.engine.proxy.observe(fields, at_ms);
                }
            }
            _ => {}
        }
    }

    fn neighbor(&mut self, event: &NetworkEvent, at_ms: u64) {
        let Some(fields) = row(event) else {
            self.ignored_rows += 1;
            return;
        };
        let (Some(index), Some(ip)) = (interface(fields), address(fields, "address")) else {
            self.ignored_rows += 1;
            return;
        };
        if event.operation == Some(EventOperation::Delete) {
            if let Some(mac) = self.neighbors.remove(&(index, ip))
                && let IpAddr::V4(v4) = ip
            {
                self.engine.arp.expire(index, v4, mac);
            }
            return;
        }
        let state = fields.get("state").and_then(Value::as_str).unwrap_or("");
        if matches!(state, "unreachable" | "incomplete") {
            return;
        }
        let Some(mac) = fields
            .get("physical_address")
            .and_then(Value::as_str)
            .and_then(|text| Mac::try_from(text.to_owned()).ok())
        else {
            self.ignored_rows += 1;
            return;
        };
        if mac.is_zero() || mac.is_multicast() {
            return;
        }
        if !self.neighbors.contains_key(&(index, ip)) && self.neighbors.len() >= MAX_NEIGHBORS {
            self.ignored_rows += 1;
            return;
        }
        let previous = self.neighbors.insert((index, ip), mac);
        let profile = self.profile_for(index);
        self.engine
            .observe_neighbor(index, ip, mac, &profile, at_ms);
        let is_gateway = self
            .default_routes
            .values()
            .any(|(gateway_interface, gateway)| *gateway_interface == index && *gateway == ip);
        if is_gateway && previous != Some(mac) {
            self.engine.observe_gateway(
                &profile,
                GatewayIdentity {
                    interface: index,
                    gateway: ip,
                    mac: Some(mac),
                },
                at_ms,
            );
        }
    }

    fn dns(&mut self, event: &NetworkEvent, at_ms: u64) {
        if event.payload.get("status").and_then(Value::as_u64) != Some(0) {
            return;
        }
        let Some(name) = event.payload.get("name").and_then(Value::as_str) else {
            return;
        };
        let results: Vec<String> = event
            .payload
            .get("results")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let addresses = crate::dns::parse_results(&results);
        self.engine.resolvers.note_resolution(name, &addresses);
        self.engine.dns.observe_answer(name, &addresses, at_ms);
    }

    fn connection(&mut self, event: &NetworkEvent, at_ms: u64) {
        let payload = &event.payload;
        if payload.get("action").and_then(Value::as_str) != Some("connect") {
            return;
        }
        let (Some(remote), Some(port)) = (
            address(payload, "remote_address"),
            payload
                .get("remote_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok()),
        ) else {
            return;
        };
        let pid = payload
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok());
        self.engine.resolvers.observe(&ResolverContact {
            pid,
            remote,
            remote_port: port,
            protocol: Protocol::Tcp,
            at_ms,
        });
    }

    fn link(&mut self, event: &NetworkEvent) {
        let Some(fields) = row(event) else {
            return;
        };
        let Some(index) = interface(fields) else {
            return;
        };
        if event.operation == Some(EventOperation::Delete) {
            self.engine.resolvers.forget_interface(index);
        } else if let Some(servers) = fields.get("dns_servers").and_then(Value::as_array) {
            let servers: Vec<IpAddr> = servers
                .iter()
                .filter_map(|server| server.as_str()?.parse().ok())
                .collect();
            self.engine.resolvers.configured(index, &servers);
        }
        if let Some(adapter) = fields.get("adapter_name").and_then(Value::as_str)
            && (self.adapters.contains_key(&index) || self.adapters.len() < MAX_ROUTES)
        {
            if event.operation == Some(EventOperation::Delete) {
                self.adapters.remove(&index);
            } else {
                self.adapters.insert(index, strip_guid(adapter));
            }
        }
        let down = event.operation == Some(EventOperation::Delete)
            || fields
                .get("oper_status")
                .and_then(Value::as_i64)
                .is_some_and(|status| status != 1);
        if down || event.operation == Some(EventOperation::Add) {
            self.engine
                .routes
                .link_changed(event.time.monotonic_ns / 1_000_000);
        }
        if down {
            self.engine
                .gateway
                .link_down(&self.profile_for(index), index);
        }
    }

    fn route(&mut self, event: &NetworkEvent, at_ms: u64) {
        let Some(fields) = row(event) else {
            self.ignored_rows += 1;
            return;
        };
        let deleted = event.operation == Some(EventOperation::Delete);
        let route_key = event.payload.get("key").map_or_else(
            || Value::Object(fields.clone()).to_string(),
            Value::to_string,
        );
        let entry = if deleted {
            None
        } else {
            let destination = address(fields, "destination");
            let next_hop = address(fields, "next_hop");
            let prefix_length = fields
                .get("prefix_length")
                .and_then(Value::as_u64)
                .and_then(|value| u8::try_from(value).ok());
            let metric = fields
                .get("metric")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(u32::MAX);
            let (Some(index), Some(destination), Some(next_hop), Some(prefix_length)) =
                (interface(fields), destination, next_hop, prefix_length)
            else {
                self.ignored_rows += 1;
                return;
            };
            Some(RouteEntry {
                interface: index,
                destination,
                prefix_length,
                next_hop,
                metric,
            })
        };
        self.engine.routes.apply(route_key, entry.clone(), at_ms);
        let key = format!(
            "{}|{}",
            fields.get("luid").map(Value::to_string).unwrap_or_default(),
            fields
                .get("next_hop")
                .map(Value::to_string)
                .unwrap_or_default()
        );
        if deleted {
            self.default_routes.remove(&key);
            return;
        }
        let Some(entry) =
            entry.filter(|entry| entry.prefix_length == 0 && !entry.next_hop.is_unspecified())
        else {
            return;
        };
        let (index, next_hop) = (entry.interface, entry.next_hop);
        if !self.default_routes.contains_key(&key) && self.default_routes.len() >= MAX_ROUTES {
            self.ignored_rows += 1;
            return;
        }
        self.default_routes.insert(key, (index, next_hop));
        let mac = self.neighbors.get(&(index, next_hop)).copied();
        self.engine.observe_gateway(
            &self.profile_for(index),
            GatewayIdentity {
                interface: index,
                gateway: next_hop,
                mac,
            },
            at_ms,
        );
        if let Some(mac) = mac {
            self.engine
                .observe_neighbor(index, next_hop, mac, &self.profile_for(index), at_ms);
        }
    }

    #[must_use]
    pub fn report(&self) -> MitmReport {
        self.engine.report()
    }
}
