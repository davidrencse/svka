use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::{Map, Value};
use svka_model::{EventKind, EventOperation, NetworkEvent};
use svka_parse::Mac;

use crate::gateway::GatewayIdentity;
use crate::mitm::{MitmEngine, MitmReport};
use crate::route::RouteEntry;

const MAX_NEIGHBORS: usize = 16_384;
const MAX_ROUTES: usize = 1_024;

#[must_use]
pub fn profile_for(interface: u32) -> String {
    format!("interface:{interface}")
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
    engine: MitmEngine,
    neighbors: BTreeMap<(u32, IpAddr), Mac>,
    default_routes: BTreeMap<String, (u32, IpAddr)>,
    pub ignored_rows: u64,
}

impl TableMitm {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply(&mut self, event: &NetworkEvent) {
        let at_ms = event.time.monotonic_ns / 1_000_000;
        match event.kind {
            EventKind::Neighbor => self.neighbor(event, at_ms),
            EventKind::Route => self.route(event, at_ms),
            EventKind::Link => self.link(event),
            EventKind::Dns => self.dns(event, at_ms),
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
        let profile = profile_for(index);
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
        self.engine.dns.observe_answer(name, &addresses, at_ms);
    }

    fn link(&mut self, event: &NetworkEvent) {
        let Some(fields) = row(event) else {
            return;
        };
        let Some(index) = interface(fields) else {
            return;
        };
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
            self.engine.gateway.link_down(&profile_for(index), index);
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
            &profile_for(index),
            GatewayIdentity {
                interface: index,
                gateway: next_hop,
                mac,
            },
            at_ms,
        );
        if let Some(mac) = mac {
            self.engine
                .observe_neighbor(index, next_hop, mac, &profile_for(index), at_ms);
        }
    }

    #[must_use]
    pub fn report(&self) -> MitmReport {
        self.engine.report()
    }
}
