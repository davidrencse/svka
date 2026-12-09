use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const DETECTION_ID: &str = "D-ROUTE-01";
const EXPLAIN_WINDOW_MS: u64 = 15_000;
const MAX_ROUTES: usize = 8_192;
const MAX_EVIDENCE: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub interface: u32,
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
}

impl RouteEntry {
    fn covers(&self, address: IpAddr) -> bool {
        match (self.destination, address) {
            (IpAddr::V4(network), IpAddr::V4(target)) => {
                let bits = u32::from(self.prefix_length.min(32));
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(network) & mask == u32::from(target) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(target)) => {
                let bits = u32::from(self.prefix_length.min(128));
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(network) & mask == u128::from(target) & mask
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Decision {
    pub interface: u32,
    pub next_hop: IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChange {
    pub class: String,
    pub probe: IpAddr,
    pub before: Decision,
    pub after: Decision,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFinding {
    pub detection_id: String,
    pub class: String,
    pub evidence_class: String,
    pub changes: Vec<RouteChange>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCounters {
    pub evaluations: u64,
    pub explained_by_link: u64,
    pub explained_by_vpn: u64,
    pub untracked_routes: u64,
}

#[must_use]
pub fn decide(routes: &BTreeMap<String, RouteEntry>, probe: IpAddr) -> Option<Decision> {
    routes
        .values()
        .filter(|route| route.covers(probe))
        .max_by(|left, right| {
            left.prefix_length
                .cmp(&right.prefix_length)
                .then(right.metric.cmp(&left.metric))
                .then(right.interface.cmp(&left.interface))
        })
        .map(|route| Decision {
            interface: route.interface,
            next_hop: route.next_hop,
        })
}

#[derive(Clone)]
pub struct RouteWatch {
    classes: Vec<(String, IpAddr)>,
    routes: BTreeMap<String, RouteEntry>,
    decisions: BTreeMap<String, Option<Decision>>,
    pending_since: Option<u64>,
    last_link_ms: Option<u64>,
    last_vpn_ms: Option<u64>,
    changes: Vec<RouteChange>,
    counters: RouteCounters,
}

impl Default for RouteWatch {
    fn default() -> Self {
        Self::new(vec![
            ("internet_ipv4".to_owned(), IpAddr::from([198, 51, 100, 1])),
            (
                "internet_ipv6".to_owned(),
                IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1u16]),
            ),
        ])
    }
}

impl RouteWatch {
    #[must_use]
    pub fn new(classes: Vec<(String, IpAddr)>) -> Self {
        Self {
            classes,
            routes: BTreeMap::new(),
            decisions: BTreeMap::new(),
            pending_since: None,
            last_link_ms: None,
            last_vpn_ms: None,
            changes: Vec::new(),
            counters: RouteCounters::default(),
        }
    }

    #[must_use]
    pub fn counters(&self) -> &RouteCounters {
        &self.counters
    }

    pub fn link_changed(&mut self, at_ms: u64) {
        self.last_link_ms = Some(at_ms);
    }

    pub fn vpn_connected(&mut self, at_ms: u64) {
        self.last_vpn_ms = Some(at_ms);
    }

    pub fn apply(&mut self, key: String, entry: Option<RouteEntry>, at_ms: u64) {
        if self.pending_since.is_some_and(|since| since != at_ms) {
            self.settle();
        }
        match entry {
            Some(entry) => {
                if !self.routes.contains_key(&key) && self.routes.len() >= MAX_ROUTES {
                    self.counters.untracked_routes += 1;
                    return;
                }
                self.routes.insert(key, entry);
            }
            None => {
                self.routes.remove(&key);
            }
        }
        self.pending_since = Some(at_ms);
    }

    pub fn settle(&mut self) {
        let Some(at_ms) = self.pending_since.take() else {
            return;
        };
        self.counters.evaluations += 1;
        let recent = |time: Option<u64>| {
            time.is_some_and(|time| at_ms.saturating_sub(time) <= EXPLAIN_WINDOW_MS)
        };
        let link = recent(self.last_link_ms);
        let vpn = recent(self.last_vpn_ms);
        for (class, probe) in &self.classes {
            let after = decide(&self.routes, *probe);
            let before = self.decisions.insert(class.clone(), after).flatten();
            let (Some(before), Some(after)) = (before, after) else {
                continue;
            };
            if before == after {
                continue;
            }
            if link {
                self.counters.explained_by_link += 1;
                continue;
            }
            if vpn {
                self.counters.explained_by_vpn += 1;
                continue;
            }
            if self.changes.len() >= MAX_EVIDENCE {
                self.changes.remove(0);
            }
            self.changes.push(RouteChange {
                class: class.clone(),
                probe: *probe,
                before,
                after,
                at_ms,
            });
        }
    }

    #[must_use]
    pub fn findings(&self) -> Vec<RouteFinding> {
        if self.pending_since.is_some() {
            let mut settled = self.clone();
            settled.settle();
            return settled.findings();
        }
        let mut grouped: BTreeMap<&str, Vec<RouteChange>> = BTreeMap::new();
        for change in &self.changes {
            grouped
                .entry(&change.class)
                .or_default()
                .push(change.clone());
        }
        grouped
            .into_iter()
            .map(|(class, changes)| RouteFinding {
                detection_id: DETECTION_ID.to_owned(),
                class: class.to_owned(),
                evidence_class: "suspected".to_owned(),
                changes,
            })
            .collect()
    }
}
