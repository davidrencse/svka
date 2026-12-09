use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use svka_parse::{Arp, ArpKind, Mac};

pub const DETECTION_ID: &str = "D-ARP-01";
const VRRP_PREFIX: [u8; 5] = [0x00, 0x00, 0x5e, 0x00, 0x01];
const HSRP_PREFIX: [u8; 5] = [0x00, 0x00, 0x0c, 0x07, 0xac];
const MAX_BINDINGS_PER_IP: usize = 8;
const MAX_IPS_PER_MAC: usize = 64;
const REQUEST_MEMORY_MS: u64 = 2_000;
const MAX_PENDING_REQUESTS: usize = 1_024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpConfig {
    pub conflict_window_ms: u64,
    pub rate_window_ms: u64,
    pub rate_limit: u32,
    pub rate_windows: u32,
    pub claim_limit: usize,
    pub max_tracked_macs: usize,
}

impl Default for ArpConfig {
    fn default() -> Self {
        Self {
            conflict_window_ms: 30_000,
            rate_window_ms: 5_000,
            rate_limit: 1,
            rate_windows: 3,
            claim_limit: 3,
            max_tracked_macs: 4_096,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    NeighborTable,
    SolicitedReply,
    UnsolicitedReply,
    Gratuitous,
    Request,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    I1,
    I2,
    I3,
    I4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub mac: Mac,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub source: BindingSource,
    pub expired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorEvent {
    pub indicator: Indicator,
    pub interface: u32,
    pub ip: Ipv4Addr,
    pub macs: Vec<Mac>,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpFinding {
    pub detection_id: String,
    pub interface: u32,
    pub ip: Ipv4Addr,
    pub indicators: BTreeSet<Indicator>,
    pub benign_check: bool,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub macs: Vec<Mac>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub evidence: Vec<IndicatorEvent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpCounters {
    pub observations: u64,
    pub unprotected_ignored: u64,
    pub untracked_macs: u64,
    pub bindings_evicted: u64,
}

#[derive(Default)]
struct IpState {
    bindings: Vec<Binding>,
    current: Option<Mac>,
    rate_bucket: u64,
    rate_count: u32,
    hot_windows: u32,
    evidence: Vec<IndicatorEvent>,
    benign: bool,
}

impl IpState {
    fn unsolicited(&mut self, at_ms: u64, config: &ArpConfig) -> bool {
        let bucket = at_ms / config.rate_window_ms.max(1);
        if bucket == self.rate_bucket {
            self.rate_count += 1;
        } else {
            let previous_hot = self.rate_count > config.rate_limit;
            self.hot_windows = if previous_hot && bucket == self.rate_bucket + 1 {
                self.hot_windows + 1
            } else {
                0
            };
            self.rate_bucket = bucket;
            self.rate_count = 1;
        }
        self.rate_count == config.rate_limit + 1 && self.hot_windows + 1 >= config.rate_windows
    }

    fn record(&mut self, mac: Mac, source: BindingSource, at_ms: u64) -> bool {
        if let Some(binding) = self.bindings.iter_mut().find(|binding| binding.mac == mac) {
            binding.last_seen_ms = at_ms;
            binding.source = source;
            binding.expired = false;
            return false;
        }
        let evicted = self.bindings.len() >= MAX_BINDINGS_PER_IP;
        if evicted {
            self.bindings.remove(0);
        }
        self.bindings.push(Binding {
            mac,
            first_seen_ms: at_ms,
            last_seen_ms: at_ms,
            source,
            expired: false,
        });
        evicted
    }
}

#[must_use]
pub fn is_redundancy_mac(mac: Mac) -> bool {
    mac.0[..5] == VRRP_PREFIX || mac.0[..5] == HSRP_PREFIX
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>, benign: bool) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    let has = |indicator| indicators.contains(&indicator);
    let level = if has(Indicator::I2) && (has(Indicator::I3) || has(Indicator::I4)) {
        Confidence::High
    } else if (has(Indicator::I1) && has(Indicator::I3)) || has(Indicator::I2) {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    Some(if benign { Confidence::Low } else { level })
}

pub struct ArpWatch {
    config: ArpConfig,
    protected: BTreeSet<(u32, Ipv4Addr)>,
    routers: BTreeSet<Mac>,
    trusted_gateway_macs: BTreeSet<Mac>,
    ips: BTreeMap<(u32, Ipv4Addr), IpState>,
    claims: BTreeMap<(u32, Mac), BTreeSet<Ipv4Addr>>,
    pending: VecDeque<(u32, Ipv4Addr, u64)>,
    counters: ArpCounters,
}

impl ArpWatch {
    #[must_use]
    pub fn new(config: ArpConfig) -> Self {
        Self {
            config,
            protected: BTreeSet::new(),
            routers: BTreeSet::new(),
            trusted_gateway_macs: BTreeSet::new(),
            ips: BTreeMap::new(),
            claims: BTreeMap::new(),
            pending: VecDeque::new(),
            counters: ArpCounters::default(),
        }
    }

    pub fn protect(&mut self, interface: u32, ip: Ipv4Addr) {
        self.protected.insert((interface, ip));
    }

    pub fn declare_router(&mut self, mac: Mac) {
        self.routers.insert(mac);
    }

    pub fn trust_gateway_mac(&mut self, mac: Mac) {
        self.trusted_gateway_macs.insert(mac);
    }

    #[must_use]
    pub fn counters(&self) -> &ArpCounters {
        &self.counters
    }

    pub fn expire(&mut self, interface: u32, ip: Ipv4Addr, mac: Mac) {
        if let Some(state) = self.ips.get_mut(&(interface, ip)) {
            for binding in &mut state.bindings {
                if binding.mac == mac {
                    binding.expired = true;
                }
            }
            if state.current == Some(mac) {
                state.current = None;
            }
        }
    }

    pub fn observe_packet(&mut self, interface: u32, arp: &Arp, at_ms: u64) -> Vec<IndicatorEvent> {
        while self
            .pending
            .front()
            .is_some_and(|(_, _, time)| at_ms.saturating_sub(*time) > REQUEST_MEMORY_MS)
        {
            self.pending.pop_front();
        }
        let source = match arp.kind {
            ArpKind::Request => {
                if self.pending.len() >= MAX_PENDING_REQUESTS {
                    self.pending.pop_front();
                }
                self.pending.push_back((interface, arp.target_ip, at_ms));
                BindingSource::Request
            }
            ArpKind::Reply => {
                let asked = self.pending.iter().position(|(pending_interface, ip, _)| {
                    *pending_interface == interface && *ip == arp.sender_ip
                });
                match asked {
                    Some(index) => {
                        self.pending.remove(index);
                        BindingSource::SolicitedReply
                    }
                    None => BindingSource::UnsolicitedReply,
                }
            }
            ArpKind::GratuitousReply | ArpKind::GratuitousRequest => BindingSource::Gratuitous,
            ArpKind::Probe | ArpKind::Other => return Vec::new(),
        };
        self.observe(interface, arp.sender_ip, arp.sender_mac, source, at_ms)
    }

    pub fn observe(
        &mut self,
        interface: u32,
        ip: Ipv4Addr,
        mac: Mac,
        source: BindingSource,
        at_ms: u64,
    ) -> Vec<IndicatorEvent> {
        self.counters.observations += 1;
        if mac.is_zero() || mac.is_broadcast() || mac.is_multicast() || ip.is_unspecified() {
            return Vec::new();
        }
        let mut raised = Vec::new();
        let protected = self.protected.contains(&(interface, ip));
        self.claim(interface, ip, mac, protected, at_ms, &mut raised);
        if !protected {
            self.counters.unprotected_ignored += 1;
            return raised;
        }
        let config = self.config.clone();
        let benign_mac = self.trusted_gateway_macs.contains(&mac) || is_redundancy_mac(mac);
        let state = self.ips.entry((interface, ip)).or_default();
        let previous = state.current;
        let conflicting: Vec<Mac> = state
            .bindings
            .iter()
            .filter(|binding| {
                binding.mac != mac
                    && !binding.expired
                    && at_ms.saturating_sub(binding.last_seen_ms) <= config.conflict_window_ms
            })
            .map(|binding| binding.mac)
            .collect();
        if let Some(old) = previous.filter(|old| *old != mac) {
            raised.push(IndicatorEvent {
                indicator: Indicator::I1,
                interface,
                ip,
                macs: vec![old, mac],
                at_ms,
            });
        } else if previous.is_none() {
            let expired_other = state
                .bindings
                .iter()
                .any(|binding| binding.mac != mac && binding.expired);
            if expired_other {
                if benign_mac {
                    state.benign = true;
                }
                let old = state
                    .bindings
                    .iter()
                    .rev()
                    .find(|binding| binding.mac != mac)
                    .map(|binding| binding.mac);
                if let Some(old) = old {
                    raised.push(IndicatorEvent {
                        indicator: Indicator::I1,
                        interface,
                        ip,
                        macs: vec![old, mac],
                        at_ms,
                    });
                }
            }
        }
        if !conflicting.is_empty() {
            let mut macs = conflicting;
            macs.push(mac);
            raised.push(IndicatorEvent {
                indicator: Indicator::I2,
                interface,
                ip,
                macs,
                at_ms,
            });
        }
        if source == BindingSource::UnsolicitedReply && state.unsolicited(at_ms, &config) {
            raised.push(IndicatorEvent {
                indicator: Indicator::I3,
                interface,
                ip,
                macs: vec![mac],
                at_ms,
            });
        }
        if state.record(mac, source, at_ms) {
            self.counters.bindings_evicted += 1;
        }
        state.current = Some(mac);
        state.evidence.extend(raised.iter().cloned());
        if state.evidence.len() > 64 {
            let excess = state.evidence.len() - 64;
            state.evidence.drain(..excess);
        }
        raised
    }

    fn claim(
        &mut self,
        interface: u32,
        ip: Ipv4Addr,
        mac: Mac,
        protected: bool,
        at_ms: u64,
        raised: &mut Vec<IndicatorEvent>,
    ) {
        if !self.claims.contains_key(&(interface, mac))
            && self.claims.len() >= self.config.max_tracked_macs
        {
            self.counters.untracked_macs += 1;
            return;
        }
        let ips = self.claims.entry((interface, mac)).or_default();
        let fresh = ips.len() < MAX_IPS_PER_MAC && ips.insert(ip);
        if !fresh || self.routers.contains(&mac) {
            return;
        }
        let claims_protected = ips
            .iter()
            .any(|claimed| self.protected.contains(&(interface, *claimed)));
        if (ips.len() == self.config.claim_limit + 1 && claims_protected)
            || (ips.len() > self.config.claim_limit && protected)
        {
            let target = if protected {
                ip
            } else {
                ips.iter()
                    .copied()
                    .find(|claimed| self.protected.contains(&(interface, *claimed)))
                    .unwrap_or(ip)
            };
            let event = IndicatorEvent {
                indicator: Indicator::I4,
                interface,
                ip: target,
                macs: vec![mac],
                at_ms,
            };
            if !protected {
                let state = self.ips.entry((interface, target)).or_default();
                state.evidence.push(event.clone());
            }
            raised.push(event);
        }
    }

    #[must_use]
    pub fn findings(&self) -> Vec<ArpFinding> {
        let mut out = Vec::new();
        for ((interface, ip), state) in &self.ips {
            let indicators: BTreeSet<Indicator> =
                state.evidence.iter().map(|event| event.indicator).collect();
            let Some(level) = confidence(&indicators, state.benign) else {
                continue;
            };
            let mut macs: Vec<Mac> = state
                .evidence
                .iter()
                .flat_map(|event| event.macs.iter().copied())
                .collect();
            macs.sort();
            macs.dedup();
            out.push(ArpFinding {
                detection_id: DETECTION_ID.to_owned(),
                interface: *interface,
                ip: *ip,
                indicators,
                benign_check: state.benign,
                confidence: level,
                evidence_class: "suspected".to_owned(),
                macs,
                first_seen_ms: state.evidence.first().map_or(0, |event| event.at_ms),
                last_seen_ms: state.evidence.last().map_or(0, |event| event.at_ms),
                evidence: state.evidence.clone(),
            });
        }
        out
    }
}
