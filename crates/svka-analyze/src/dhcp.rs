use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use svka_parse::{ClasslessRoute, Dhcpv4, Mac};

use crate::arp::Confidence;

pub const DETECTION_ID: &str = "D-DHCP-01";
const TRANSACTION_MEMORY_MS: u64 = 60_000;
const MAX_TRANSACTIONS: usize = 256;
const MAX_SERVERS_PER_PROFILE: usize = 32;
const MAX_PROFILES: usize = 256;
pub const HASHED: &str = "hmac:";
const MAX_EVIDENCE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    H1,
    H2,
    H3,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServerIdentity {
    pub server: Option<Ipv4Addr>,
    pub mac: Option<Mac>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionSet {
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain_search_length: Option<u16>,
    pub classless_routes: Vec<ClasslessRoute>,
    pub wpad: Option<String>,
}

impl OptionSet {
    #[must_use]
    pub fn from_message(message: &Dhcpv4) -> Self {
        Self {
            routers: message.routers.clone(),
            dns_servers: message.dns_servers.clone(),
            domain_search_length: message.domain_search_length,
            classless_routes: message.classless_routes.clone(),
            wpad: message.wpad.clone(),
        }
    }

    #[must_use]
    pub fn changed_fields(&self, other: &Self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.routers != other.routers {
            fields.push("routers");
        }
        if self.dns_servers != other.dns_servers {
            fields.push("dns_servers");
        }
        if self.domain_search_length != other.domain_search_length {
            fields.push("domain_search");
        }
        if self.classless_routes != other.classless_routes {
            fields.push("classless_static_routes");
        }
        if self.wpad != other.wpad {
            fields.push("wpad");
        }
        fields
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpEvent {
    pub indicator: Indicator,
    pub profile: String,
    pub transaction_id: u32,
    pub servers: Vec<ServerIdentity>,
    pub changed: Vec<String>,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpFinding {
    pub detection_id: String,
    pub profile: String,
    pub indicators: BTreeSet<Indicator>,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub reverify_vpn: bool,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub evidence: Vec<DhcpEvent>,
}

#[derive(Default)]
struct Profile {
    servers: BTreeSet<ServerIdentity>,
    accepted: Option<OptionSet>,
    evidence: Vec<DhcpEvent>,
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    let has = |indicator| indicators.contains(&indicator);
    Some(if has(Indicator::H1) && has(Indicator::H3) {
        Confidence::High
    } else if has(Indicator::H2) && has(Indicator::H3) {
        Confidence::Medium
    } else {
        Confidence::Low
    })
}

#[derive(Default)]
pub struct DhcpWatch {
    profiles: BTreeMap<String, Profile>,
    wpad_hash: Option<crate::baseline::NameHash>,
    transactions: VecDeque<(u32, u64, BTreeSet<ServerIdentity>)>,
    pub untracked_profiles: u64,
}

impl DhcpWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &mut self,
        profile: &str,
        source_mac: Option<Mac>,
        message: &Dhcpv4,
        at_ms: u64,
    ) -> Vec<DhcpEvent> {
        let kind = message.message_type;
        if !matches!(kind, Some(2 | 5)) {
            return Vec::new();
        }
        let identity = ServerIdentity {
            server: message.server_identifier,
            mac: source_mac,
        };
        let mut raised = Vec::new();
        let xid = message.transaction_id;
        let same = self.transaction(xid, identity.clone(), at_ms);
        if same.len() > 1 {
            raised.push(DhcpEvent {
                indicator: Indicator::H1,
                profile: profile.to_owned(),
                transaction_id: xid,
                servers: same,
                changed: Vec::new(),
                at_ms,
            });
        }
        raised.extend(self.lease(
            profile,
            identity,
            &OptionSet::from_message(message),
            kind == Some(5),
            xid,
            at_ms,
        ));
        self.remember(profile, &raised);
        raised
    }

    pub fn observe_adapter(
        &mut self,
        profile: &str,
        server: Ipv4Addr,
        options: &OptionSet,
        at_ms: u64,
    ) -> Vec<DhcpEvent> {
        let identity = ServerIdentity {
            server: Some(server),
            mac: None,
        };
        let raised = self.lease(profile, identity, options, true, 0, at_ms);
        self.remember(profile, &raised);
        raised
    }

    fn transaction(
        &mut self,
        xid: u32,
        identity: ServerIdentity,
        at_ms: u64,
    ) -> Vec<ServerIdentity> {
        while self
            .transactions
            .front()
            .is_some_and(|(_, time, _)| at_ms.saturating_sub(*time) > TRANSACTION_MEMORY_MS)
        {
            self.transactions.pop_front();
        }
        if let Some((_, _, servers)) = self.transactions.iter_mut().find(|(id, _, _)| *id == xid) {
            let merged = servers.iter().any(|known| {
                (known.server.is_some() && known.server == identity.server)
                    || (known.mac.is_some() && known.mac == identity.mac)
            });
            if !merged {
                servers.insert(identity);
            }
            return servers.iter().cloned().collect();
        }
        if self.transactions.len() >= MAX_TRANSACTIONS {
            self.transactions.pop_front();
        }
        self.transactions
            .push_back((xid, at_ms, BTreeSet::from([identity.clone()])));
        vec![identity]
    }

    fn lease(
        &mut self,
        profile: &str,
        identity: ServerIdentity,
        options: &OptionSet,
        accepted: bool,
        xid: u32,
        at_ms: u64,
    ) -> Vec<DhcpEvent> {
        if !self.profiles.contains_key(profile) && self.profiles.len() >= MAX_PROFILES {
            self.untracked_profiles += 1;
            return Vec::new();
        }
        let state = self.profiles.entry(profile.to_owned()).or_default();
        let mut raised = Vec::new();
        let known = state.servers.iter().any(|known| {
            (identity.server.is_some() && known.server == identity.server)
                || (identity.mac.is_some() && known.mac == identity.mac)
        });
        if !known && !state.servers.is_empty() {
            raised.push(DhcpEvent {
                indicator: Indicator::H2,
                profile: profile.to_owned(),
                transaction_id: xid,
                servers: vec![identity.clone()],
                changed: Vec::new(),
                at_ms,
            });
        }
        if let Some(previous) = &state.accepted {
            let hashed;
            let compared = match (&self.wpad_hash, &previous.wpad, &options.wpad) {
                (Some(hash), Some(old), Some(new))
                    if old.starts_with(HASHED) && !new.starts_with(HASHED) =>
                {
                    hashed = OptionSet {
                        wpad: Some(hash(new)),
                        ..options.clone()
                    };
                    &hashed
                }
                _ => options,
            };
            let changed = previous.changed_fields(compared);
            if !changed.is_empty() {
                raised.push(DhcpEvent {
                    indicator: Indicator::H3,
                    profile: profile.to_owned(),
                    transaction_id: xid,
                    servers: vec![identity.clone()],
                    changed: changed.iter().map(|field| (*field).to_owned()).collect(),
                    at_ms,
                });
            }
        }
        if accepted && (state.servers.is_empty() || raised.is_empty()) {
            if state.servers.len() < MAX_SERVERS_PER_PROFILE {
                state.servers.insert(identity);
            }
            state.accepted = Some(options.clone());
        }
        raised
    }

    fn remember(&mut self, profile: &str, raised: &[DhcpEvent]) {
        if raised.is_empty() {
            return;
        }
        if let Some(state) = self.profiles.get_mut(profile) {
            state.evidence.extend(raised.iter().cloned());
            if state.evidence.len() > MAX_EVIDENCE {
                let excess = state.evidence.len() - MAX_EVIDENCE;
                state.evidence.drain(..excess);
            }
        }
    }

    #[must_use]
    pub fn known(&self, profile: &str) -> (BTreeSet<ServerIdentity>, Option<OptionSet>) {
        self.profiles
            .get(profile)
            .map(|state| (state.servers.clone(), state.accepted.clone()))
            .unwrap_or_default()
    }

    #[must_use]
    pub fn profiles(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }

    pub fn hash_wpad_with(&mut self, hash: crate::baseline::NameHash) {
        self.wpad_hash = Some(hash);
    }

    #[must_use]
    pub fn hashed_options(&self, options: &OptionSet) -> Option<OptionSet> {
        let hash = self.wpad_hash.as_ref()?;
        Some(OptionSet {
            wpad: options.wpad.as_ref().map(|wpad| {
                if wpad.starts_with(HASHED) {
                    wpad.clone()
                } else {
                    hash(wpad)
                }
            }),
            ..options.clone()
        })
    }

    pub fn seed_options(&mut self, profile: &str, options: OptionSet) {
        if let Some(state) = self.profiles.get_mut(profile)
            && state.accepted.is_none()
        {
            state.accepted = Some(options);
        }
    }

    pub fn seed(&mut self, profile: &str, servers: &BTreeSet<ServerIdentity>) {
        if !self.profiles.contains_key(profile) && self.profiles.len() >= MAX_PROFILES {
            self.untracked_profiles += 1;
            return;
        }
        let state = self.profiles.entry(profile.to_owned()).or_default();
        for server in servers {
            if state.servers.len() >= MAX_SERVERS_PER_PROFILE {
                break;
            }
            state.servers.insert(server.clone());
        }
    }

    pub fn accept(&mut self, profile: &str, identity: ServerIdentity, options: OptionSet) {
        if !self.profiles.contains_key(profile) && self.profiles.len() >= MAX_PROFILES {
            self.untracked_profiles += 1;
            return;
        }
        let state = self.profiles.entry(profile.to_owned()).or_default();
        if state.servers.len() < MAX_SERVERS_PER_PROFILE {
            state.servers.insert(identity);
        }
        state.accepted = Some(options);
    }

    #[must_use]
    pub fn findings(&self) -> Vec<DhcpFinding> {
        let mut out = Vec::new();
        for (profile, state) in &self.profiles {
            let indicators: BTreeSet<Indicator> =
                state.evidence.iter().map(|event| event.indicator).collect();
            let Some(level) = confidence(&indicators) else {
                continue;
            };
            out.push(DhcpFinding {
                detection_id: DETECTION_ID.to_owned(),
                profile: profile.clone(),
                indicators,
                confidence: level,
                evidence_class: "suspected".to_owned(),
                reverify_vpn: state.evidence.iter().any(|event| {
                    event
                        .changed
                        .iter()
                        .any(|field| field == "classless_static_routes")
                }),
                first_seen_ms: state.evidence.first().map_or(0, |event| event.at_ms),
                last_seen_ms: state.evidence.last().map_or(0, |event| event.at_ms),
                evidence: state.evidence.clone(),
            });
        }
        out
    }
}
