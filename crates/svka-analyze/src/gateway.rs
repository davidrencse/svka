use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use svka_parse::Mac;

use crate::arp::Confidence;

pub const GATEWAY_DETECTION_ID: &str = "D-GW-01";
pub const REDIRECT_DETECTION_ID: &str = "D-ICMP-01";
const CORRELATION_WINDOW_MS: u64 = 60_000;
const MAX_IDENTITIES_PER_PROFILE: usize = 32;
const MAX_PROFILES: usize = 256;
const MAX_EVIDENCE: usize = 64;
const MAX_REDIRECTS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GatewayIdentity {
    pub interface: u32,
    pub gateway: IpAddr,
    pub mac: Option<Mac>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    G1,
    G2,
    G3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayEvent {
    pub indicator: Indicator,
    pub profile: String,
    pub previous: Option<GatewayIdentity>,
    pub current: GatewayIdentity,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFinding {
    pub detection_id: String,
    pub profile: String,
    pub indicators: BTreeSet<Indicator>,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub evidence: Vec<GatewayEvent>,
}

#[derive(Default)]
struct Profile {
    history: BTreeSet<GatewayIdentity>,
    trusted: Option<BTreeSet<(IpAddr, Option<Mac>)>>,
    required: bool,
    current: BTreeMap<u32, GatewayIdentity>,
    link_down: BTreeSet<u32>,
    evidence: Vec<GatewayEvent>,
}

fn same_router(left: &GatewayIdentity, right: &GatewayIdentity) -> bool {
    left.gateway == right.gateway
        && (left.mac.is_none() || right.mac.is_none() || left.mac == right.mac)
}

fn same(left: &GatewayIdentity, right: &GatewayIdentity) -> bool {
    left.interface == right.interface
        && left.gateway == right.gateway
        && (left.mac.is_none() || right.mac.is_none() || left.mac == right.mac)
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    let has = |indicator| indicators.contains(&indicator);
    Some(if has(Indicator::G2) && has(Indicator::G3) {
        Confidence::High
    } else if has(Indicator::G1) && has(Indicator::G2) {
        Confidence::Medium
    } else {
        Confidence::Low
    })
}

#[derive(Default)]
pub struct GatewayWatch {
    profiles: BTreeMap<String, Profile>,
    mitm_indicators: BTreeMap<u32, u64>,
    pub untracked_profiles: u64,
}

impl GatewayWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn profile(&mut self, profile: &str) -> Option<&mut Profile> {
        if !self.profiles.contains_key(profile) && self.profiles.len() >= MAX_PROFILES {
            self.untracked_profiles += 1;
            return None;
        }
        Some(self.profiles.entry(profile.to_owned()).or_default())
    }

    pub fn trust(&mut self, profile: &str, gateway: IpAddr, mac: Option<Mac>, required: bool) {
        if let Some(state) = self.profile(profile) {
            state
                .trusted
                .get_or_insert_with(BTreeSet::new)
                .insert((gateway, mac));
            state.required |= required;
        }
    }

    #[must_use]
    pub fn known(&self, profile: &str) -> BTreeSet<(IpAddr, Option<Mac>)> {
        self.profiles
            .get(profile)
            .map(|state| {
                state
                    .history
                    .iter()
                    .map(|identity| (identity.gateway, identity.mac))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn profiles(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }

    pub fn seed(&mut self, profile: &str, known: &BTreeSet<(IpAddr, Option<Mac>)>) {
        if let Some(state) = self.profile(profile) {
            for (gateway, mac) in known {
                if state.history.len() >= MAX_IDENTITIES_PER_PROFILE {
                    break;
                }
                state.history.insert(GatewayIdentity {
                    interface: 0,
                    gateway: *gateway,
                    mac: *mac,
                });
            }
        }
    }

    pub fn link_down(&mut self, profile: &str, interface: u32) {
        if let Some(state) = self.profile(profile) {
            state.link_down.insert(interface);
        }
    }

    pub fn note_mitm_indicator(&mut self, interface: u32, at_ms: u64) {
        self.mitm_indicators.insert(interface, at_ms);
    }

    pub fn observe(
        &mut self,
        profile: &str,
        identity: GatewayIdentity,
        at_ms: u64,
    ) -> Vec<GatewayEvent> {
        let recent_mitm = self
            .mitm_indicators
            .get(&identity.interface)
            .is_some_and(|time| time.abs_diff(at_ms) <= CORRELATION_WINDOW_MS);
        let Some(state) = self.profile(profile) else {
            return Vec::new();
        };
        let previous = state.current.get(&identity.interface).cloned();
        let changed = previous.as_ref().is_some_and(|old| !same(old, &identity));
        let link_was_down = state.link_down.remove(&identity.interface);
        let untrusted = match &state.trusted {
            Some(trusted) => {
                !trusted.contains(&(identity.gateway, identity.mac))
                    && !trusted.contains(&(identity.gateway, None))
            }
            None => {
                !state.history.is_empty()
                    && !state
                        .history
                        .iter()
                        .any(|known| same_router(known, &identity))
            }
        };
        let mut raised = Vec::new();
        let mut push = |indicator| {
            raised.push(GatewayEvent {
                indicator,
                profile: profile.to_owned(),
                previous: previous.clone(),
                current: identity.clone(),
                at_ms,
            });
        };
        if untrusted && (changed || previous.is_none()) {
            push(Indicator::G1);
        }
        if changed && !link_was_down {
            push(Indicator::G2);
            if recent_mitm {
                push(Indicator::G3);
            }
        }
        if raised.is_empty() && state.history.len() < MAX_IDENTITIES_PER_PROFILE {
            state.history.insert(identity.clone());
        }
        state.current.insert(identity.interface, identity);
        state.evidence.extend(raised.iter().cloned());
        if state.evidence.len() > MAX_EVIDENCE {
            let excess = state.evidence.len() - MAX_EVIDENCE;
            state.evidence.drain(..excess);
        }
        raised
    }

    #[must_use]
    pub fn findings(&self) -> Vec<GatewayFinding> {
        let mut out = Vec::new();
        for (profile, state) in &self.profiles {
            let indicators: BTreeSet<Indicator> =
                state.evidence.iter().map(|event| event.indicator).collect();
            let Some(level) = confidence(&indicators) else {
                continue;
            };
            let violation = state.required && indicators.contains(&Indicator::G1);
            out.push(GatewayFinding {
                detection_id: GATEWAY_DETECTION_ID.to_owned(),
                profile: profile.clone(),
                indicators,
                confidence: level,
                evidence_class: if violation {
                    "confirmed_violation"
                } else {
                    "suspected"
                }
                .to_owned(),
                first_seen_ms: state.evidence.first().map_or(0, |event| event.at_ms),
                last_seen_ms: state.evidence.last().map_or(0, |event| event.at_ms),
                evidence: state.evidence.clone(),
            });
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub interface: u32,
    pub from: IpAddr,
    pub new_gateway: IpAddr,
    pub destination: Option<IpAddr>,
    pub at_ms: u64,
    pub route_exception_seen: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectFinding {
    pub detection_id: String,
    pub redirect: Redirect,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub accept_redirects: Option<bool>,
}

#[derive(Default)]
pub struct RedirectWatch {
    redirects: Vec<Redirect>,
    accept_redirects: Option<bool>,
    pub dropped: u64,
}

impl RedirectWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_accept_redirects(&mut self, accepted: bool) {
        self.accept_redirects = Some(accepted);
    }

    pub fn observe(
        &mut self,
        interface: u32,
        from: IpAddr,
        new_gateway: IpAddr,
        destination: Option<IpAddr>,
        at_ms: u64,
    ) {
        if self.redirects.len() >= MAX_REDIRECTS {
            self.redirects.remove(0);
            self.dropped += 1;
        }
        self.redirects.push(Redirect {
            interface,
            from,
            new_gateway,
            destination,
            at_ms,
            route_exception_seen: false,
        });
    }

    pub fn route_exception(&mut self, destination: IpAddr, next_hop: IpAddr, at_ms: u64) -> bool {
        let mut matched = false;
        for redirect in &mut self.redirects {
            if redirect.new_gateway == next_hop
                && redirect
                    .destination
                    .is_none_or(|target| target == destination)
                && at_ms >= redirect.at_ms
            {
                redirect.route_exception_seen = true;
                matched = true;
            }
        }
        matched
    }

    #[must_use]
    pub fn findings(&self) -> Vec<RedirectFinding> {
        self.redirects
            .iter()
            .map(|redirect| RedirectFinding {
                detection_id: REDIRECT_DETECTION_ID.to_owned(),
                redirect: redirect.clone(),
                confidence: if redirect.route_exception_seen {
                    Confidence::High
                } else {
                    Confidence::Low
                },
                evidence_class: "suspected".to_owned(),
                accept_redirects: self.accept_redirects,
            })
            .collect()
    }
}
