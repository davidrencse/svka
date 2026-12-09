use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};
use svka_parse::{Icmpv6, Mac, NdpOption};

use crate::arp::Confidence;

pub const DETECTION_ID: &str = "D-NDP-01";
const DEPRECATION_WINDOW_MS: u64 = 120_000;
const MAX_ROUTERS_PER_PROFILE: usize = 16;
const MAX_PROFILES: usize = 256;
const MAX_EVIDENCE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    N1,
    N2,
    N3,
    N4,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Router {
    pub address: Ipv6Addr,
    pub mac: Option<Mac>,
    pub rdnss: Vec<Ipv6Addr>,
    pub prefixes: Vec<(Ipv6Addr, u8)>,
    pub lifetime_seconds: u16,
    pub last_seen_ms: u64,
    pub deprecated_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpEvent {
    pub indicator: Indicator,
    pub profile: String,
    pub router: Ipv6Addr,
    pub macs: Vec<Mac>,
    pub detail: String,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpFinding {
    pub detection_id: String,
    pub profile: String,
    pub indicators: BTreeSet<Indicator>,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub evidence: Vec<NdpEvent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpCounters {
    pub advertisements: u64,
    pub invalid_hop_limit: u64,
    pub untracked_routers: u64,
    pub untracked_profiles: u64,
}

#[derive(Default)]
struct Profile {
    trusted: bool,
    routers: BTreeMap<Ipv6Addr, Router>,
    evidence: Vec<NdpEvent>,
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>, trusted: bool) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    let has = |indicator| indicators.contains(&indicator);
    Some(
        if has(Indicator::N1) && (has(Indicator::N2) || has(Indicator::N4)) {
            Confidence::High
        } else if trusted && (has(Indicator::N1) || has(Indicator::N3)) {
            Confidence::Medium
        } else {
            Confidence::Low
        },
    )
}

#[derive(Default)]
pub struct NdpWatch {
    profiles: BTreeMap<String, Profile>,
    counters: NdpCounters,
}

impl NdpWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn counters(&self) -> &NdpCounters {
        &self.counters
    }

    pub fn mark_trusted(&mut self, profile: &str) {
        if let Some(state) = self.profile(profile) {
            state.trusted = true;
        }
    }

    #[must_use]
    pub fn profiles(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }

    #[must_use]
    pub fn known(&self, profile: &str) -> Vec<Router> {
        self.profiles
            .get(profile)
            .map(|state| {
                state
                    .routers
                    .values()
                    .filter(|router| router.deprecated_at_ms.is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn seed(&mut self, profile: &str, routers: &[Router]) {
        let Some(state) = self.profile(profile) else {
            return;
        };
        for router in routers {
            if state.routers.len() >= MAX_ROUTERS_PER_PROFILE {
                break;
            }
            state
                .routers
                .entry(router.address)
                .or_insert_with(|| Router {
                    last_seen_ms: 0,
                    deprecated_at_ms: None,
                    ..router.clone()
                });
        }
    }

    fn profile(&mut self, profile: &str) -> Option<&mut Profile> {
        if !self.profiles.contains_key(profile) && self.profiles.len() >= MAX_PROFILES {
            self.counters.untracked_profiles += 1;
            return None;
        }
        Some(self.profiles.entry(profile.to_owned()).or_default())
    }

    pub fn observe(
        &mut self,
        profile: &str,
        source: Ipv6Addr,
        hop_limit: u8,
        frame_mac: Option<Mac>,
        message: &Icmpv6,
        at_ms: u64,
    ) -> Vec<NdpEvent> {
        if hop_limit != 255 {
            self.counters.invalid_hop_limit += 1;
            return Vec::new();
        }
        match message {
            Icmpv6::RouterAdvertisement {
                router_lifetime_seconds,
                options,
                ..
            } => {
                self.counters.advertisements += 1;
                let mac = message.link_address().or(frame_mac);
                let rdnss: Vec<Ipv6Addr> = options
                    .iter()
                    .flat_map(|option| match option {
                        NdpOption::RecursiveDns { servers, .. } => servers.clone(),
                        _ => Vec::new(),
                    })
                    .collect();
                let prefixes = options
                    .iter()
                    .filter_map(|option| match option {
                        NdpOption::Prefix(info) => Some((info.prefix, info.prefix_length)),
                        _ => None,
                    })
                    .collect();
                self.router(
                    profile,
                    Router {
                        address: source,
                        mac,
                        rdnss,
                        prefixes,
                        lifetime_seconds: *router_lifetime_seconds,
                        last_seen_ms: at_ms,
                        deprecated_at_ms: None,
                    },
                )
            }
            Icmpv6::NeighborAdvertisement {
                override_flag: true,
                target,
                ..
            } => match message.link_address().or(frame_mac) {
                Some(mac) => self.neighbor(profile, *target, mac, at_ms),
                None => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    pub fn observe_route_table(
        &mut self,
        profile: &str,
        router: Ipv6Addr,
        mac: Option<Mac>,
        at_ms: u64,
    ) -> Vec<NdpEvent> {
        let known_rdnss = self
            .profiles
            .get(profile)
            .and_then(|state| state.routers.get(&router))
            .map(|known| known.rdnss.clone())
            .unwrap_or_default();
        self.router(
            profile,
            Router {
                address: router,
                mac,
                rdnss: known_rdnss,
                prefixes: Vec::new(),
                lifetime_seconds: 1,
                last_seen_ms: at_ms,
                deprecated_at_ms: None,
            },
        )
    }

    pub fn neighbor(
        &mut self,
        profile: &str,
        target: Ipv6Addr,
        mac: Mac,
        at_ms: u64,
    ) -> Vec<NdpEvent> {
        let Some(state) = self.profile(profile) else {
            return Vec::new();
        };
        let Some(known) = state.routers.get(&target) else {
            return Vec::new();
        };
        let Some(old) = known.mac.filter(|old| *old != mac) else {
            return Vec::new();
        };
        let raised = vec![NdpEvent {
            indicator: Indicator::N4,
            profile: profile.to_owned(),
            router: target,
            macs: vec![old, mac],
            detail:
                "neighbor advertisement override for a router address from a different link address"
                    .to_owned(),
            at_ms,
        }];
        remember(state, &raised);
        raised
    }

    fn router(&mut self, profile: &str, router: Router) -> Vec<NdpEvent> {
        let mut untracked = false;
        let Some(state) = self.profile(profile) else {
            return Vec::new();
        };
        let at_ms = router.last_seen_ms;
        let address = router.address;
        let mut raised = Vec::new();
        let event = |indicator, macs: Vec<Mac>, detail: String| NdpEvent {
            indicator,
            profile: profile.to_owned(),
            router: address,
            macs,
            detail,
            at_ms,
        };
        if let Some(known) = state.routers.get_mut(&address) {
            if known.rdnss != router.rdnss && !router.rdnss.is_empty() {
                raised.push(event(
                    Indicator::N3,
                    router.mac.into_iter().collect(),
                    format!(
                        "recursive DNS servers changed from {:?} to {:?}",
                        known.rdnss, router.rdnss
                    ),
                ));
            }
            if let (Some(old), Some(new)) = (known.mac, router.mac)
                && old != new
            {
                raised.push(event(
                    Indicator::N4,
                    vec![old, new],
                    "router link address changed".to_owned(),
                ));
            }
            let deprecated_at_ms = if router.lifetime_seconds == 0 {
                known.deprecated_at_ms.or(Some(at_ms))
            } else {
                None
            };
            *known = Router {
                deprecated_at_ms,
                ..router
            };
        } else {
            for (indicator, detail) in unknown_router(state, &router) {
                raised.push(event(indicator, router.mac.into_iter().collect(), detail));
            }
            if state.routers.len() < MAX_ROUTERS_PER_PROFILE {
                let deprecated_at_ms = (router.lifetime_seconds == 0).then_some(at_ms);
                state.routers.insert(
                    address,
                    Router {
                        deprecated_at_ms,
                        ..router
                    },
                );
            } else {
                untracked = true;
            }
        }
        remember(state, &raised);
        if untracked {
            self.counters.untracked_routers += 1;
        }
        raised
    }

    #[must_use]
    pub fn findings(&self) -> Vec<NdpFinding> {
        let mut out = Vec::new();
        for (profile, state) in &self.profiles {
            let indicators: BTreeSet<Indicator> =
                state.evidence.iter().map(|event| event.indicator).collect();
            let Some(level) = confidence(&indicators, state.trusted) else {
                continue;
            };
            out.push(NdpFinding {
                detection_id: DETECTION_ID.to_owned(),
                profile: profile.clone(),
                indicators,
                confidence: level,
                evidence_class: "suspected".to_owned(),
                first_seen_ms: state.evidence.first().map_or(0, |event| event.at_ms),
                last_seen_ms: state.evidence.last().map_or(0, |event| event.at_ms),
                evidence: state.evidence.clone(),
            });
        }
        out
    }
}

fn unknown_router(state: &Profile, router: &Router) -> Vec<(Indicator, String)> {
    let mut out = Vec::new();
    if state.routers.is_empty() {
        return out;
    }
    let at_ms = router.last_seen_ms;
    out.push((
        Indicator::N1,
        "router not in the profile's known router set".to_owned(),
    ));
    let recently_deprecated = state.routers.values().any(|known| {
        known
            .deprecated_at_ms
            .is_some_and(|time| at_ms.saturating_sub(time) <= DEPRECATION_WINDOW_MS)
    });
    if recently_deprecated {
        out.push((
            Indicator::N2,
            "a known router advertised lifetime 0 before this router appeared".to_owned(),
        ));
    }
    let known_rdnss: BTreeSet<Ipv6Addr> = state
        .routers
        .values()
        .flat_map(|known| known.rdnss.iter().copied())
        .collect();
    if router
        .rdnss
        .iter()
        .any(|server| !known_rdnss.contains(server))
    {
        out.push((
            Indicator::N3,
            format!(
                "new router announces recursive DNS servers {:?}",
                router.rdnss
            ),
        ));
    }
    out
}

fn remember(state: &mut Profile, raised: &[NdpEvent]) {
    state.evidence.extend(raised.iter().cloned());
    if state.evidence.len() > MAX_EVIDENCE {
        let excess = state.evidence.len() - MAX_EVIDENCE;
        state.evidence.drain(..excess);
    }
}
