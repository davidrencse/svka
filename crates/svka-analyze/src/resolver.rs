use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::arp::Confidence;

pub const DETECTION_ID: &str = "D-DNS-01";
pub const MAX_RESOLVERS: usize = 1_024;
pub const MAX_PIDS: usize = 32;
pub const MAX_LEARNED_DOH: usize = 1_024;
pub const KNOWN_DOH_NAMES: [&str; 10] = [
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
];

pub const KNOWN_DOH: [IpAddr; 14] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)),
    IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)),
    IpAddr::V4(Ipv4Addr::new(208, 67, 220, 220)),
    IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)),
    IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)),
    IpAddr::V6(Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff)),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransport {
    Do53,
    Dot,
    Doq,
    Doh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedResolver {
    pub address: IpAddr,
    pub transports: BTreeSet<DnsTransport>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverContact {
    pub pid: Option<u32>,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub protocol: Protocol,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverFinding {
    pub detection_id: String,
    pub resolver: IpAddr,
    pub transport: DnsTransport,
    pub pids: BTreeSet<u32>,
    pub contacts: u64,
    pub first_ms: u64,
    pub last_ms: u64,
    pub reason: String,
    pub confidence: Confidence,
    pub evidence_class: String,
}

#[must_use]
pub fn transport(protocol: Protocol, remote: IpAddr, port: u16) -> Option<DnsTransport> {
    match (protocol, port) {
        (_, 53) => Some(DnsTransport::Do53),
        (Protocol::Tcp, 853) => Some(DnsTransport::Dot),
        (Protocol::Udp, 853) => Some(DnsTransport::Doq),
        (Protocol::Tcp, 443) if KNOWN_DOH.contains(&remote) => Some(DnsTransport::Doh),
        _ => None,
    }
}

fn local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct ResolverWatch {
    policy: Option<Vec<ApprovedResolver>>,
    configured: BTreeMap<u32, BTreeSet<IpAddr>>,
    findings: BTreeMap<(IpAddr, DnsTransport), ResolverFinding>,
    learned_doh: BTreeSet<IpAddr>,
    pub unevaluated: u64,
    pub untracked: u64,
}

impl ResolverWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enforce(&mut self, approved: Vec<ApprovedResolver>) {
        self.policy = Some(approved);
    }

    pub fn configured(&mut self, interface: u32, servers: &[IpAddr]) {
        if servers.is_empty() {
            self.configured.remove(&interface);
        } else if self.configured.contains_key(&interface) || self.configured.len() < MAX_RESOLVERS
        {
            self.configured
                .insert(interface, servers.iter().copied().collect());
        }
    }

    pub fn add_configured(&mut self, interface: u32, servers: &[IpAddr]) {
        if servers.is_empty()
            || (!self.configured.contains_key(&interface) && self.configured.len() >= MAX_RESOLVERS)
        {
            return;
        }
        let entry = self.configured.entry(interface).or_default();
        for server in servers {
            if entry.len() < MAX_RESOLVERS {
                entry.insert(*server);
            }
        }
    }

    pub fn note_resolution(&mut self, name: &str, addresses: &[IpAddr]) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if !KNOWN_DOH_NAMES.contains(&name.as_str()) {
            return;
        }
        for address in addresses {
            if self.learned_doh.len() >= MAX_LEARNED_DOH {
                break;
            }
            self.learned_doh.insert(*address);
        }
    }

    #[must_use]
    pub fn classify(&self, protocol: Protocol, remote: IpAddr, port: u16) -> Option<DnsTransport> {
        transport(protocol, remote, port).or_else(|| {
            (protocol == Protocol::Tcp && port == 443 && self.learned_doh.contains(&remote))
                .then_some(DnsTransport::Doh)
        })
    }

    pub fn forget_interface(&mut self, interface: u32) {
        self.configured.remove(&interface);
    }

    fn verdict(
        &self,
        remote: IpAddr,
        kind: DnsTransport,
    ) -> Option<(String, Confidence, &'static str)> {
        if let Some(approved) = &self.policy {
            let allowed = approved
                .iter()
                .any(|entry| entry.address == remote && entry.transports.contains(&kind));
            return (!allowed).then(|| {
                (
                    format!("{remote} over {kind:?} is not an approved resolver and transport"),
                    Confidence::High,
                    "confirmed_violation",
                )
            });
        }
        let configured = self
            .configured
            .values()
            .any(|servers| servers.contains(&remote));
        if configured {
            return None;
        }
        let reason = if kind == DnsTransport::Do53 {
            format!("plain DNS sent to {remote}, which no adapter is configured to use")
        } else {
            format!(
                "encrypted DNS over {kind:?} to {remote} bypasses the resolvers the adapters are configured to use"
            )
        };
        Some((reason, Confidence::Medium, "suspected"))
    }

    pub fn observe(&mut self, contact: &ResolverContact) -> bool {
        if local(contact.remote) {
            return false;
        }
        let Some(kind) = self.classify(contact.protocol, contact.remote, contact.remote_port)
        else {
            return false;
        };
        if self.policy.is_none() && self.configured.is_empty() {
            self.unevaluated += 1;
            return false;
        }
        let Some((reason, confidence, class)) = self.verdict(contact.remote, kind) else {
            return false;
        };
        let key = (contact.remote, kind);
        if !self.findings.contains_key(&key) && self.findings.len() >= MAX_RESOLVERS {
            self.untracked += 1;
            return true;
        }
        let entry = self.findings.entry(key).or_insert_with(|| ResolverFinding {
            detection_id: DETECTION_ID.to_owned(),
            resolver: contact.remote,
            transport: kind,
            pids: BTreeSet::new(),
            contacts: 0,
            first_ms: contact.at_ms,
            last_ms: contact.at_ms,
            reason: reason.clone(),
            confidence,
            evidence_class: class.to_owned(),
        });
        entry.contacts += 1;
        entry.first_ms = entry.first_ms.min(contact.at_ms);
        entry.last_ms = entry.last_ms.max(contact.at_ms);
        entry.reason = reason;
        entry.confidence = confidence;
        class.clone_into(&mut entry.evidence_class);
        if let Some(pid) = contact.pid
            && entry.pids.len() < MAX_PIDS
        {
            entry.pids.insert(pid);
        }
        true
    }

    #[must_use]
    pub fn findings(&self) -> Vec<ResolverFinding> {
        let mut out: Vec<ResolverFinding> = self.findings.values().cloned().collect();
        out.sort_by(|left, right| {
            right
                .confidence
                .cmp(&left.confidence)
                .then(left.resolver.cmp(&right.resolver))
        });
        out
    }
}
