use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use svka_parse::{DnsMessage, RecordData};

use crate::arp::Confidence;

pub const DETECTION_ID: &str = "D-DNS-02";
const TRANSACTION_WINDOW_MS: u64 = 5_000;
const MAX_TRANSACTIONS: usize = 1_024;
const MAX_NAMES: usize = 16_384;
const MAX_ADDRESSES_PER_NAME: usize = 32;
const MAX_EVIDENCE: usize = 256;
const LOCAL_SUFFIXES: [&str; 8] = [
    ".local.",
    ".lan.",
    ".home.arpa.",
    ".internal.",
    ".localhost.",
    ".in-addr.arpa.",
    ".ip6.arpa.",
    ".corp.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    Q1,
    Q2,
    Q3,
    Q4,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEvent {
    pub indicator: Indicator,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub detail: String,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFinding {
    pub detection_id: String,
    pub name: String,
    pub indicators: BTreeSet<Indicator>,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub evidence: Vec<DnsEvent>,
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    Some(
        if indicators.contains(&Indicator::Q1) || indicators.contains(&Indicator::Q4) {
            Confidence::High
        } else if indicators.contains(&Indicator::Q3) {
            Confidence::Medium
        } else {
            Confidence::Low
        },
    )
}

#[must_use]
pub fn is_internal(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_internal(IpAddr::V4(v4)))
        }
    }
}

fn normalize(name: &str) -> String {
    let mut out = name.trim().to_ascii_lowercase();
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

fn is_public_name(name: &str) -> bool {
    let labels = name.trim_end_matches('.').split('.').count();
    let dotted = format!(".{name}");
    labels >= 2 && !LOCAL_SUFFIXES.iter().any(|suffix| dotted.ends_with(suffix))
}

fn range(address: IpAddr) -> (u8, u128) {
    match address {
        IpAddr::V4(v4) => (4, u128::from(u32::from(v4) >> 16)),
        IpAddr::V6(v6) => (6, u128::from(v6) >> 96),
    }
}

#[must_use]
pub fn parse_results(results: &[String]) -> Vec<IpAddr> {
    results
        .iter()
        .filter_map(|text| {
            let text = text.trim();
            let text = text.strip_prefix("::ffff:").unwrap_or(text);
            text.parse().ok()
        })
        .collect()
}

struct Transaction {
    id: u16,
    port: u16,
    name: String,
    resolver: Option<IpAddr>,
    answers: Option<BTreeSet<IpAddr>>,
    at_ms: u64,
}

#[derive(Default)]
pub struct DnsWatch {
    split_suffixes: Vec<String>,
    history: BTreeMap<String, BTreeSet<IpAddr>>,
    transactions: VecDeque<Transaction>,
    evidence: BTreeMap<String, Vec<DnsEvent>>,
    pub untracked_names: u64,
}

impl DnsWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_split(&mut self, suffix: &str) {
        self.split_suffixes.push(format!(".{}", normalize(suffix)));
    }

    fn split(&self, name: &str) -> bool {
        let dotted = format!(".{name}");
        self.split_suffixes
            .iter()
            .any(|suffix| dotted.ends_with(suffix.as_str()))
    }

    fn record(&mut self, event: DnsEvent) {
        if !self.evidence.contains_key(&event.name) && self.evidence.len() >= MAX_NAMES {
            self.untracked_names += 1;
            return;
        }
        let list = self.evidence.entry(event.name.clone()).or_default();
        if list.len() >= MAX_EVIDENCE {
            list.remove(0);
        }
        list.push(event);
    }

    pub fn observe_answer(
        &mut self,
        name: &str,
        addresses: &[IpAddr],
        at_ms: u64,
    ) -> Vec<DnsEvent> {
        let name = normalize(name);
        let mut raised = Vec::new();
        if addresses.is_empty() {
            return raised;
        }
        if is_public_name(&name) && !self.split(&name) {
            let internal: Vec<IpAddr> = addresses
                .iter()
                .copied()
                .filter(|address| is_internal(*address))
                .collect();
            if !internal.is_empty() {
                raised.push(DnsEvent {
                    indicator: Indicator::Q3,
                    name: name.clone(),
                    addresses: internal,
                    detail: "public name resolved to a private, loopback, or link-local address"
                        .to_owned(),
                    at_ms,
                });
            }
        }
        if let Some(known) = self.history.get(&name) {
            let ranges: BTreeSet<(u8, u128)> =
                known.iter().map(|address| range(*address)).collect();
            let outside = addresses
                .iter()
                .all(|address| !ranges.contains(&range(*address)));
            if outside && !known.is_empty() {
                raised.push(DnsEvent {
                    indicator: Indicator::Q2,
                    name: name.clone(),
                    addresses: addresses.to_vec(),
                    detail: format!(
                        "answer left the address ranges seen before ({} known addresses)",
                        known.len()
                    ),
                    at_ms,
                });
            }
        }
        if self.history.contains_key(&name) || self.history.len() < MAX_NAMES {
            let known = self.history.entry(name).or_default();
            for address in addresses {
                if known.len() < MAX_ADDRESSES_PER_NAME {
                    known.insert(*address);
                }
            }
        } else {
            self.untracked_names += 1;
        }
        for event in &raised {
            self.record(event.clone());
        }
        raised
    }

    fn expire(&mut self, at_ms: u64) {
        while self.transactions.front().is_some_and(|transaction| {
            at_ms.saturating_sub(transaction.at_ms) > TRANSACTION_WINDOW_MS
        }) {
            self.transactions.pop_front();
        }
    }

    pub fn observe_message(
        &mut self,
        source: IpAddr,
        destination: IpAddr,
        source_port: u16,
        destination_port: u16,
        message: &DnsMessage,
        at_ms: u64,
    ) -> Vec<DnsEvent> {
        self.expire(at_ms);
        let Some(question) = message.questions.first() else {
            return Vec::new();
        };
        let name = normalize(&question.name);
        if !message.response {
            if self.transactions.len() >= MAX_TRANSACTIONS {
                self.transactions.pop_front();
            }
            self.transactions.push_back(Transaction {
                id: message.id,
                port: source_port,
                name,
                resolver: Some(destination),
                answers: None,
                at_ms,
            });
            return Vec::new();
        }
        let answers: BTreeSet<IpAddr> = message
            .answers
            .iter()
            .filter_map(|record| match record.data {
                RecordData::A { address } => Some(IpAddr::V4(address)),
                RecordData::Aaaa { address } => Some(IpAddr::V6(address)),
                _ => None,
            })
            .collect();
        let mut raised = Vec::new();
        let found = self.transactions.iter_mut().find(|transaction| {
            transaction.id == message.id
                && transaction.port == destination_port
                && transaction.name == name
        });
        if let Some(transaction) = found {
            if let Some(resolver) = transaction.resolver
                && resolver != source
            {
                raised.push(DnsEvent {
                    indicator: Indicator::Q4,
                    name: name.clone(),
                    addresses: answers.iter().copied().collect(),
                    detail: format!("response came from {source} but the query went to {resolver}"),
                    at_ms,
                });
            }
            match &transaction.answers {
                Some(previous) if *previous != answers => raised.push(DnsEvent {
                    indicator: Indicator::Q1,
                    name: name.clone(),
                    addresses: previous.union(&answers).copied().collect(),
                    detail: "two responses for one query carried different answers".to_owned(),
                    at_ms,
                }),
                Some(_) => {}
                None => transaction.answers = Some(answers.clone()),
            }
        } else {
            if self.transactions.len() >= MAX_TRANSACTIONS {
                self.transactions.pop_front();
            }
            self.transactions.push_back(Transaction {
                id: message.id,
                port: destination_port,
                name: name.clone(),
                resolver: None,
                answers: Some(answers.clone()),
                at_ms,
            });
        }
        for event in &raised {
            self.record(event.clone());
        }
        let addresses: Vec<IpAddr> = answers.into_iter().collect();
        raised.extend(self.observe_answer(&name, &addresses, at_ms));
        raised
    }

    #[must_use]
    pub fn findings(&self) -> Vec<DnsFinding> {
        self.evidence
            .iter()
            .filter_map(|(name, evidence)| {
                let indicators: BTreeSet<Indicator> =
                    evidence.iter().map(|event| event.indicator).collect();
                Some(DnsFinding {
                    detection_id: DETECTION_ID.to_owned(),
                    name: name.clone(),
                    confidence: confidence(&indicators)?,
                    indicators,
                    evidence_class: "suspected".to_owned(),
                    evidence: evidence.clone(),
                })
            })
            .collect()
    }
}
