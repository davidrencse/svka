use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    Observed,
    Inferred,
    PotentialExposure,
    Suspected,
    ConfirmedViolation,
    ConfirmedCompromise,
    FormallyVerified,
    Unknown,
}

impl EvidenceClass {
    #[must_use]
    pub const fn display_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Observed => 1,
            Self::Inferred => 2,
            Self::PotentialExposure => 3,
            Self::Suspected => 4,
            Self::ConfirmedViolation => 5,
            Self::ConfirmedCompromise => 6,
            Self::FormallyVerified => 7,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L4Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Raw,
    Other,
}
