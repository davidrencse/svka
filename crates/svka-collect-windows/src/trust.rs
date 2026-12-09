use serde::{Deserialize, Serialize};

pub const ANCHOR_STORES: [&str; 2] = ["Root", "AuthRoot"];
pub const DISALLOWED_STORE: &str = "Disallowed";
pub const MAX_ANCHORS: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchor {
    pub location: String,
    pub store: String,
    pub sha1: String,
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub self_issued: bool,
    pub name_constrained: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustInventory {
    pub anchors: Vec<TrustAnchor>,
    pub microsoft_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microsoft_list_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[must_use]
pub fn filetime_to_unix(low: u32, high: u32) -> i64 {
    let ticks = (u64::from(high) << 32) | u64::from(low);
    let seconds = (ticks / 10_000_000).saturating_sub(11_644_473_600);
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

#[cfg(windows)]
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    out
}
