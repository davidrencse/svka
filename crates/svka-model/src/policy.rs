use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ids::{ContentHash, IdError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LanguageVersion {
    pub major: u32,
    pub minor: u32,
}

impl TryFrom<String> for LanguageVersion {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (major, minor) = value.split_once('.').ok_or(IdError::InvalidVersion)?;
        let parse = |part: &str| -> Result<u32, IdError> {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(IdError::InvalidVersion);
            }
            part.parse().map_err(|_| IdError::InvalidVersion)
        };
        Ok(Self {
            major: parse(major)?,
            minor: parse(minor)?,
        })
    }
}

impl From<LanguageVersion> for String {
    fn from(value: LanguageVersion) -> Self {
        value.to_string()
    }
}

impl fmt::Display for LanguageVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySet {
    #[serde(rename = "type")]
    pub element_type: String,
    pub elements: Vec<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleKind {
    Requirement,
    Prohibition,
    Access,
    FindingTrigger,
    ConfigValue,
    Assumption,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Observed,
    Modeled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan {
    pub file: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub rule_id: String,
    pub policy_name: String,
    pub kind: RuleKind,
    pub priority: i64,
    pub modes: Vec<PolicyMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Map<String, Value>>,
    pub payload: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIr {
    pub language_version: LanguageVersion,
    pub policy_hash: ContentHash,
    pub sets: BTreeMap<String, PolicySet>,
    pub zones: Map<String, Value>,
    pub rules: Vec<PolicyRule>,
}
