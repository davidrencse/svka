use core::fmt;
use core::str::FromStr;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const SHORT_DIGEST_BYTES: usize = 10;
const SHORT_DIGEST_CHARS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdError {
    MissingPrefix(&'static str),
    InvalidBody,
    InvalidVersion,
    InvalidPrefix,
    InvalidAssumption,
}

impl fmt::Display for IdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix(prefix) => write!(formatter, "identifier must start with {prefix}"),
            Self::InvalidBody => formatter.write_str("identifier body must be lowercase base32"),
            Self::InvalidVersion => formatter.write_str("version must be MAJOR.MINOR.PATCH"),
            Self::InvalidPrefix => formatter.write_str("prefix must be ADDRESS/LENGTH"),
            Self::InvalidAssumption => formatter.write_str("assumption id has invalid characters"),
        }
    }
}

impl std::error::Error for IdError {}

#[must_use]
pub fn base32_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u16 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(
                BASE32_ALPHABET[usize::from((buffer >> bits) & 0x1f)],
            ));
        }
        buffer &= (1u16 << bits) - 1;
    }
    if bits > 0 {
        output.push(char::from(
            BASE32_ALPHABET[usize::from((buffer << (5 - bits)) & 0x1f)],
        ));
    }
    output
}

fn is_base32_lower(byte: u8) -> bool {
    byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte)
}

fn short_digest(context: &str, canonical: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(canonical);
    let digest = hasher.finalize();
    base32_lower(&digest.as_bytes()[..SHORT_DIGEST_BYTES])
}

macro_rules! prefixed_id {
    ($name:ident, $prefix:literal, $context:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            #[must_use]
            pub fn derive(canonical: &[u8]) -> Self {
                Self(format!("{}{}", $prefix, short_digest($context, canonical)))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                let body = value
                    .strip_prefix($prefix)
                    .ok_or(IdError::MissingPrefix($prefix))?;
                if body.len() == SHORT_DIGEST_CHARS && body.bytes().all(is_base32_lower) {
                    Ok(Self(value))
                } else {
                    Err(IdError::InvalidBody)
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

prefixed_id!(EntityId, "e-", "svka 2026-12 entity id v1");
prefixed_id!(EvidenceId, "v-", "svka 2026-12 evidence id v1");
prefixed_id!(AssertionId, "a-", "svka 2026-12 assertion id v1");
prefixed_id!(FindingId, "f-", "svka 2026-12 finding id v1");
prefixed_id!(FlowId, "fl-", "svka 2026-12 flow id v1");

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContentHash(String);

impl ContentHash {
    #[must_use]
    pub fn of(content: &[u8]) -> Self {
        Self(base32_lower(blake3::hash(content).as_bytes()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ContentHash {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if (16..=104).contains(&value.len()) && value.bytes().all(is_base32_lower) {
            Ok(Self(value))
        } else {
            Err(IdError::InvalidBody)
        }
    }
}

impl From<ContentHash> for String {
    fn from(value: ContentHash) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AssumptionId(String);

impl AssumptionId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AssumptionId {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut bytes = value.bytes();
        let valid_first = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
        let valid_rest = bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        });
        if valid_first && valid_rest && value.len() <= 128 {
            Ok(Self(value))
        } else {
            Err(IdError::InvalidAssumption)
        }
    }
}

impl From<AssumptionId> for String {
    fn from(value: AssumptionId) -> Self {
        value.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SchemaVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SchemaVersion {
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl FromStr for SchemaVersion {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split('.');
        let mut next = || -> Result<u32, IdError> {
            let part = parts.next().ok_or(IdError::InvalidVersion)?;
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(IdError::InvalidVersion);
            }
            part.parse().map_err(|_| IdError::InvalidVersion)
        };
        let version = Self::new(next()?, next()?, next()?);
        if parts.next().is_some() {
            return Err(IdError::InvalidVersion);
        }
        Ok(version)
    }
}

impl TryFrom<String> for SchemaVersion {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<SchemaVersion> for String {
    fn from(value: SchemaVersion) -> Self {
        value.to_string()
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpPrefix {
    pub address: IpAddr,
    pub length: u8,
}

impl IpPrefix {
    pub fn new(address: IpAddr, length: u8) -> Result<Self, IdError> {
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        if length > maximum {
            return Err(IdError::InvalidPrefix);
        }
        Ok(Self { address, length })
    }
}

impl FromStr for IpPrefix {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, length) = value.split_once('/').ok_or(IdError::InvalidPrefix)?;
        let address: IpAddr = address.parse().map_err(|_| IdError::InvalidPrefix)?;
        let length: u8 = length.parse().map_err(|_| IdError::InvalidPrefix)?;
        Self::new(address, length)
    }
}

impl TryFrom<String> for IpPrefix {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<IpPrefix> for String {
    fn from(value: IpPrefix) -> Self {
        value.to_string()
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_lowercase_vectors() {
        assert_eq!(base32_lower(b""), "");
        assert_eq!(base32_lower(b"f"), "my");
        assert_eq!(base32_lower(b"fo"), "mzxq");
        assert_eq!(base32_lower(b"foo"), "mzxw6");
        assert_eq!(base32_lower(b"foob"), "mzxw6yq");
        assert_eq!(base32_lower(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn derived_ids_are_deterministic_and_domain_separated() {
        let entity = EntityId::derive(b"interface|1|7");
        assert_eq!(entity, EntityId::derive(b"interface|1|7"));
        assert_eq!(entity.as_str().len(), 18);
        let evidence = EvidenceId::derive(b"interface|1|7");
        assert_ne!(&entity.as_str()[2..], &evidence.as_str()[2..]);
    }

    #[test]
    fn ids_reject_wrong_prefix_and_alphabet() {
        assert!(EntityId::try_from("v-aaaaaaaaaaaaaaaa".to_owned()).is_err());
        assert!(EntityId::try_from("e-aaaaaaaaaaaaaaa1".to_owned()).is_err());
        assert!(EntityId::try_from("e-aaaaaaaaaaaaaaaa".to_owned()).is_ok());
    }

    #[test]
    fn schema_version_parses_strictly() {
        assert_eq!(
            "1.2.3".parse::<SchemaVersion>(),
            Ok(SchemaVersion::new(1, 2, 3))
        );
        assert!("1.2".parse::<SchemaVersion>().is_err());
        assert!("1.2.3.4".parse::<SchemaVersion>().is_err());
        assert!("1.+2.3".parse::<SchemaVersion>().is_err());
    }

    #[test]
    fn ip_prefix_bounds_length_by_family() {
        assert!("10.0.0.0/33".parse::<IpPrefix>().is_err());
        assert!("2001:db8::/129".parse::<IpPrefix>().is_err());
        assert_eq!(
            "2001:db8::/32"
                .parse::<IpPrefix>()
                .map(|prefix| prefix.to_string()),
            Ok("2001:db8::/32".to_owned())
        );
    }

    #[test]
    fn assumption_ids_follow_pattern() {
        assert!(AssumptionId::try_from("scope.a-01".to_owned()).is_ok());
        assert!(AssumptionId::try_from("1abc".to_owned()).is_err());
        assert!(AssumptionId::try_from("Abc".to_owned()).is_err());
    }
}
