use core::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::IdError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BootId([u8; 16]);

impl BootId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn derive(source: &[u8]) -> Self {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&blake3::derive_key("svka 2026-12 boot id v1", source)[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                formatter.write_str("-")?;
            }
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for BootId {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let bytes = value.as_bytes();
        if bytes.len() != 36 {
            return Err(IdError::InvalidBody);
        }
        let mut output = [0u8; 16];
        let mut nibbles = Vec::with_capacity(32);
        for (index, &byte) in bytes.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(IdError::InvalidBody);
                }
                continue;
            }
            let nibble = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => return Err(IdError::InvalidBody),
            };
            nibbles.push(nibble);
        }
        for (slot, pair) in output.iter_mut().zip(nibbles.chunks_exact(2)) {
            *slot = (pair[0] << 4) | pair[1];
        }
        Ok(Self(output))
    }
}

impl From<BootId> for String {
    fn from(value: BootId) -> Self {
        value.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClock {
    Boottime,
    Monotonic,
    KernelEvent,
    Replay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    pub boot_id: BootId,
    pub monotonic_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realtime_ns: Option<i64>,
    pub source_clock: SourceClock,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_discontinuity: Option<bool>,
}

impl Timestamp {
    #[must_use]
    pub const fn ordering_key(&self) -> (BootId, u64) {
        (self.boot_id, self.monotonic_ns)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    pub from: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Timestamp>,
}

impl Validity {
    #[must_use]
    pub fn contains(&self, instant: &Timestamp) -> bool {
        if instant.boot_id != self.from.boot_id || instant.monotonic_ns < self.from.monotonic_ns {
            return false;
        }
        self.to.is_none_or(|end| {
            end.boot_id == instant.boot_id && instant.monotonic_ns < end.monotonic_ns
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_id_round_trips_canonical_text() {
        let boot = BootId::derive(b"boot");
        let text = boot.to_string();
        assert_eq!(text.len(), 36);
        assert_eq!(BootId::try_from(text), Ok(boot));
        assert!(BootId::try_from("ZZZZZZZZ-0000-0000-0000-000000000000".to_owned()).is_err());
    }

    #[test]
    fn validity_is_half_open_within_one_boot() {
        let boot = BootId::derive(b"boot");
        let at = |monotonic_ns| Timestamp {
            boot_id: boot,
            monotonic_ns,
            realtime_ns: None,
            source_clock: SourceClock::Monotonic,
            clock_discontinuity: None,
        };
        let validity = Validity {
            from: at(10),
            to: Some(at(20)),
        };
        assert!(validity.contains(&at(10)));
        assert!(validity.contains(&at(19)));
        assert!(!validity.contains(&at(20)));
        assert!(!validity.contains(&at(9)));
    }
}
