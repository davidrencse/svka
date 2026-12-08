use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::scan::repository_files;

pub fn rfc3339_utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let second_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn command_line(root: &Path, program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(arguments)
        .current_dir(root)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub fn source_revision(root: &Path) -> String {
    command_line(root, "git", &["rev-parse", "HEAD"]).unwrap_or_else(|| "no-commits".to_owned())
}

pub fn is_dirty(root: &Path) -> bool {
    let has_head = command_line(root, "git", &["rev-parse", "HEAD"]).is_some();
    let clean = command_line(root, "git", &["status", "--porcelain"])
        .is_some_and(|status| status.is_empty());
    !(has_head && clean)
}

pub fn tree_hash(root: &Path) -> String {
    let mut hasher = blake3::Hasher::new();
    for relative in repository_files(root) {
        let Ok(content) = fs::read(root.join(&relative)) else {
            continue;
        };
        hasher.update(relative.as_bytes());
        hasher.update(&[0]);
        hasher.update(
            &u64::try_from(content.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(&content);
    }
    hasher.finalize().to_hex().to_string()
}

pub fn config_hash(root: &Path) -> String {
    let mut hasher = blake3::Hasher::new();
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "deny.toml",
        "clippy.toml",
        ".cargo/config.toml",
    ] {
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        if let Ok(content) = fs::read(root.join(name)) {
            hasher.update(&content);
        }
    }
    hasher.finalize().to_hex().to_string()
}

pub fn toolchain(root: &Path) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, program) in [("rustc", "rustc"), ("cargo", "cargo")] {
        let version =
            command_line(root, program, &["--version"]).unwrap_or_else(|| "unavailable".to_owned());
        map.insert(key.to_owned(), Value::String(version));
    }
    map
}

pub fn host() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "os".to_owned(),
        Value::String(std::env::consts::OS.to_owned()),
    );
    map.insert(
        "arch".to_owned(),
        Value::String(std::env::consts::ARCH.to_owned()),
    );
    map.insert(
        "family".to_owned(),
        Value::String(std::env::consts::FAMILY.to_owned()),
    );
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_known_instants() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_hours(264_384)),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_796_774_399)),
            "2026-12-08T23:59:59Z"
        );
    }
}
