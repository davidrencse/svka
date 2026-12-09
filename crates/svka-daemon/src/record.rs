use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_analyze::baseline::NetworkBaselines;
use svka_analyze::mitm::MitmReport;
use svka_analyze::tables::NameHash;
use svka_journal::{DEFAULT_RETENTION_DAYS, Journal, NameHasher, SECRET_BYTES, visit};

pub const RECORD_INTERVAL_MS: u64 = 1_000;
pub const MAX_SEEN: usize = 65_536;
pub const BASELINE_FILE: &str = svka_journal::BASELINE_FILES[0];
pub const BASELINE_INTERVAL_MS: u64 = 60_000;
const MAX_BASELINE_BYTES: u64 = 16 << 20;
const HASHED_KEYS: [&str; 4] = ["name", "before", "after", "url"];
const DROPPED_KEYS: [&str; 1] = ["detail"];
const CATEGORIES: [&str; 8] = [
    "arp",
    "dhcp",
    "ndp",
    "gateway",
    "redirects",
    "routes",
    "dns",
    "proxies",
];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalHealth {
    pub directory: String,
    pub retention_days: u32,
    pub entries_at_open: u64,
    pub written: u64,
    pub write_failures: u64,
    pub pruned_segments: u64,
    #[serde(default)]
    pub torn_tail_bytes: u64,
    pub last_error: Option<String>,
}

pub fn sanitize(value: &mut Value, hasher: &NameHasher) {
    match value {
        Value::Object(map) => {
            for key in DROPPED_KEYS {
                map.remove(key);
            }
            for (key, item) in map.iter_mut() {
                if HASHED_KEYS.contains(&key.as_str()) {
                    if let Value::String(text) = item
                        && !text.is_empty()
                    {
                        *text = format!("hmac:{}", hasher.name(text));
                    }
                } else {
                    sanitize(item, hasher);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize(item, hasher);
            }
        }
        _ => {}
    }
}

fn identity(category: &str, finding: &Value) -> String {
    let mut stable = Map::new();
    if let Value::Object(map) = finding {
        for (key, item) in map {
            if item.is_array()
                && item
                    .as_array()
                    .is_some_and(|items| items.iter().any(Value::is_object))
            {
                continue;
            }
            if key.ends_with("_ms") {
                continue;
            }
            stable.insert(key.clone(), item.clone());
        }
    }
    let bytes =
        serde_json::to_vec(&json!({"category": category, "finding": stable})).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

pub struct FindingJournal {
    journal: Journal,
    hasher: NameHasher,
    seen: BTreeSet<String>,
    last_record_ms: Option<u64>,
    last_prune_day: Option<u64>,
    last_baseline_ms: Option<u64>,
    directory: std::path::PathBuf,
    pub health: JournalHealth,
}

fn entropy() -> [u8; SECRET_BYTES] {
    let mut key = [0u8; SECRET_BYTES];
    if getrandom::fill(&mut key).is_err() {
        let seed = format!("{:?}{}", std::time::SystemTime::now(), std::process::id());
        key = *blake3::hash(seed.as_bytes()).as_bytes();
    }
    key
}

impl FindingJournal {
    pub fn open(directory: &Path, retention_days: Option<u32>) -> Result<Self, String> {
        let journal = Journal::open(directory).map_err(|error| error.to_string())?;
        let torn_tail_bytes = journal.torn_tail_bytes;
        let hasher =
            NameHasher::load_or_create(directory, entropy).map_err(|error| error.to_string())?;
        let mut seen = BTreeSet::new();
        let verified = visit(directory, |entry| {
            if let Some(key) = entry.record.get("identity").and_then(Value::as_str)
                && seen.len() < MAX_SEEN
            {
                seen.insert(key.to_owned());
            }
        })
        .map_err(|error| error.to_string())?;
        Ok(Self {
            journal,
            hasher,
            seen,
            last_record_ms: None,
            last_prune_day: None,
            last_baseline_ms: None,
            directory: directory.to_path_buf(),
            health: JournalHealth {
                directory: directory.display().to_string(),
                retention_days: retention_days.unwrap_or(DEFAULT_RETENTION_DAYS),
                entries_at_open: verified.entries,
                torn_tail_bytes,
                ..JournalHealth::default()
            },
        })
    }

    #[must_use]
    pub fn name_hash(&self) -> NameHash {
        let hasher = self.hasher.clone();
        std::sync::Arc::new(move |name: &str| format!("hmac:{}", hasher.name(name)))
    }

    pub fn load_baselines(&mut self) -> NetworkBaselines {
        let path = self.directory.join(BASELINE_FILE);
        let loaded = match std::fs::metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return NetworkBaselines::default();
            }
            Err(error) => Err(error.to_string()),
            Ok(metadata) if metadata.len() > MAX_BASELINE_BYTES => {
                Err("network baselines exceed 16 MiB".to_owned())
            }
            Ok(_) => std::fs::read(&path)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<NetworkBaselines>(&bytes)
                        .map_err(|error| error.to_string())
                }),
        };
        loaded.unwrap_or_else(|error| {
            self.health.last_error = Some(format!("{BASELINE_FILE} was not loaded: {error}"));
            NetworkBaselines::default()
        })
    }

    pub fn save_baselines(&mut self, baselines: Option<&NetworkBaselines>, now_unix_ms: u64) {
        let Some(baselines) = baselines else {
            return;
        };
        if self
            .last_baseline_ms
            .is_some_and(|last| now_unix_ms.saturating_sub(last) < BASELINE_INTERVAL_MS)
        {
            return;
        }
        self.last_baseline_ms = Some(now_unix_ms);
        let path = self.directory.join(BASELINE_FILE);
        let staging = self.directory.join(format!("{BASELINE_FILE}.new"));
        let written = serde_json::to_vec(baselines)
            .map_err(|error| error.to_string())
            .and_then(|bytes| std::fs::write(&staging, bytes).map_err(|error| error.to_string()))
            .and_then(|()| std::fs::rename(&staging, &path).map_err(|error| error.to_string()));
        if let Err(error) = written {
            self.health.write_failures += 1;
            self.health.last_error = Some(format!("{BASELINE_FILE}: {error}"));
        }
    }

    pub fn audit(&mut self, now_unix_ms: u64, record: Value) -> Result<(), String> {
        match self.journal.append(now_unix_ms, "capture_access", record) {
            Ok(_) => {
                self.health.written += 1;
                Ok(())
            }
            Err(error) => {
                self.health.write_failures += 1;
                self.health.last_error = Some(error.to_string());
                Err(error.to_string())
            }
        }
    }

    pub fn record(&mut self, report: &MitmReport, now_unix_ms: u64) {
        if self
            .last_record_ms
            .is_some_and(|last| now_unix_ms.saturating_sub(last) < RECORD_INTERVAL_MS)
        {
            return;
        }
        self.last_record_ms = Some(now_unix_ms);
        let day = now_unix_ms / 86_400_000;
        if self.last_prune_day != Some(day) {
            self.last_prune_day = Some(day);
            match self.journal.prune(now_unix_ms, self.health.retention_days) {
                Ok(removed) => {
                    self.health.pruned_segments += u64::try_from(removed.len()).unwrap_or(u64::MAX);
                }
                Err(error) => self.health.last_error = Some(error.to_string()),
            }
        }
        let Ok(Value::Object(categories)) = serde_json::to_value(report) else {
            return;
        };
        for category in CATEGORIES {
            let Some(Value::Array(findings)) = categories.get(category) else {
                continue;
            };
            for finding in findings {
                let mut finding = finding.clone();
                sanitize(&mut finding, &self.hasher);
                let key = identity(category, &finding);
                if self.seen.contains(&key) {
                    continue;
                }
                if self.seen.len() >= MAX_SEEN {
                    self.health.last_error = Some(format!(
                        "more than {MAX_SEEN} distinct findings; new findings are not journaled until svkad restarts"
                    ));
                    continue;
                }
                let record = json!({"identity": key, "category": category, "finding": finding});
                match self.journal.append(now_unix_ms, "finding", record) {
                    Ok(_) => {
                        self.health.written += 1;
                        self.seen.insert(key);
                    }
                    Err(error) => {
                        self.health.write_failures += 1;
                        self.health.last_error = Some(error.to_string());
                    }
                }
            }
        }
    }
}
