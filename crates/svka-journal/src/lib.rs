use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const DEFAULT_RETENTION_DAYS: u32 = 14;
pub const MAX_RECORD_BYTES: usize = 1 << 20;
pub const SECRET_BYTES: usize = 32;
const SEGMENT_PREFIX: &str = "journal-";
const SEGMENT_SUFFIX: &str = ".jsonl";
const SECRET_FILE: &str = "secret";
pub const BASELINE_FILES: [&str; 2] = ["network-baselines.json", "network-baselines.json.new"];

#[derive(Debug)]
pub enum JournalError {
    Io(String),
    Corrupt {
        segment: String,
        line: usize,
        reason: String,
    },
    TooLarge(usize),
}

impl fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(reason) => write!(formatter, "journal i/o failed: {reason}"),
            Self::Corrupt {
                segment,
                line,
                reason,
            } => write!(
                formatter,
                "journal segment {segment} line {line} is corrupt: {reason}"
            ),
            Self::TooLarge(size) => write!(
                formatter,
                "journal record of {size} bytes exceeds the 1 MiB limit"
            ),
        }
    }
}

impl std::error::Error for JournalError {}

fn io(error: &std::io::Error) -> JournalError {
    JournalError::Io(error.to_string())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub sequence: u64,
    pub time_unix_ms: u64,
    pub category: String,
    pub record: Value,
    pub previous: String,
    pub hash: String,
}

#[derive(Serialize)]
struct Body<'a> {
    sequence: u64,
    time_unix_ms: u64,
    category: &'a str,
    record: &'a Value,
    previous: &'a str,
}

fn digest(
    sequence: u64,
    time_unix_ms: u64,
    category: &str,
    record: &Value,
    previous: &str,
) -> String {
    let body = Body {
        sequence,
        time_unix_ms,
        category,
        record,
        previous,
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

#[must_use]
pub fn civil_date(unix_ms: u64) -> (i64, u32, u32) {
    let days = i64::try_from(unix_ms / 86_400_000).unwrap_or(i64::MAX / 2) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * month_index + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    })
    .unwrap_or(1);
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[must_use]
pub fn segment_name(unix_ms: u64) -> String {
    let (year, month, day) = civil_date(unix_ms);
    format!("{SEGMENT_PREFIX}{year:04}-{month:02}-{day:02}{SEGMENT_SUFFIX}")
}

fn segments(directory: &Path) -> Result<Vec<PathBuf>, JournalError> {
    let mut found = Vec::new();
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(io(&error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| io(&error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(SEGMENT_PREFIX) && name.ends_with(SEGMENT_SUFFIX) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub segments: usize,
    pub entries: u64,
    pub last_sequence: Option<u64>,
    pub last_hash: Option<String>,
}

pub fn verify(directory: &Path) -> Result<Verification, JournalError> {
    visit(directory, |_| {})
}

type Chain = Option<(u64, String)>;

fn verify_segment(
    mut reader: impl BufRead,
    segment: &str,
    previous: &mut Chain,
    entries: &mut u64,
    each: &mut impl FnMut(&Entry),
) -> Result<(), JournalError> {
    let limit = MAX_RECORD_BYTES * 2;
    let mut buffer = Vec::new();
    let mut index = 0usize;
    loop {
        buffer.clear();
        index += 1;
        let corrupt = |reason: String| JournalError::Corrupt {
            segment: segment.to_owned(),
            line: index,
            reason,
        };
        let read = (&mut reader)
            .take(u64::try_from(limit + 1).unwrap_or(u64::MAX))
            .read_until(b'\n', &mut buffer)
            .map_err(|error| corrupt(error.to_string()))?;
        if read == 0 {
            return Ok(());
        }
        if buffer.len() > limit {
            return Err(corrupt("line too long".to_owned()));
        }
        let line = std::str::from_utf8(&buffer).map_err(|error| corrupt(error.to_string()))?;
        let entry: Entry =
            serde_json::from_str(line.trim_end()).map_err(|error| corrupt(error.to_string()))?;
        let expected = digest(
            entry.sequence,
            entry.time_unix_ms,
            &entry.category,
            &entry.record,
            &entry.previous,
        );
        if expected != entry.hash {
            return Err(corrupt("hash does not match the record".to_owned()));
        }
        if let Some((sequence, hash)) = &*previous
            && (entry.previous != *hash || Some(entry.sequence) != sequence.checked_add(1))
        {
            return Err(corrupt(format!(
                "chain broken after sequence {sequence}: record {} names previous {}",
                entry.sequence, entry.previous
            )));
        }
        each(&entry);
        *previous = Some((entry.sequence, entry.hash.clone()));
        *entries += 1;
    }
}

fn finish(mut result: Verification, previous: Chain) -> Verification {
    if let Some((sequence, hash)) = previous {
        result.last_sequence = Some(sequence);
        result.last_hash = Some(hash);
    }
    result
}

pub fn verify_bytes(bytes: &[u8]) -> Result<Verification, JournalError> {
    let mut previous = None;
    let mut result = Verification {
        segments: 1,
        ..Verification::default()
    };
    verify_segment(
        bytes,
        "input",
        &mut previous,
        &mut result.entries,
        &mut |_| {},
    )?;
    Ok(finish(result, previous))
}

pub fn visit(directory: &Path, mut each: impl FnMut(&Entry)) -> Result<Verification, JournalError> {
    let mut result = Verification::default();
    let mut previous = None;
    for path in segments(directory)? {
        let segment = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let reader = BufReader::new(File::open(&path).map_err(|error| io(&error))?);
        result.segments += 1;
        verify_segment(
            reader,
            &segment,
            &mut previous,
            &mut result.entries,
            &mut each,
        )?;
    }
    Ok(finish(result, previous))
}

pub struct Journal {
    directory: PathBuf,
    next_sequence: u64,
    previous: String,
    pub torn_tail_bytes: u64,
}

fn repair_tail(directory: &Path) -> Result<u64, JournalError> {
    let Some(last) = segments(directory)?.pop() else {
        return Ok(0);
    };
    let bytes = fs::read(&last).map_err(|error| io(&error))?;
    if bytes.last().is_none_or(|byte| *byte == b'\n') {
        return Ok(0);
    }
    let keep = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let file = OpenOptions::new()
        .write(true)
        .open(&last)
        .map_err(|error| io(&error))?;
    file.set_len(u64::try_from(keep).unwrap_or(0))
        .map_err(|error| io(&error))?;
    file.sync_all().map_err(|error| io(&error))?;
    Ok(u64::try_from(bytes.len() - keep).unwrap_or(u64::MAX))
}

impl Journal {
    pub fn open(directory: &Path) -> Result<Self, JournalError> {
        fs::create_dir_all(directory).map_err(|error| io(&error))?;
        let torn_tail_bytes = repair_tail(directory)?;
        let verified = verify(directory)?;
        Ok(Self {
            directory: directory.to_path_buf(),
            next_sequence: verified.last_sequence.map_or(0, |sequence| sequence + 1),
            previous: verified.last_hash.unwrap_or_else(|| GENESIS.to_owned()),
            torn_tail_bytes,
        })
    }

    pub fn append(
        &mut self,
        time_unix_ms: u64,
        category: &str,
        record: Value,
    ) -> Result<Entry, JournalError> {
        let hash = digest(
            self.next_sequence,
            time_unix_ms,
            category,
            &record,
            &self.previous,
        );
        let entry = Entry {
            sequence: self.next_sequence,
            time_unix_ms,
            category: category.to_owned(),
            record,
            previous: self.previous.clone(),
            hash,
        };
        let mut line =
            serde_json::to_vec(&entry).map_err(|error| JournalError::Io(error.to_string()))?;
        if line.len() > MAX_RECORD_BYTES {
            return Err(JournalError::TooLarge(line.len()));
        }
        line.push(b'\n');
        let path = self.directory.join(segment_name(time_unix_ms));
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| io(&error))?;
        file.write_all(&line).map_err(|error| io(&error))?;
        file.sync_data().map_err(|error| io(&error))?;
        self.next_sequence += 1;
        self.previous.clone_from(&entry.hash);
        Ok(entry)
    }

    pub fn prune(
        &self,
        now_unix_ms: u64,
        retention_days: u32,
    ) -> Result<Vec<String>, JournalError> {
        let cutoff = now_unix_ms.saturating_sub(u64::from(retention_days) * 86_400_000);
        let keep_from = segment_name(cutoff);
        let current = segment_name(now_unix_ms);
        let mut removed = Vec::new();
        for path in segments(&self.directory)? {
            let name = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            if name < keep_from && name != current {
                fs::remove_file(&path).map_err(|error| io(&error))?;
                removed.push(name);
            }
        }
        Ok(removed)
    }
}

pub fn purge(directory: &Path) -> Result<usize, JournalError> {
    let mut removed = 0;
    for path in segments(directory)? {
        fs::remove_file(&path).map_err(|error| io(&error))?;
        removed += 1;
    }
    for name in BASELINE_FILES.iter().chain(std::iter::once(&SECRET_FILE)) {
        let path = directory.join(name);
        if path.exists() {
            fs::remove_file(&path).map_err(|error| io(&error))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[derive(Clone)]
pub struct NameHasher {
    key: [u8; SECRET_BYTES],
}

impl NameHasher {
    #[must_use]
    pub fn new(key: [u8; SECRET_BYTES]) -> Self {
        Self { key }
    }

    pub fn load_or_create(
        directory: &Path,
        entropy: impl FnOnce() -> [u8; SECRET_BYTES],
    ) -> Result<Self, JournalError> {
        fs::create_dir_all(directory).map_err(|error| io(&error))?;
        let path = directory.join(SECRET_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let key: [u8; SECRET_BYTES] =
                    bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| JournalError::Corrupt {
                            segment: SECRET_FILE.to_owned(),
                            line: 0,
                            reason: format!(
                                "secret is {} bytes instead of {SECRET_BYTES}",
                                bytes.len()
                            ),
                        })?;
                Ok(Self::new(key))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = entropy();
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|error| io(&error))?;
                file.write_all(&key).map_err(|error| io(&error))?;
                file.sync_all().map_err(|error| io(&error))?;
                Ok(Self::new(key))
            }
            Err(error) => Err(io(&error)),
        }
    }

    #[must_use]
    pub fn name(&self, name: &str) -> String {
        let mut normalized = name.trim().to_ascii_lowercase();
        if !normalized.ends_with('.') {
            normalized.push('.');
        }
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.key) else {
            return String::new();
        };
        mac.update(normalized.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            out.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
        }
        out
    }
}
