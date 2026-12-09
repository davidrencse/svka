pub mod record;
pub mod sink;
pub mod state;
pub mod workload;

#[cfg(windows)]
pub mod collector;
#[cfg(windows)]
pub mod daemon;
#[cfg(windows)]
mod ffi_service;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_sandbox;

#[cfg(windows)]
pub use ffi_sandbox::{Sandboxed, appcontainer_sid, delete_appcontainer, spawn_sandboxed};

pub mod relay;
pub mod worker;

#[cfg(windows)]
pub use ffi_service::{
    Body, InstallSpec, ServiceError, add_to_performance_log_users, install,
    remove_from_performance_log_users, run_as_service, secure_directory, uninstall,
};

pub const BACKOFF_START: std::time::Duration = std::time::Duration::from_millis(250);
pub const BACKOFF_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

#[must_use]
pub fn next_backoff(current: std::time::Duration) -> std::time::Duration {
    current.saturating_mul(2).min(BACKOFF_LIMIT)
}

pub const COLLECTOR_ACCOUNT: &str = r"NT SERVICE\svka-collectord";
pub const DAEMON_ACCOUNT: &str = r"NT SERVICE\svkad";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Arguments {
    pub command: String,
    pub seconds: Option<u64>,
    pub sids: Vec<String>,
    pub any_peer: bool,
    pub full_visibility: bool,
    pub demand: bool,
    pub journal: Option<String>,
    pub retention_days: Option<u32>,
    pub capture: Option<String>,
    pub capture_max_gib: Option<u32>,
    pub capture_max_hours: Option<u32>,
}

#[must_use]
pub fn capture_config(arguments: &Arguments) -> Option<(std::path::PathBuf, svka_capture::Caps)> {
    let directory = arguments.capture.as_ref()?;
    let size = arguments
        .capture_max_gib
        .map_or(svka_capture::DEFAULT_SIZE_CAP, |gib| u64::from(gib) << 30);
    let age = arguments
        .capture_max_hours
        .map_or(svka_capture::DEFAULT_AGE_CAP_NS, |hours| {
            u64::from(hours) * 3_600 * 1_000_000_000
        });
    Some((
        std::path::PathBuf::from(directory),
        svka_capture::Caps::new(size, age),
    ))
}

#[must_use]
pub fn service_sid(service: &str) -> String {
    use sha1::{Digest, Sha1};
    let upper: Vec<u8> = service
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha1::digest(&upper);
    let mut sid = "S-1-5-80".to_owned();
    for chunk in digest.chunks_exact(4) {
        let value = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        sid.push('-');
        sid.push_str(&value.to_string());
    }
    sid
}

#[must_use]
pub fn journal_sddl(service: &str) -> String {
    format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{})",
        service_sid(service)
    )
}

pub fn parse(arguments: &[String]) -> Result<Arguments, String> {
    let mut parsed = Arguments::default();
    let mut index = 0;
    while index < arguments.len() {
        let value = |offset: usize| {
            arguments
                .get(index + offset)
                .cloned()
                .ok_or_else(|| format!("{} needs a value", arguments[index]))
        };
        match arguments[index].as_str() {
            "--seconds" => {
                parsed.seconds = Some(
                    value(1)?
                        .parse()
                        .map_err(|_| "--seconds needs a whole number".to_owned())?,
                );
                index += 2;
            }
            "--peer-sid" => {
                parsed.sids.push(value(1)?);
                index += 2;
            }
            "--any-peer" => {
                parsed.any_peer = true;
                index += 1;
            }
            "--full-visibility" => {
                parsed.full_visibility = true;
                index += 1;
            }
            "--journal" => {
                let directory = value(1)?;
                if directory.contains('"') || !std::path::Path::new(&directory).is_absolute() {
                    return Err("--journal needs an absolute directory without quotes".to_owned());
                }
                parsed.journal = Some(directory);
                index += 2;
            }
            "--capture" => {
                let directory = value(1)?;
                if directory.contains('"') || !std::path::Path::new(&directory).is_absolute() {
                    return Err("--capture needs an absolute directory without quotes".to_owned());
                }
                parsed.capture = Some(directory);
                index += 2;
            }
            "--capture-max-gib" => {
                parsed.capture_max_gib = Some(
                    value(1)?
                        .parse()
                        .ok()
                        .filter(|size: &u32| (1..=1_024).contains(size))
                        .ok_or_else(|| {
                            "--capture-max-gib needs a whole number from 1 to 1024".to_owned()
                        })?,
                );
                index += 2;
            }
            "--capture-max-hours" => {
                parsed.capture_max_hours = Some(
                    value(1)?
                        .parse()
                        .ok()
                        .filter(|hours: &u32| (1..=8_760).contains(hours))
                        .ok_or_else(|| {
                            "--capture-max-hours needs a whole number from 1 to 8760".to_owned()
                        })?,
                );
                index += 2;
            }
            "--retention-days" => {
                parsed.retention_days = Some(
                    value(1)?
                        .parse()
                        .ok()
                        .filter(|days: &u32| (1..=3_650).contains(days))
                        .ok_or_else(|| {
                            "--retention-days needs a whole number from 1 to 3650".to_owned()
                        })?,
                );
                index += 2;
            }
            "--demand" => {
                parsed.demand = true;
                index += 1;
            }
            command if parsed.command.is_empty() && !command.starts_with('-') => {
                command.clone_into(&mut parsed.command);
                index += 1;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if parsed.command.is_empty() {
        return Err("a command is needed".to_owned());
    }
    Ok(parsed)
}
