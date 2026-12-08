use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use svka_collect_windows::HostSnapshot;

pub const FORMAT_VERSION: u32 = 1;

pub const SECTIONS: [(&str, &str); 7] = [
    ("firewall_rules", "Firewall rules"),
    ("firewall_profiles", "Firewall profile settings"),
    ("interface_profiles", "Network profile assignments"),
    ("routes", "Routes"),
    ("dns_servers", "DNS servers per adapter"),
    (
        "resolver",
        "Name resolution policy and encrypted DNS settings",
    ),
    ("proxy", "Proxy settings"),
];

const HOSTS_SECTION: (&str, &str) = ("hosts", "Hosts file entries");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub format_version: u32,
    pub accepted_realtime_ns: Option<i64>,
    pub sections: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionChange {
    pub section: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub previous_digest: String,
    pub current_digest: String,
}

#[must_use]
pub fn section_label(section: &str) -> &'static str {
    SECTIONS
        .iter()
        .chain(core::iter::once(&HOSTS_SECTION))
        .find(|(id, _)| *id == section)
        .map_or("Configuration", |(_, label)| *label)
}

fn digest<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn section_digest(items: &BTreeMap<String, String>) -> String {
    digest(items)
}

#[must_use]
pub fn capture(snapshot: &HostSnapshot) -> Baseline {
    let configuration = &snapshot.configuration;
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    sections.insert(
        "firewall_rules".to_owned(),
        configuration
            .firewall
            .rules
            .iter()
            .map(|rule| (rule.id.clone(), digest(rule)))
            .collect(),
    );
    sections.insert(
        "firewall_profiles".to_owned(),
        configuration
            .firewall
            .profiles
            .iter()
            .map(|profile| {
                (
                    format!("{:?}", profile.profile).to_lowercase(),
                    digest(&(
                        profile.enabled,
                        profile.block_all_inbound,
                        profile.default_inbound,
                        profile.default_outbound,
                    )),
                )
            })
            .collect(),
    );
    sections.insert(
        "interface_profiles".to_owned(),
        configuration
            .firewall
            .interface_profiles
            .iter()
            .map(|entry| (entry.adapter_id.clone(), digest(&entry.profile)))
            .collect(),
    );
    sections.insert(
        "routes".to_owned(),
        snapshot
            .routes
            .iter()
            .filter(|route| !route.loopback)
            .map(|route| {
                (
                    format!(
                        "{}/{} interface {} via {}",
                        route.destination, route.prefix_length, route.if_index, route.next_hop
                    ),
                    digest(&(route.metric, route.protocol, route.origin)),
                )
            })
            .collect(),
    );
    sections.insert(
        "dns_servers".to_owned(),
        snapshot
            .adapters
            .iter()
            .filter(|adapter| !adapter.dns_servers.is_empty())
            .map(|adapter| (adapter.adapter_name.clone(), digest(&adapter.dns_servers)))
            .collect(),
    );
    sections.insert(
        "resolver".to_owned(),
        BTreeMap::from([("settings".to_owned(), digest(&configuration.resolver))]),
    );
    sections.insert(
        "proxy".to_owned(),
        BTreeMap::from([("settings".to_owned(), digest(&configuration.proxy))]),
    );
    sections.insert(
        HOSTS_SECTION.0.to_owned(),
        BTreeMap::from([("file".to_owned(), digest(&configuration.hosts.entries))]),
    );
    Baseline {
        format_version: FORMAT_VERSION,
        accepted_realtime_ns: crate::findings::observed_at(snapshot).realtime_ns,
        sections,
    }
}

#[must_use]
pub fn diff(previous: &Baseline, current: &Baseline) -> Vec<SectionChange> {
    let empty = BTreeMap::new();
    let mut changes = Vec::new();
    for (section, now) in &current.sections {
        let before = previous.sections.get(section).unwrap_or(&empty);
        let previous_digest = section_digest(before);
        let current_digest = section_digest(now);
        if previous_digest == current_digest {
            continue;
        }
        let added = now
            .keys()
            .filter(|key| !before.contains_key(*key))
            .cloned()
            .collect();
        let removed = before
            .keys()
            .filter(|key| !now.contains_key(*key))
            .cloned()
            .collect();
        let modified = now
            .iter()
            .filter(|(key, value)| before.get(*key).is_some_and(|old| old != *value))
            .map(|(key, _)| key.clone())
            .collect();
        changes.push(SectionChange {
            section: section.clone(),
            added,
            removed,
            changed: modified,
            previous_digest,
            current_digest,
        });
    }
    changes
}

#[must_use]
pub fn default_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|root| PathBuf::from(root).join("svka").join("baseline.json"))
}

pub fn load(path: &Path) -> Result<Option<Baseline>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let baseline: Baseline =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    if baseline.format_version != FORMAT_VERSION {
        return Err(format!(
            "{}: baseline format {} is not supported",
            path.display(),
            baseline.format_version
        ));
    }
    Ok(Some(baseline))
}

pub fn save(path: &Path, baseline: &Baseline) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(baseline).map_err(|error| error.to_string())?;
    let staging = path.with_extension("json.new");
    std::fs::write(&staging, text).map_err(|error| format!("{}: {error}", staging.display()))?;
    std::fs::rename(&staging, path).map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn baseline(rules: &[(&str, &str)]) -> Baseline {
        Baseline {
            format_version: FORMAT_VERSION,
            accepted_realtime_ns: None,
            sections: BTreeMap::from([(
                "firewall_rules".to_owned(),
                rules
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            )]),
        }
    }

    #[test]
    fn diff_reports_added_removed_and_changed_items() {
        let before = baseline(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let after = baseline(&[("a", "1"), ("b", "9"), ("d", "4")]);
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].added, vec!["d".to_owned()]);
        assert_eq!(changes[0].removed, vec!["c".to_owned()]);
        assert_eq!(changes[0].changed, vec!["b".to_owned()]);
        assert!(diff(&after, &after).is_empty());
    }

    #[test]
    fn baseline_round_trips_through_a_file() {
        let directory = std::env::temp_dir().join(format!("svka-baseline-{}", std::process::id()));
        let path = directory.join("baseline.json");
        let original = baseline(&[("a", "1")]);
        assert_eq!(load(&path), Ok(None));
        assert_eq!(save(&path, &original), Ok(()));
        assert_eq!(load(&path), Ok(Some(original)));
        let _ = std::fs::remove_dir_all(directory);
    }
}
