use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::{Configuration, HostsFile};
use crate::types::HostSnapshot;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Table {
    Adapters,
    Routes,
    InterfaceMetrics,
    Neighbors,
    Tcp,
    Udp,
    FirewallRules,
    FirewallProfiles,
    InterfaceProfiles,
    Resolver,
    Proxy,
    Hosts,
}

impl Table {
    pub const ALL: [Self; 12] = [
        Self::Adapters,
        Self::Routes,
        Self::InterfaceMetrics,
        Self::Neighbors,
        Self::Tcp,
        Self::Udp,
        Self::FirewallRules,
        Self::FirewallProfiles,
        Self::InterfaceProfiles,
        Self::Resolver,
        Self::Proxy,
        Self::Hosts,
    ];

    pub const CONFIGURATION: [Self; 6] = [
        Self::FirewallRules,
        Self::FirewallProfiles,
        Self::InterfaceProfiles,
        Self::Resolver,
        Self::Proxy,
        Self::Hosts,
    ];

    #[must_use]
    pub const fn key_fields(self) -> &'static [&'static str] {
        match self {
            Self::Adapters => &["luid"],
            Self::Routes => &["family", "luid", "destination", "prefix_length", "next_hop"],
            Self::InterfaceMetrics => &["family", "if_index"],
            Self::Neighbors => &["family", "if_index", "address"],
            Self::Tcp => &[
                "family",
                "local_address",
                "local_port",
                "local_scope_id",
                "remote_address",
                "remote_port",
                "pid",
            ],
            Self::Udp => &[
                "family",
                "local_address",
                "local_port",
                "local_scope_id",
                "pid",
            ],
            Self::FirewallRules => &["store", "id"],
            Self::FirewallProfiles => &["profile"],
            Self::InterfaceProfiles => &["adapter_id"],
            Self::Resolver | Self::Proxy => &[],
            Self::Hosts => &["address", "names"],
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Adapters => "adapters",
            Self::Routes => "routes",
            Self::InterfaceMetrics => "interface_metrics",
            Self::Neighbors => "neighbors",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::FirewallRules => "firewall_rules",
            Self::FirewallProfiles => "firewall_profiles",
            Self::InterfaceProfiles => "interface_profiles",
            Self::Resolver => "resolver",
            Self::Proxy => "proxy",
            Self::Hosts => "hosts",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Present,
    Added,
    Changed,
    Removed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowChange {
    pub table: Table,
    pub change: ChangeKind,
    pub key: Value,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ordinal: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<Value>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u32) -> bool {
    *value == 0
}

pub type IndexedRows = BTreeMap<(String, u32), Value>;

#[must_use]
pub fn row_key(table: Table, row: &Value) -> Value {
    let mut key = Map::new();
    for field in table.key_fields() {
        key.insert(
            (*field).to_owned(),
            row.get(*field).cloned().unwrap_or(Value::Null),
        );
    }
    Value::Object(key)
}

#[must_use]
pub fn index_rows(table: Table, rows: &[Value]) -> IndexedRows {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut indexed = IndexedRows::new();
    for row in rows {
        let key = row_key(table, row).to_string();
        let ordinal = seen.entry(key.clone()).or_insert(0);
        indexed.insert((key, *ordinal), row.clone());
        *ordinal = ordinal.saturating_add(1);
    }
    indexed
}

fn parse_key(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

#[must_use]
pub fn baseline(table: Table, rows: &[Value]) -> Vec<RowChange> {
    index_rows(table, rows)
        .into_iter()
        .map(|((key, ordinal), row)| RowChange {
            table,
            change: ChangeKind::Present,
            key: parse_key(&key),
            ordinal,
            row: Some(row),
        })
        .collect()
}

#[must_use]
pub fn diff(table: Table, before: &[Value], after: &[Value]) -> Vec<RowChange> {
    let old = index_rows(table, before);
    let new = index_rows(table, after);
    let mut changes = Vec::new();
    let mut keys: Vec<&(String, u32)> = old.keys().chain(new.keys()).collect();
    keys.sort();
    keys.dedup();
    for slot in keys {
        let change = match (old.get(slot), new.get(slot)) {
            (Some(previous), Some(current)) if previous == current => continue,
            (Some(_), Some(current)) => (ChangeKind::Changed, Some(current.clone())),
            (None, Some(current)) => (ChangeKind::Added, Some(current.clone())),
            (Some(_), None) => (ChangeKind::Removed, None),
            (None, None) => continue,
        };
        changes.push(RowChange {
            table,
            change: change.0,
            key: parse_key(&slot.0),
            ordinal: slot.1,
            row: change.1,
        });
    }
    changes
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    MissingRow { table: Table, key: String },
    AddedTwice { table: Table, key: String },
    AbsentRow { table: Table, key: String },
}

impl core::fmt::Display for FoldError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingRow { table, key } => {
                write!(formatter, "{} change {key} carries no row", table.name())
            }
            Self::AddedTwice { table, key } => {
                write!(formatter, "{} row {key} added while present", table.name())
            }
            Self::AbsentRow { table, key } => {
                write!(
                    formatter,
                    "{} row {key} changed or removed while absent",
                    table.name()
                )
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TableState {
    pub tables: BTreeMap<Table, IndexedRows>,
}

impl TableState {
    pub fn apply(&mut self, change: &RowChange) -> Result<(), FoldError> {
        let key = change.key.to_string();
        let rows = self.tables.entry(change.table).or_default();
        let slot = (key.clone(), change.ordinal);
        let missing = || FoldError::MissingRow {
            table: change.table,
            key: key.clone(),
        };
        match change.change {
            ChangeKind::Present => {
                rows.insert(slot, change.row.clone().ok_or_else(missing)?);
            }
            ChangeKind::Added => {
                if rows.contains_key(&slot) {
                    return Err(FoldError::AddedTwice {
                        table: change.table,
                        key,
                    });
                }
                rows.insert(slot, change.row.clone().ok_or_else(missing)?);
            }
            ChangeKind::Changed => {
                let row = change.row.clone().ok_or_else(missing)?;
                let Some(entry) = rows.get_mut(&slot) else {
                    return Err(FoldError::AbsentRow {
                        table: change.table,
                        key,
                    });
                };
                *entry = row;
            }
            ChangeKind::Removed => {
                if rows.remove(&slot).is_none() {
                    return Err(FoldError::AbsentRow {
                        table: change.table,
                        key,
                    });
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn rows(&self, table: Table) -> Vec<Value> {
        self.tables
            .get(&table)
            .map(|rows| rows.values().cloned().collect())
            .unwrap_or_default()
    }
}

fn values<T: Serialize>(rows: &[T]) -> Vec<Value> {
    rows.iter()
        .filter_map(|row| serde_json::to_value(row).ok())
        .collect()
}

#[must_use]
pub fn hosts_rows(hosts: &HostsFile) -> Vec<Value> {
    hosts
        .entries
        .iter()
        .map(|entry| serde_json::json!({"address": entry.address, "names": entry.names}))
        .collect()
}

#[must_use]
pub fn configuration_rows(configuration: &Configuration, table: Table) -> Vec<Value> {
    match table {
        Table::FirewallRules => values(&configuration.firewall.rules),
        Table::FirewallProfiles => values(&configuration.firewall.profiles),
        Table::InterfaceProfiles => values(&configuration.firewall.interface_profiles),
        Table::Resolver => values(core::slice::from_ref(&configuration.resolver)),
        Table::Proxy => values(core::slice::from_ref(&configuration.proxy)),
        Table::Hosts => hosts_rows(&configuration.hosts),
        Table::Adapters
        | Table::Routes
        | Table::InterfaceMetrics
        | Table::Neighbors
        | Table::Tcp
        | Table::Udp => Vec::new(),
    }
}

#[must_use]
pub fn snapshot_rows(snapshot: &HostSnapshot, table: Table) -> Vec<Value> {
    match table {
        Table::Adapters => values(&snapshot.adapters),
        Table::Routes => values(&snapshot.routes),
        Table::InterfaceMetrics => values(&snapshot.interface_metrics),
        Table::Neighbors => values(&snapshot.neighbors),
        Table::Tcp => values(&snapshot.tcp),
        Table::Udp => values(&snapshot.udp),
        Table::FirewallRules
        | Table::FirewallProfiles
        | Table::InterfaceProfiles
        | Table::Resolver
        | Table::Proxy
        | Table::Hosts => configuration_rows(&snapshot.configuration, table),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn route(destination: &str, metric: u32) -> Value {
        json!({"family": "ipv4", "luid": 1, "destination": destination, "prefix_length": 24, "next_hop": "0.0.0.0", "metric": metric})
    }

    #[test]
    fn diff_reports_additions_changes_and_removals_by_key() {
        let before = vec![route("10.0.0.0", 5), route("10.0.1.0", 5)];
        let after = vec![route("10.0.1.0", 9), route("10.0.2.0", 5)];
        let changes = diff(Table::Routes, &before, &after);
        let kinds: Vec<(ChangeKind, Value)> = changes
            .iter()
            .map(|change| (change.change, change.key["destination"].clone()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (ChangeKind::Removed, json!("10.0.0.0")),
                (ChangeKind::Changed, json!("10.0.1.0")),
                (ChangeKind::Added, json!("10.0.2.0")),
            ]
        );
        assert!(changes[0].row.is_none());
        assert_eq!(changes[1].row, Some(route("10.0.1.0", 9)));
    }

    #[test]
    fn duplicate_keys_are_told_apart_by_ordinal() {
        let before = vec![route("10.0.0.0", 1)];
        let after = vec![route("10.0.0.0", 1), route("10.0.0.0", 2)];
        let changes = diff(Table::Routes, &before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change, ChangeKind::Added);
        assert_eq!(changes[0].ordinal, 1);
    }

    #[test]
    fn folding_a_baseline_and_a_diff_yields_the_later_table() {
        let before = vec![route("10.0.0.0", 5), route("10.0.1.0", 5)];
        let after = vec![route("10.0.1.0", 9), route("10.0.2.0", 5)];
        let mut state = TableState::default();
        for change in baseline(Table::Routes, &before)
            .iter()
            .chain(diff(Table::Routes, &before, &after).iter())
        {
            state.apply(change).expect("applies");
        }
        assert_eq!(
            state.tables.get(&Table::Routes),
            Some(&index_rows(Table::Routes, &after))
        );
    }

    #[test]
    fn folding_rejects_changes_to_rows_that_are_not_present() {
        let mut state = TableState::default();
        let removal = RowChange {
            table: Table::Routes,
            change: ChangeKind::Removed,
            key: json!({"destination": "10.9.9.0"}),
            ordinal: 0,
            row: None,
        };
        assert!(matches!(
            state.apply(&removal),
            Err(FoldError::AbsentRow { .. })
        ));
        let addition = RowChange {
            change: ChangeKind::Added,
            row: None,
            ..removal
        };
        assert!(matches!(
            state.apply(&addition),
            Err(FoldError::MissingRow { .. })
        ));
    }
}
