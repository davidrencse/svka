#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use serde_json::Value;
use svka_collect_windows::{FirewallRule, RuleDirection, RuleStore, snapshot};

const RULES_KEY: &str =
    r"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

const ACTIVE_STORE_SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
$rules = Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True
$ports = @{}; Get-NetFirewallPortFilter -PolicyStore ActiveStore | ForEach-Object { $ports[$_.InstanceID] = $_ }
$apps = @{}; Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | ForEach-Object { $apps[$_.InstanceID] = $_ }
$services = @{}; Get-NetFirewallServiceFilter -PolicyStore ActiveStore | ForEach-Object { $services[$_.InstanceID] = $_ }
$types = @{}; Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore | ForEach-Object { $types[$_.InstanceID] = $_ }
$interfaces = @{}; Get-NetFirewallInterfaceFilter -PolicyStore ActiveStore | ForEach-Object { $interfaces[$_.InstanceID] = $_ }
$addresses = @{}; Get-NetFirewallAddressFilter -PolicyStore ActiveStore | ForEach-Object { $addresses[$_.InstanceID] = $_ }
$output = foreach ($rule in $rules) {
  $id = $rule.Name
  [pscustomobject]@{
    id = $id
    display_name = [string]$rule.DisplayName
    display_group = [string]$rule.DisplayGroup
    profile = [int]$rule.Profile
    primary = [string]$rule.PrimaryStatus
    enforcement = ($rule.EnforcementStatus | ForEach-Object { [string]$_ }) -join ','
    protocol = [string]$ports[$id].Protocol
    local_port = @($ports[$id].LocalPort | ForEach-Object { [string]$_ })
    program = [string]$apps[$id].Program
    package = [string]$apps[$id].Package
    service = [string]$services[$id].Service
    interface_type = [string]$types[$id].InterfaceType
    interface_alias = @($interfaces[$id].InterfaceAlias | ForEach-Object { [string]$_ })
    remote_address = @($addresses[$id].RemoteAddress | ForEach-Object { [string]$_ })
    local_address = @($addresses[$id].LocalAddress | ForEach-Object { [string]$_ })
  }
}
ConvertTo-Json -InputObject @($output) -Depth 4 -Compress
";

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn powershell(script: &str) -> String {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    assert!(
        output.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn strings(value: &Value, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(item)) => vec![item.clone()],
        _ => Vec::new(),
    }
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn any_or(items: Vec<String>) -> BTreeSet<String> {
    items
        .into_iter()
        .filter(|item| !item.eq_ignore_ascii_case("any") && !item.is_empty())
        .map(|item| port_keyword(&item.to_ascii_lowercase()))
        .collect()
}

fn port_keyword(value: &str) -> String {
    match value {
        "rpc-epmap" | "rpcepmap" => "rpcepmap".to_owned(),
        "ply2disc" | "playtodiscovery" => "playtodiscovery".to_owned(),
        "iphttps" | "iphttpsin" | "iptlsin" => "iphttps".to_owned(),
        "teredo" => "teredo".to_owned(),
        "mdns" => "mdns".to_owned(),
        other => other.to_owned(),
    }
}

fn protocol(value: &str) -> Option<i32> {
    match value.to_ascii_lowercase().as_str() {
        "any" | "" => Some(256),
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmpv4" => Some(1),
        "icmpv6" => Some(58),
        other => other.parse().ok(),
    }
}

fn profile_bits(value: i64) -> i64 {
    if value == 0 { 7 } else { value & 7 }
}

fn interface_type(value: &str) -> BTreeSet<String> {
    value
        .split(',')
        .map(|item| item.trim().to_ascii_lowercase())
        .filter(|item| !item.is_empty() && item != "any")
        .map(|item| {
            if item == "lan" {
                "wired".to_owned()
            } else {
                item
            }
        })
        .collect()
}

fn expand(value: &str) -> String {
    let mut output = value.to_owned();
    for name in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "SystemDrive",
    ] {
        if let Ok(replacement) = std::env::var(name) {
            let pattern = format!("%{name}%");
            while let Some(index) = output
                .to_ascii_lowercase()
                .find(&pattern.to_ascii_lowercase())
            {
                output.replace_range(index..index + pattern.len(), &replacement);
            }
        }
    }
    output
}

fn compare_scope(rule: &FirewallRule, active: &Value) -> Vec<(&'static str, String)> {
    let mut differences = Vec::new();
    let windows_scoped_interfaces = !any_or(strings(active, "interface_alias")).is_empty();
    if windows_scoped_interfaces == rule.interfaces.is_empty() {
        differences.push((
            "interface",
            format!(
                "svka {:?} windows {:?}",
                rule.interfaces,
                strings(active, "interface_alias")
            ),
        ));
    }
    let windows_remote_any = any_or(strings(active, "remote_address")).is_empty();
    let svka_remote_any = rule.remote_addresses_v4.is_empty()
        && rule.remote_addresses_v6.is_empty()
        && rule.remote_address_keywords.is_empty();
    if windows_remote_any != svka_remote_any {
        differences.push((
            "remote_address",
            format!(
                "svka any {svka_remote_any} windows {:?}",
                strings(active, "remote_address")
            ),
        ));
    }
    let windows_local_any = any_or(strings(active, "local_address")).is_empty();
    let svka_local_any = rule.local_addresses_v4.is_empty() && rule.local_addresses_v6.is_empty();
    if windows_local_any != svka_local_any {
        differences.push((
            "local_address",
            format!(
                "svka any {svka_local_any} windows {:?}",
                strings(active, "local_address")
            ),
        ));
    }
    differences
}

fn definite(rule: &FirewallRule) -> bool {
    let numeric = |item: &String| {
        item.split('-')
            .all(|part| part.trim().parse::<u16>().is_ok())
    };
    rule.unmodeled_fields.is_empty()
        && rule.remote_address_keywords.is_empty()
        && rule.local_ports.iter().all(numeric)
}

fn compare_names(rule: &FirewallRule, active: &Value) -> Vec<(&'static str, String)> {
    let mut differences = Vec::new();
    let windows_name = text(active, "display_name");
    if rule.label() != windows_name {
        differences.push((
            "display_name",
            format!("svka {:?} windows {windows_name:?}", rule.label()),
        ));
    }
    let windows_group = text(active, "display_group");
    if rule.group_label() != windows_group {
        differences.push((
            "display_group",
            format!("svka {:?} windows {windows_group:?}", rule.group_label()),
        ));
    }
    differences
}

fn compare(rule: &FirewallRule, active: &Value) -> Vec<(&'static str, String)> {
    let mut differences = Vec::new();
    let windows_profile = profile_bits(active.get("profile").and_then(Value::as_i64).unwrap_or(0));
    let svka_profile = i64::from(rule.profiles) & 7;
    if windows_profile != svka_profile {
        differences.push((
            "profile",
            format!("svka {svka_profile} windows {windows_profile}"),
        ));
    }
    let windows_protocol = protocol(&text(active, "protocol"));
    if windows_protocol != Some(rule.protocol) {
        differences.push((
            "protocol",
            format!(
                "svka {} windows {:?}",
                rule.protocol,
                text(active, "protocol")
            ),
        ));
    }
    let windows_ports = any_or(strings(active, "local_port"));
    let svka_ports = any_or(rule.local_ports.clone());
    let icmp = matches!(rule.protocol, 1 | 58);
    if !icmp && windows_ports != svka_ports {
        differences.push((
            "local_port",
            format!("svka {svka_ports:?} windows {windows_ports:?}"),
        ));
    }
    let windows_program = text(active, "program");
    let windows_program = if windows_program.eq_ignore_ascii_case("any") {
        String::new()
    } else {
        windows_program
    };
    if !windows_program.eq_ignore_ascii_case(&expand(&rule.application)) {
        differences.push((
            "program",
            format!("svka {:?} windows {windows_program:?}", rule.application),
        ));
    }
    let windows_service = text(active, "service");
    let windows_service = if windows_service.eq_ignore_ascii_case("any") {
        String::new()
    } else {
        windows_service
    };
    if !windows_service.eq_ignore_ascii_case(&rule.service) {
        differences.push((
            "service",
            format!("svka {:?} windows {windows_service:?}", rule.service),
        ));
    }
    let windows_types = interface_type(&text(active, "interface_type"));
    let svka_types: BTreeSet<String> = rule
        .interface_types
        .iter()
        .flat_map(|item| interface_type(item))
        .collect();
    if windows_types != svka_types {
        differences.push((
            "interface_type",
            format!("svka {svka_types:?} windows {windows_types:?}"),
        ));
    }
    differences.extend(compare_scope(rule, active));
    let enforcement = text(active, "enforcement");
    let conditional = ["NoDynamicTransport", "NoLocalPort", "NoRemoteAddress"]
        .iter()
        .any(|status| enforcement.contains(status));
    if conditional && definite(rule) {
        differences.push((
            "enforcement",
            format!(
                "windows {} but svka models the rule as unconditional",
                text(active, "enforcement")
            ),
        ));
    }
    differences
}

#[test]
fn firewall_rule_parse_agrees_with_the_active_store_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let host = snapshot().expect("snapshot");
    let active: Value =
        serde_json::from_str(powershell(ACTIVE_STORE_SCRIPT).trim()).expect("active store JSON");
    let active: BTreeMap<String, Value> = active
        .as_array()
        .expect("rule array")
        .iter()
        .map(|rule| (text(rule, "id"), rule.clone()))
        .collect();
    let mut lines: Vec<String> = Vec::new();
    for name in ["WiFiDirect-KM-Driver-In-TCP", "WiFiDirect-KM-Driver-In-UDP"] {
        lines.push(format!(
            "registry {name}: {}",
            powershell(&format!("(Get-ItemProperty '{RULES_KEY}').'{name}'")).trim()
        ));
        lines.push(format!(
            "active store {name}: {}",
            powershell(&format!(
                "Get-NetFirewallRule -PolicyStore ActiveStore -Name '{name}' -ErrorAction SilentlyContinue | Format-List * | Out-String -Width 400"
            ))
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
        ));
    }
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    for rule in active.values() {
        *statuses
            .entry(format!(
                "{} [{}]",
                text(rule, "primary"),
                text(rule, "enforcement")
            ))
            .or_default() += 1;
    }
    for (status, count) in &statuses {
        lines.push(format!("active store status {count:>4}  {status}"));
    }
    let mut compared = 0;
    let mut missing = Vec::new();
    let mut groups: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for rule in host
        .configuration
        .firewall
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.direction == RuleDirection::Inbound)
        .filter(|rule| rule.store == RuleStore::Local)
    {
        let Some(windows) = active.get(&rule.id) else {
            missing.push(rule.id.clone());
            continue;
        };
        compared += 1;
        let mut differences = compare(rule, windows);
        differences.extend(compare_names(rule, windows));
        if !differences.is_empty() {
            lines.push(format!(
                "registry {}: {}",
                rule.id,
                powershell(&format!("(Get-ItemProperty '{RULES_KEY}').'{}'", rule.id)).trim()
            ));
        }
        for (field, detail) in differences {
            groups
                .entry(field)
                .or_default()
                .push(format!("{} {detail}", rule.id));
        }
    }
    lines.push(format!(
        "compared {compared} enabled inbound rules, {} absent from the active store, {} in the active store",
        missing.len(),
        active.len()
    ));
    for (field, items) in &groups {
        lines.push(format!("divergent field {field}: {} rules", items.len()));
        for item in items.iter().take(8) {
            lines.push(format!("    {item}"));
        }
    }
    let report = lines.join("\n");
    println!("{report}");
    if let Some(directory) = std::env::var_os("SVKA_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).expect("capture directory");
        std::fs::write(directory.join("firewall-differential.txt"), &report).expect("write report");
    }
    assert!(compared > 0, "no rules compared");
    assert!(
        groups.is_empty(),
        "firewall parse diverges from the active store"
    );
}
