#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use svka_collect_windows::{
    DOCUMENTED_WINDOWS_WFP_PROVIDERS, WfpFilterRecord, WfpState, snapshot, wfp_filter_records,
};

const PROVIDER_CONTEXT: u32 = 0x4;

const NETSH_SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
$path = '@PATH@'
& netsh.exe wfp show filters file=$path | Out-Null
if ($LASTEXITCODE -ne 0) { throw ('netsh exit ' + $LASTEXITCODE) }
[xml]$document = Get-Content -Raw -LiteralPath $path
foreach ($item in $document.SelectNodes('//filters/item')) {
  $key = $item.SelectSingleNode('filterKey')
  $provider = $item.SelectSingleNode('providerKey')
  $providerText = ''
  if ($provider -ne $null) { $providerText = $provider.InnerText }
  [Console]::Out.WriteLine($key.InnerText + [char]9 + $providerText)
}
";

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn normalize(value: &str) -> String {
    let value = value.trim();
    if let Some((key, _)) = DOCUMENTED_WINDOWS_WFP_PROVIDERS
        .iter()
        .find(|(_, name)| name.eq_ignore_ascii_case(value))
    {
        return (*key).to_owned();
    }
    value
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase()
}

fn netsh_filters() -> BTreeMap<String, Option<String>> {
    let path = std::env::temp_dir().join("svka-wfp-filters.xml");
    let script = NETSH_SCRIPT.replace("@PATH@", &path.to_string_lossy());
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("run powershell");
    assert!(
        output.status.success(),
        "netsh export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_file(&path);
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (key, provider) = line.split_once('\t').unwrap_or((line, ""));
            let provider = normalize(provider);
            (
                normalize(key),
                if provider.is_empty() {
                    None
                } else {
                    Some(provider)
                },
            )
        })
        .collect()
}

fn keyed(records: Vec<WfpFilterRecord>) -> BTreeMap<String, WfpFilterRecord> {
    records
        .into_iter()
        .map(|record| (record.key.clone(), record))
        .collect()
}

fn inventory_lines(state: &WfpState) -> Vec<String> {
    let WfpState::Collected(inventory) = state else {
        return vec![format!("snapshot inventory: {state:?}")];
    };
    let mut lines = vec![format!(
        "snapshot inventory: {} filters, {} without a provider",
        inventory.filters, inventory.unattributed_filters
    )];
    for provider in &inventory.providers {
        lines.push(format!(
            "    {} {} [{}] {} filters, documented {}",
            provider.key,
            provider.name,
            provider.service,
            provider.filters,
            provider.documented_windows_provider().unwrap_or("no")
        ));
    }
    lines
}

fn publish(report: &str) {
    println!("{report}");
    if let Some(directory) = std::env::var_os("SVKA_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).expect("capture directory");
        std::fs::write(directory.join("wfp-differential.txt"), report).expect("write report");
    }
}

#[test]
fn filter_enumeration_agrees_with_netsh_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let before = keyed(wfp_filter_records().expect("enumerate filters before netsh"));
    let netsh = netsh_filters();
    let after = keyed(wfp_filter_records().expect("enumerate filters after netsh"));
    let stable: BTreeSet<&String> = before
        .keys()
        .filter(|key| after.contains_key(*key))
        .collect();
    let with_context = |key: &&&String| {
        before
            .get(key.as_str())
            .is_some_and(|record| record.flags & PROVIDER_CONTEXT != 0)
    };
    let (omitted_with_context, missing_from_netsh): (Vec<&&String>, Vec<&&String>) = stable
        .iter()
        .filter(|key| !netsh.contains_key(key.as_str()))
        .partition(with_context);
    let exported_with_context = stable
        .iter()
        .filter(with_context)
        .filter(|key| netsh.contains_key(key.as_str()))
        .count();
    let unseen_by_svka: Vec<&String> = netsh
        .keys()
        .filter(|key| !before.contains_key(*key) && !after.contains_key(*key))
        .collect();
    let provider_differences: Vec<String> = stable
        .iter()
        .filter_map(|key| {
            let ours = &before.get(key.as_str())?.provider;
            let theirs = netsh.get(key.as_str())?;
            (ours != theirs).then(|| format!("{key}: svka {ours:?} netsh {theirs:?}"))
        })
        .collect();
    let state = snapshot().expect("snapshot").configuration.firewall.wfp;
    let mut lines = vec![
        format!(
            "svka enumerated {} filters before and {} after netsh, {} present in both; netsh exported {}",
            before.len(),
            after.len(),
            stable.len(),
            netsh.len()
        ),
        format!(
            "netsh omitted {} filters that carry a provider context and exported {exported_with_context} others that do",
            omitted_with_context.len()
        ),
        format!(
            "stable filters without a provider context absent from netsh: {}",
            missing_from_netsh.len()
        ),
        format!(
            "netsh filters absent from both svka enumerations: {}",
            unseen_by_svka.len()
        ),
        format!(
            "provider attribution differences: {}",
            provider_differences.len()
        ),
    ];
    lines.extend(
        missing_from_netsh
            .iter()
            .take(40)
            .filter_map(|key| before.get(key.as_str()))
            .map(|record| {
                format!(
                    "    absent from netsh {} provider {:?} layer {} flags {:#x} name {:?}",
                    record.key, record.provider, record.layer, record.flags, record.name
                )
            }),
    );
    lines.extend(
        unseen_by_svka
            .iter()
            .take(10)
            .map(|key| format!("    unseen by svka {key}")),
    );
    lines.extend(
        provider_differences
            .iter()
            .take(10)
            .map(|line| format!("    {line}")),
    );
    lines.extend(inventory_lines(&state));
    let report = lines.join("\n");
    publish(&report);
    assert!(!stable.is_empty(), "no filters enumerated");
    assert!(
        matches!(state, WfpState::Collected(_)),
        "snapshot did not collect filters on an elevated runner"
    );
    assert!(
        missing_from_netsh.is_empty()
            && unseen_by_svka.is_empty()
            && provider_differences.is_empty(),
        "filter enumeration diverges from netsh"
    );
}
