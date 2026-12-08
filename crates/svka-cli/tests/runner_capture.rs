#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use svka_collect_windows::HostSnapshot;

fn capture_directory() -> Option<PathBuf> {
    let on_ci = std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true");
    let directory = std::env::var_os("SVKA_CAPTURE_DIR")?;
    on_ci.then(|| PathBuf::from(directory))
}

fn svka(arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(arguments)
        .output()
        .expect("run svka");
    assert!(
        output.status.success(),
        "svka {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn text(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[test]
fn runner_snapshot_is_captured_and_replays_deterministically() {
    let Some(directory) = capture_directory() else {
        return;
    };
    std::fs::create_dir_all(&directory).expect("capture directory");
    let snapshot_path = directory.join("windows-runner.snapshot.json");
    let baseline_path = directory.join("absent-baseline.json");
    let _ = std::fs::remove_file(&baseline_path);
    let captured = svka(&["snapshot"]);
    std::fs::write(&snapshot_path, &captured).expect("write snapshot");
    let parsed: HostSnapshot = serde_json::from_str(&captured).expect("snapshot parses");
    let original: Value = serde_json::from_str(&captured).expect("snapshot is JSON");
    assert_eq!(
        serde_json::to_value(&parsed).expect("serialize"),
        original,
        "snapshot does not survive a round trip"
    );
    assert!(!parsed.tcp.is_empty(), "runner snapshot has no TCP rows");
    assert!(!parsed.routes.is_empty(), "runner snapshot has no routes");
    let arguments = [
        "findings",
        "--json",
        "--from",
        text(&snapshot_path),
        "--baseline",
        text(&baseline_path),
    ];
    let first = svka(&arguments);
    let second = svka(&arguments);
    assert_eq!(first, second, "replay is not deterministic");
    let report: Value = serde_json::from_str(&first).expect("findings JSON");
    assert!(report.get("engine_errors").is_none(), "{report:#}");
    std::fs::write(directory.join("windows-runner.findings.json"), &first).expect("write findings");
    let health = svka(&["health", "--from", text(&snapshot_path)]);
    std::fs::write(directory.join("windows-runner.health.txt"), health).expect("write health");
}
