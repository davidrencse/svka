use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const SNAPSHOT_SUFFIX: &str = ".snapshot.json";
const LABELS_SUFFIX: &str = ".labels.json";
const RUNS_PER_BUILD: usize = 2;

pub struct ReplayReport {
    pub fixtures: usize,
    pub problems: Vec<String>,
    pub command: String,
}

type Label = (String, String, String, String);

fn collect(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, found);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(SNAPSHOT_SUFFIX))
        {
            found.push(path);
        }
    }
}

fn fixtures(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    collect(&root.join("fixtures"), &mut found);
    found.sort();
    found
}

fn build(root: &Path, release: bool) -> Result<PathBuf, String> {
    let mut arguments = vec!["build", "-p", "svka-cli", "--locked"];
    if release {
        arguments.push("--release");
    }
    let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()))
        .args(&arguments)
        .current_dir(root)
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let profile = if release { "release" } else { "debug" };
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    Ok(target
        .join(profile)
        .join(format!("svka{}", std::env::consts::EXE_SUFFIX)))
}

fn findings(binary: &Path, fixture: &Path, baseline: &Path) -> Result<String, String> {
    let output = Command::new(binary)
        .arg("findings")
        .arg("--json")
        .arg("--from")
        .arg(fixture)
        .arg("--baseline")
        .arg(baseline)
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn produced_labels(report: &Value) -> BTreeSet<Label> {
    report
        .get("findings")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|finding| {
                    (
                        text(finding, "finding_id"),
                        text(finding, "detection_id"),
                        text(finding, "evidence_class"),
                        text(finding, "severity"),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn expected_labels(path: &Path) -> Result<Option<BTreeSet<Label>>, String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&content).map_err(|error| error.to_string())?;
    let items = value
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("labels need a findings array")?;
    let mut labels = BTreeSet::new();
    for item in items {
        if text(item, "reason").is_empty() {
            return Err("every label needs a reason".to_owned());
        }
        labels.insert((
            text(item, "finding_id"),
            text(item, "detection_id"),
            text(item, "evidence_class"),
            text(item, "severity"),
        ));
    }
    Ok(Some(labels))
}

fn labels_path(fixture: &Path) -> PathBuf {
    let name = fixture
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    fixture.with_file_name(format!(
        "{}{LABELS_SUFFIX}",
        name.trim_end_matches(SNAPSHOT_SUFFIX)
    ))
}

fn check_fixture(fixture: &Path, binaries: &[PathBuf], baseline: &Path) -> Vec<String> {
    let name = fixture.display().to_string();
    let mut outputs = Vec::new();
    for binary in binaries {
        for _ in 0..RUNS_PER_BUILD {
            match findings(binary, fixture, baseline) {
                Ok(output) => outputs.push(output),
                Err(message) => return vec![format!("{name}: replay failed: {message}")],
            }
        }
    }
    let mut problems = Vec::new();
    if outputs.windows(2).any(|pair| pair[0] != pair[1]) {
        problems.push(format!(
            "{name}: findings differ between runs or build configurations"
        ));
    }
    let Some(first) = outputs.first() else {
        return problems;
    };
    let report: Value = match serde_json::from_str(first) {
        Ok(value) => value,
        Err(error) => {
            problems.push(format!("{name}: findings output is not JSON: {error}"));
            return problems;
        }
    };
    if report
        .get("engine_errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| !errors.is_empty())
    {
        problems.push(format!("{name}: engine errors during replay"));
    }
    match expected_labels(&labels_path(fixture)) {
        Ok(Some(expected)) => {
            let produced = produced_labels(&report);
            for missing in expected.difference(&produced) {
                problems.push(format!("{name}: expected finding missing {missing:?}"));
            }
            for extra in produced.difference(&expected) {
                problems.push(format!("{name}: unexpected finding {extra:?}"));
            }
        }
        Ok(None) => {}
        Err(message) => problems.push(format!("{name}: labels unreadable: {message}")),
    }
    problems
}

pub fn check(root: &Path) -> Result<ReplayReport, String> {
    let found = fixtures(root);
    let command =
        "svka findings --json --from FIXTURE, twice each with debug and release builds".to_owned();
    if found.is_empty() {
        return Ok(ReplayReport {
            fixtures: 0,
            problems: Vec::new(),
            command,
        });
    }
    let binaries = vec![build(root, false)?, build(root, true)?];
    let work = root.join("target").join("xtask-replay");
    fs::create_dir_all(&work).map_err(|error| error.to_string())?;
    let baseline = work.join("absent-baseline.json");
    let _ = fs::remove_file(&baseline);
    let problems = found
        .iter()
        .flat_map(|fixture| check_fixture(fixture, &binaries, &baseline))
        .collect();
    Ok(ReplayReport {
        fixtures: found.len(),
        problems,
        command,
    })
}
