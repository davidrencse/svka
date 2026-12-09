use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Instant, SystemTime};

use serde_json::{Map, Value};
use svka_model::{GateResult, GateStatus, VerificationEvidence, VerificationProfile};

use crate::evidence;
use crate::scan;
use crate::spec;

struct Outcome {
    status: GateStatus,
    command: Option<String>,
    exit_code: Option<i32>,
    output: String,
    metrics: Option<Map<String, Value>>,
}

impl Outcome {
    fn from_problems(problems: &[String], checked: usize) -> Self {
        let mut metrics = Map::new();
        metrics.insert("checked".to_owned(), Value::from(checked));
        metrics.insert("problems".to_owned(), Value::from(problems.len()));
        Self {
            status: if problems.is_empty() {
                GateStatus::Passed
            } else {
                GateStatus::Failed
            },
            command: None,
            exit_code: None,
            output: problems.join("\n"),
            metrics: Some(metrics),
        }
    }

    fn not_run(reason: &str) -> Self {
        let mut metrics = Map::new();
        metrics.insert("reason".to_owned(), Value::String(reason.to_owned()));
        Self {
            status: GateStatus::NotRun,
            command: None,
            exit_code: None,
            output: String::new(),
            metrics: Some(metrics),
        }
    }
}

fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

fn run_cargo(root: &Path, arguments: &[&str]) -> Outcome {
    let command_text = format!("cargo {}", arguments.join(" "));
    match Command::new(cargo())
        .args(arguments)
        .current_dir(root)
        .output()
    {
        Ok(output) => {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            Outcome {
                status: if output.status.success() {
                    GateStatus::Passed
                } else {
                    GateStatus::Failed
                },
                command: Some(command_text),
                exit_code: output.status.code(),
                output: text,
                metrics: None,
            }
        }
        Err(error) => Outcome {
            status: GateStatus::Error,
            command: Some(command_text),
            exit_code: None,
            output: error.to_string(),
            metrics: None,
        },
    }
}

fn cargo_subcommand_available(root: &Path, subcommand: &str) -> bool {
    Command::new(cargo())
        .args([subcommand, "--version"])
        .current_dir(root)
        .output()
        .is_ok_and(|output| output.status.success())
}

const QUICK: [&str; 7] = [
    "G-FMT",
    "G-NOCOMMENT",
    "G-NOMD",
    "G-SPEC",
    "G-ONTOLOGY",
    "G-CLIPPY",
    "G-TEST",
];
const FULL_EXTRA: [&str; 10] = [
    "G-API",
    "G-ARCH",
    "G-DENY",
    "G-VET",
    "G-PROP",
    "G-KANI",
    "G-FUZZ",
    "G-BENCH",
    "G-REPLAY",
    "G-DECRYPT-DIFF",
];
const LAB_EXTRA: [&str; 3] = ["G-LAB", "G-DIFF-KERNEL", "G-NOEGRESS"];
const RELEASE_EXTRA: [&str; 1] = ["G-REPRO"];

fn gate_ids(profile: VerificationProfile) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = QUICK.to_vec();
    if matches!(
        profile,
        VerificationProfile::Full | VerificationProfile::Lab | VerificationProfile::Release
    ) {
        ids.extend(FULL_EXTRA);
    }
    if matches!(
        profile,
        VerificationProfile::Lab | VerificationProfile::Release
    ) {
        ids.extend(LAB_EXTRA);
    }
    if profile == VerificationProfile::Release {
        ids.extend(RELEASE_EXTRA);
    }
    ids
}

fn run_gate(root: &Path, files: &[String], gate_id: &str) -> Outcome {
    match gate_id {
        "G-FMT" => run_cargo(root, &["fmt", "--all", "--", "--check"]),
        "G-NOCOMMENT" => {
            Outcome::from_problems(&scan::comment_violations(root, files), files.len())
        }
        "G-NOMD" => Outcome::from_problems(&scan::forbidden_documents(files), files.len()),
        "G-SPEC" => Outcome::from_problems(
            &spec::check(root, files),
            files
                .iter()
                .filter(|path| path.starts_with("spec/"))
                .count(),
        ),
        "G-ONTOLOGY" => Outcome::from_problems(&spec::ontology_problems(root), 1),
        "G-CLIPPY" => run_cargo(
            root,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        ),
        "G-TEST" => run_cargo(root, &["test", "--workspace", "--locked"]),
        "G-DENY" if cargo_subcommand_available(root, "deny") => run_cargo(root, &["deny", "check"]),
        "G-DENY" => Outcome::not_run("cargo-deny is not installed"),
        "G-VET" if cargo_subcommand_available(root, "vet") => run_cargo(root, &["vet"]),
        "G-VET" => Outcome::not_run("cargo-vet is not installed"),
        "G-REPLAY" => replay_gate(root),
        "G-FUZZ" => fuzz_gate(root),
        "G-BENCH" => bench_gate(root),
        _ => Outcome::not_run("gate is not implemented yet in this milestone"),
    }
}

fn bench_gate(root: &Path) -> Outcome {
    match crate::bench::run(root, &cargo()) {
        Ok(run) => {
            let mut outcome = Outcome::from_problems(&run.problems, 1);
            if let Some(metrics) = outcome.metrics.as_mut() {
                metrics.insert("measured".to_owned(), run.measured);
                metrics.insert(
                    "baseline".to_owned(),
                    run.baseline.unwrap_or(Value::String(
                        "none recorded for this platform; only the commit latency budget was checked"
                            .to_owned(),
                    )),
                );
            }
            outcome.command = Some(run.command);
            outcome
        }
        Err(message) => Outcome {
            status: GateStatus::Error,
            command: Some("cargo bench -p svka-daemon --bench pipeline".to_owned()),
            exit_code: None,
            output: message,
            metrics: None,
        },
    }
}

fn fuzz_gate(root: &Path) -> Outcome {
    if crate::fuzz::targets(root).is_empty() {
        return Outcome::not_run("no fuzz targets under fuzz/fuzz_targets");
    }
    if !crate::fuzz::available(root) {
        return Outcome::not_run("cargo-fuzz with a nightly toolchain is not installed");
    }
    match crate::fuzz::run(root) {
        Ok(run) => {
            let mut outcome = Outcome::from_problems(&run.failures, run.targets.len());
            if let Some(metrics) = outcome.metrics.as_mut() {
                metrics.insert("seconds_per_target".to_owned(), Value::from(run.seconds));
                let runs: Map<String, Value> = run
                    .runs
                    .iter()
                    .map(|(target, count)| (target.clone(), Value::from(*count)))
                    .collect();
                metrics.insert("executed_inputs".to_owned(), Value::Object(runs));
                metrics.insert("targets".to_owned(), Value::from(run.targets.clone()));
            }
            outcome.command = Some(run.command);
            outcome.output = run.output;
            outcome
        }
        Err(message) => Outcome {
            status: GateStatus::Error,
            command: Some("rustup run nightly cargo fuzz".to_owned()),
            exit_code: None,
            output: message,
            metrics: None,
        },
    }
}

fn replay_gate(root: &Path) -> Outcome {
    match crate::replay::check(root) {
        Ok(report) if report.fixtures == 0 => Outcome::not_run("no fixtures under fixtures/"),
        Ok(report) => {
            let mut outcome = Outcome::from_problems(&report.problems, report.fixtures);
            outcome.command = Some(report.command);
            outcome
        }
        Err(message) => Outcome {
            status: GateStatus::Error,
            command: Some("cargo build -p svka-cli".to_owned()),
            exit_code: None,
            output: message,
            metrics: None,
        },
    }
}

fn write_evidence(root: &Path, bundle: &VerificationEvidence) -> Result<String, String> {
    let schema = spec::load_schema(root)?;
    let validator = spec::definition_validator(&schema, "VerificationEvidence")?;
    let value = serde_json::to_value(bundle).map_err(|error| error.to_string())?;
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|error| error.to_string())
        .collect();
    if !errors.is_empty() {
        return Err(format!(
            "evidence bundle violates schema: {}",
            errors.join("; ")
        ));
    }
    let directory = root.join("evidence");
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let stamp = bundle.finished_at.replace(':', "");
    let name = format!(
        "verify-{}-{stamp}.json",
        serde_json::to_value(bundle.profile)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default()
    );
    let text = serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?;
    fs::write(directory.join(&name), text).map_err(|error| error.to_string())?;
    Ok(format!("evidence/{name}"))
}

fn failure_excerpt(output: &str) -> Vec<&str> {
    let lines: Vec<&str> = output.lines().collect();
    let mut keep = vec![false; lines.len()];
    for (index, line) in lines.iter().enumerate() {
        let marker = line.contains("panicked")
            || line.contains("FAILED")
            || line.starts_with("error")
            || line.contains("---- ");
        if marker {
            for slot in keep.iter_mut().skip(index).take(25) {
                *slot = true;
            }
        }
    }
    for slot in keep.iter_mut().rev().take(40) {
        *slot = true;
    }
    for slot in keep.iter_mut().take(20) {
        *slot = true;
    }
    lines
        .into_iter()
        .zip(keep)
        .filter_map(|(line, kept)| kept.then_some(line))
        .take(400)
        .collect()
}

pub fn verify(root: &Path, profile: VerificationProfile, selected: &[String]) -> ExitCode {
    let started_at = evidence::rfc3339_utc(SystemTime::now());
    let available = gate_ids(profile);
    if let Some(unknown) = selected
        .iter()
        .find(|gate| !available.contains(&gate.as_str()))
    {
        eprintln!("gate {unknown} is not part of the selected profile");
        return ExitCode::from(64);
    }
    let files = scan::repository_files(root);
    let mut gates = Vec::new();
    for gate_id in available
        .into_iter()
        .filter(|gate| selected.is_empty() || selected.iter().any(|item| item == gate))
    {
        let clock = Instant::now();
        let outcome = run_gate(root, &files, gate_id);
        let duration_ms = u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX);
        let label = match outcome.status {
            GateStatus::Passed => "passed",
            GateStatus::Failed => "FAILED",
            GateStatus::NotRun => "not run",
            GateStatus::Error => "ERROR",
        };
        println!("{gate_id:<16} {label:<8} {duration_ms} ms");
        if matches!(outcome.status, GateStatus::Failed | GateStatus::Error) {
            for line in failure_excerpt(&outcome.output) {
                println!("    {line}");
            }
        }
        gates.push(GateResult {
            gate_id: gate_id.to_owned(),
            status: outcome.status,
            command: outcome.command,
            exit_code: outcome.exit_code,
            duration_ms: Some(duration_ms),
            output_digest: Some(blake3::hash(outcome.output.as_bytes()).to_hex().to_string()),
            metrics: outcome.metrics,
        });
    }
    let bundle = VerificationEvidence {
        source_revision: evidence::source_revision(root),
        tree_hash: evidence::tree_hash(root),
        dirty: evidence::is_dirty(root),
        toolchain: evidence::toolchain(root),
        host: evidence::host(),
        config_hash: evidence::config_hash(root),
        profile,
        gates,
        started_at,
        finished_at: evidence::rfc3339_utc(SystemTime::now()),
        verifier_identity: Some("cargo xtask verify".to_owned()),
    };
    match write_evidence(root, &bundle) {
        Ok(path) => println!("evidence written to {path}"),
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(3);
        }
    }
    let failed = bundle
        .gates
        .iter()
        .any(|gate| matches!(gate.status, GateStatus::Failed | GateStatus::Error));
    let incomplete = bundle
        .gates
        .iter()
        .any(|gate| gate.status == GateStatus::NotRun);
    if failed {
        println!("result: FAILED");
        ExitCode::from(1)
    } else if incomplete {
        println!("result: INCOMPLETE, some gates were not run and are not counted as passed");
        ExitCode::from(2)
    } else {
        println!("result: all gates passed");
        ExitCode::SUCCESS
    }
}
