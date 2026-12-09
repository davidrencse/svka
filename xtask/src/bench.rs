use std::path::Path;
use std::process::Command;

use serde_json::Value;

pub const COMMIT_BUDGET_MICROS: u64 = 100_000;
pub const DEFAULT_TOLERANCE: f64 = 0.10;

pub struct BenchRun {
    pub measured: Value,
    pub problems: Vec<String>,
    pub baseline: Option<Value>,
    pub command: String,
}

fn baseline_path(root: &Path) -> std::path::PathBuf {
    root.join("bench")
        .join(format!("baseline-{}.json", std::env::consts::OS))
}

#[must_use]
pub fn judge(measured: &Value, baseline: Option<&Value>) -> Vec<String> {
    let mut problems = Vec::new();
    let p99 = measured["batch_commit_p99_micros"].as_u64();
    match p99 {
        Some(micros) if micros > COMMIT_BUDGET_MICROS => problems.push(format!(
            "batch commit p99 {micros} us is over the {COMMIT_BUDGET_MICROS} us budget"
        )),
        Some(_) => {}
        None => problems.push("benchmark reported no batch commit p99".to_owned()),
    }
    let relative = measured["relative_throughput"].as_f64();
    if let (Some(baseline), Some(relative)) = (baseline, relative) {
        let expected = baseline["relative_throughput"].as_f64().unwrap_or(0.0);
        let tolerance = baseline["tolerance"].as_f64().unwrap_or(DEFAULT_TOLERANCE);
        if relative < expected * (1.0 - tolerance) {
            problems.push(format!(
                "relative throughput {relative:.3} is more than {:.0} percent below the baseline {expected:.3}",
                tolerance * 100.0
            ));
        }
    }
    if relative.is_none() {
        problems.push("benchmark reported no relative throughput".to_owned());
    }
    problems
}

pub fn run(root: &Path, cargo: &str) -> Result<BenchRun, String> {
    let arguments = [
        "bench",
        "-p",
        "svka-daemon",
        "--bench",
        "pipeline",
        "--locked",
    ];
    let output = Command::new(cargo)
        .args(arguments)
        .current_dir(root)
        .output()
        .map_err(|error| error.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "{}{}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let measured: Value = stdout
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .ok_or_else(|| "benchmark printed no JSON result".to_owned())?;
    let baseline = std::fs::read_to_string(baseline_path(root))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let problems = judge(&measured, baseline.as_ref());
    Ok(BenchRun {
        measured,
        problems,
        baseline,
        command: format!("cargo {}", arguments.join(" ")),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::judge;

    #[test]
    fn budget_and_baseline_are_enforced() {
        let good = json!({"relative_throughput": 1.0, "batch_commit_p99_micros": 900});
        assert!(judge(&good, None).is_empty());
        let baseline = json!({"relative_throughput": 1.2, "tolerance": 0.10});
        assert_eq!(judge(&good, Some(&baseline)).len(), 1);
        let near = json!({"relative_throughput": 1.15, "batch_commit_p99_micros": 900});
        assert!(judge(&near, Some(&baseline)).is_empty());
        let slow = json!({"relative_throughput": 1.0, "batch_commit_p99_micros": 150_000});
        assert_eq!(judge(&slow, None).len(), 1);
        assert_eq!(judge(&json!({}), None).len(), 2);
    }
}
