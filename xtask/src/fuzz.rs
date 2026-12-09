use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_SECONDS: u64 = 60;
const LIBFUZZER_LIMITS: [&str; 3] = ["-rss_limit_mb=1024", "-malloc_limit_mb=256", "-timeout=10"];

pub struct FuzzRun {
    pub targets: Vec<String>,
    pub seconds: u64,
    pub failures: Vec<String>,
    pub runs: Vec<(String, u64)>,
    pub output: String,
    pub command: String,
}

pub fn targets(root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.join("fuzz").join("fuzz_targets")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".rs").map(str::to_owned)
        })
        .collect();
    names.sort();
    names
}

pub fn seconds() -> u64 {
    std::env::var("SVKA_FUZZ_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_SECONDS)
}

pub fn available(root: &Path) -> bool {
    Command::new("rustup")
        .args(["run", "nightly", "cargo", "fuzz", "--version"])
        .current_dir(root)
        .output()
        .is_ok_and(|output| output.status.success())
}

pub fn run(root: &Path) -> Result<FuzzRun, String> {
    let targets = targets(root);
    let seconds = seconds();
    let mut failures = Vec::new();
    let mut runs = Vec::new();
    let mut output = String::new();
    let budget = format!("-max_total_time={seconds}");
    for target in &targets {
        let corpus = root.join("fuzz").join("corpus").join(target);
        let seeds = root.join("fuzz").join("seeds").join(target);
        fs::create_dir_all(&corpus).map_err(|error| format!("{}: {error}", corpus.display()))?;
        let mut command = Command::new("rustup");
        command
            .args(["run", "nightly", "cargo", "fuzz", "run", target])
            .arg(&corpus);
        if seeds.is_dir() {
            command.arg(&seeds);
        }
        command
            .arg("--")
            .arg(&budget)
            .args(LIBFUZZER_LIMITS)
            .current_dir(root);
        let result = command
            .output()
            .map_err(|error| format!("rustup run nightly cargo fuzz: {error}"))?;
        let text = String::from_utf8_lossy(&result.stderr);
        let tail: Vec<&str> = text.lines().rev().take(40).collect();
        let _ = writeln!(output, "== {target} exit {:?}", result.status.code());
        for line in tail.into_iter().rev() {
            output.push_str(line);
            output.push('\n');
        }
        if !result.status.success() {
            failures.push(format!("{target} exited with {:?}", result.status.code()));
        }
        match executed(&text) {
            Some(count) if count > 0 => runs.push((target.clone(), count)),
            _ => failures.push(format!("{target} reported no executed inputs")),
        }
    }
    Ok(FuzzRun {
        targets,
        seconds,
        failures,
        runs,
        output,
        command: format!(
            "rustup run nightly cargo fuzz run TARGET fuzz/corpus/TARGET fuzz/seeds/TARGET -- {budget} {}",
            LIBFUZZER_LIMITS.join(" ")
        ),
    })
}

pub fn executed(stderr: &str) -> Option<u64> {
    stderr.lines().rev().find_map(|line| {
        let rest = line.trim().strip_prefix("Done ")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::executed;

    #[test]
    fn reads_the_libfuzzer_run_count() {
        let stderr = "#1024 pulse cov: 30\nDone 4183920 runs in 61 second(s)\n";
        assert_eq!(executed(stderr), Some(4_183_920));
        assert_eq!(executed("crash"), None);
    }
}
