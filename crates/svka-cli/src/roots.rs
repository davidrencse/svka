use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use svka_analyze::arp::Confidence;
use svka_analyze::roots::{RootAssessment, assess};
use svka_collect_windows::{TrustInventory, trust_inventory};

const MAX_PREVIOUS_BYTES: u64 = 64 << 20;

fn load(path: &Path) -> Result<TrustInventory, String> {
    let size = std::fs::metadata(path)
        .map_err(|error| format!("{}: {error}", path.display()))?
        .len();
    if size > MAX_PREVIOUS_BYTES {
        return Err(format!("{}: larger than 64 MiB", path.display()));
    }
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let inventory = value.get("inventory").cloned().unwrap_or(value);
    serde_json::from_value(inventory)
        .map_err(|error| format!("{}: not a trust inventory ({error})", path.display()))
}

#[must_use]
pub fn render(assessment: &RootAssessment) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} trust anchors in {} store entries, {} on the Microsoft root list, {} also in the Disallowed store",
        assessment.distinct_anchors,
        assessment.anchors,
        assessment.microsoft_listed,
        assessment.distrusted
    );
    for limitation in &assessment.limitations {
        let _ = writeln!(out, "limitation: {limitation}");
    }
    if assessment.findings.is_empty() {
        out.push_str("no unexpected trust anchors\n");
    }
    for finding in &assessment.findings {
        let level = match finding.confidence {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        };
        let indicators: Vec<String> = finding
            .indicators
            .iter()
            .map(|indicator| format!("{indicator:?}"))
            .collect();
        let _ = writeln!(
            out,
            "{} {} {}: {} {} in {} indicators {}",
            finding.detection_id,
            finding.evidence_class,
            level,
            finding.sha1,
            finding.subject,
            finding.locations.join(", "),
            indicators.join(" ")
        );
    }
    out
}

pub fn command(arguments: &[String], json: bool) -> ExitCode {
    let previous = match arguments.first() {
        Some(path) => match load(Path::new(path)) {
            Ok(previous) => Some(previous),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(66);
            }
        },
        None => None,
    };
    let inventory = trust_inventory();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    let assessment = assess(&inventory, previous.as_ref(), None, now);
    if json {
        return crate::emit_json(&json!({"inventory": inventory, "assessment": assessment}));
    }
    print!("{}", render(&assessment));
    if inventory.anchors.is_empty() {
        return ExitCode::from(69);
    }
    ExitCode::SUCCESS
}
