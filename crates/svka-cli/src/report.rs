use std::collections::BTreeMap;
use std::fmt::Write;

use serde_json::{Value, json};
use svka_collect_windows::{HostSnapshot, ImagePathSource};
use svka_model::{Evidence, Finding, KnownLimitation, Severity};
use svka_normalize::NormalizationReport;

use crate::baseline::{self, Baseline};
use crate::findings::{BaselineStatus, Report};
use crate::{exposure, render};

fn snake<T: core::fmt::Debug>(value: &T) -> String {
    let text = format!("{value:?}");
    let mut output = String::new();
    for (index, character) in text.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                output.push('_');
            }
            output.push(character.to_ascii_lowercase());
        } else {
            output.push(character);
        }
    }
    output
}

fn limitation_text(limitation: &KnownLimitation) -> String {
    match limitation {
        KnownLimitation::Text(text) => text.clone(),
        KnownLimitation::Visibility(visibility) => {
            format!(
                "{} {}: {}",
                visibility.component,
                visibility.scope,
                snake(&visibility.reason)
            )
        }
    }
}

fn baseline_line(status: &BaselineStatus) -> String {
    match status {
        BaselineStatus::NotAccepted => "baseline: none accepted, configuration changes are not tracked; run svka baseline accept when the current configuration is expected".to_owned(),
        BaselineStatus::Compared { .. } => "baseline: compared with the accepted configuration".to_owned(),
        BaselineStatus::Unreadable { reason } => format!("baseline: could not be read, configuration changes are not tracked ({reason})"),
    }
}

#[must_use]
pub fn findings(report: &Report) -> String {
    let mut output = String::new();
    if report.findings.is_empty() {
        output.push_str("no findings\n");
    }
    for finding in &report.findings {
        let confidence = finding
            .confidence
            .map_or_else(|| "undetermined".to_owned(), |value| snake(&value));
        let _ = writeln!(
            output,
            "{}  {}  {}  {}  confidence {}",
            finding.finding_id,
            snake(&finding.severity),
            snake(&finding.evidence_class),
            finding.detection_id,
            confidence
        );
        let _ = writeln!(output, "  {}", finding.explanation);
        let _ = writeln!(output, "  impact: {}", finding.potential_impact);
        output.push('\n');
    }
    let mut counts: BTreeMap<core::cmp::Reverse<Severity>, usize> = BTreeMap::new();
    for finding in &report.findings {
        *counts
            .entry(core::cmp::Reverse(finding.severity))
            .or_default() += 1;
    }
    let summary: Vec<String> = counts
        .iter()
        .map(|(severity, count)| format!("{count} {}", snake(&severity.0)))
        .collect();
    let _ = writeln!(
        output,
        "{} findings{}",
        report.findings.len(),
        if summary.is_empty() {
            String::new()
        } else {
            format!(": {}", summary.join(", "))
        }
    );
    let _ = writeln!(output, "{}", baseline_line(&report.baseline));
    output.push_str(&normalization_lines(&report.normalization));
    for error in &report.engine_errors {
        let _ = writeln!(output, "engine error: {error}");
    }
    output.push_str("run svka explain ID for the evidence and limitations behind a finding\n");
    output
}

fn normalization_lines(normalization: &NormalizationReport) -> String {
    let mut output = String::new();
    for rejection in &normalization.rejections {
        let _ = writeln!(
            output,
            "validation: {} {} records in {} {} ({})",
            rejection.count,
            snake(&rejection.action).replace('_', " "),
            rejection.table,
            rejection.code.id(),
            snake(&rejection.code).replace('_', " ")
        );
    }
    output
}

#[must_use]
pub fn explain(finding: &Finding, evidence: &[Evidence]) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "finding      {}", finding.finding_id);
    let _ = writeln!(
        output,
        "detection    {} version {}",
        finding.detection_id, finding.detection_version
    );
    let _ = writeln!(
        output,
        "category     {}",
        snake(&finding.detection_category)
    );
    let _ = writeln!(output, "severity     {}", snake(&finding.severity));
    let _ = writeln!(output, "class        {}", snake(&finding.evidence_class));
    let _ = writeln!(
        output,
        "confidence   {}",
        finding
            .confidence
            .map_or_else(|| "undetermined".to_owned(), |value| snake(&value))
    );
    let _ = writeln!(output, "status       {}", snake(&finding.status));
    let _ = writeln!(
        output,
        "provenance   {}",
        finding.provenance_chain.join(" from ")
    );
    let _ = writeln!(
        output,
        "entities     {}",
        finding
            .affected_entities
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(output, "\n{}", finding.explanation);
    let _ = writeln!(output, "\nimpact: {}", finding.potential_impact);
    output.push_str("\nlimitations:\n");
    for limitation in &finding.known_limitations {
        let _ = writeln!(output, "  - {}", limitation_text(limitation));
    }
    output.push_str("\nevidence:\n");
    for item in evidence
        .iter()
        .filter(|item| finding.evidence_ids.contains(&item.evidence_id))
    {
        let _ = writeln!(
            output,
            "  {} {} by {}",
            item.evidence_id,
            snake(&item.evidence_class),
            item.producer
        );
        let content =
            serde_json::to_string_pretty(&Value::Object(item.content.clone())).unwrap_or_default();
        for line in content.lines() {
            let _ = writeln!(output, "    {line}");
        }
    }
    output
}

#[must_use]
pub fn inspect(snapshot: &HostSnapshot, report: &Report) -> String {
    let mut output = String::new();
    let ingress = exposure::ingress_points(snapshot);
    let listeners = exposure::listeners(snapshot);
    let open = listeners
        .iter()
        .filter(|item| item.verdicts.iter().any(|(_, verdict)| verdict.is_open()))
        .count();
    let established = snapshot
        .tcp
        .iter()
        .filter(|entry| entry.state == svka_collect_windows::TcpState::Established)
        .count();
    let interfaces: Vec<String> = ingress.into_iter().map(|point| point.label).collect();
    let _ = writeln!(output, "connected interfaces  {}", interfaces.join(", "));
    let _ = writeln!(
        output,
        "listening sockets     {} of {} reachable from other devices",
        open,
        listeners.len()
    );
    let _ = writeln!(output, "tcp connections       {established} established");
    let _ = writeln!(
        output,
        "firewall rules        {}",
        snapshot.configuration.firewall.rules.len()
    );
    let _ = writeln!(output, "findings              {}", report.findings.len());
    for finding in report
        .findings
        .iter()
        .filter(|finding| finding.severity >= Severity::Medium)
    {
        let _ = writeln!(
            output,
            "  {}  {}  {}",
            finding.finding_id,
            snake(&finding.severity),
            finding.explanation.chars().take(110).collect::<String>()
        );
    }
    let _ = writeln!(output, "{}", baseline_line(&report.baseline));
    output.push_str("run svka findings for all findings and svka health for visibility\n");
    output.push_str(&render::limitations(snapshot));
    output
}

#[must_use]
pub fn health_json(snapshot: &HostSnapshot, normalization: &NormalizationReport) -> Value {
    let mut access: BTreeMap<String, usize> = BTreeMap::new();
    for record in &snapshot.processes {
        *access.entry(snake(&record.access)).or_default() += 1;
    }
    let kernel_paths = snapshot
        .processes
        .iter()
        .filter(|record| record.image_path_source == Some(ImagePathSource::KernelProcessTable))
        .count();
    let without_path = snapshot
        .processes
        .iter()
        .filter(|record| record.image_path.is_none())
        .count();
    let firewall = &snapshot.configuration.firewall;
    json!({
        "collector_version": snapshot.collector_version,
        "elapsed_ms": snapshot.elapsed_ms,
        "boot_id_source": snapshot.boot.boot_id_source,
        "table_failures": snapshot.failures,
        "processes": {
            "total": snapshot.processes.len(),
            "access": access,
            "image_path_from_kernel_process_table": kernel_paths,
            "without_image_path": without_path,
        },
        "firewall": {
            "registry_rules": firewall.rules.len(),
            "service_rules": firewall.com_rule_count,
            "interface_profiles": firewall.interface_profiles.len(),
            "errors": firewall.errors,
            "filtering_platform": firewall.wfp,
            "rules_with_unmodeled_fields": firewall.rules.iter().filter(|rule| !rule.unmodeled_fields.is_empty()).count(),
        },
        "hosts_error": snapshot.configuration.hosts.error,
        "normalization": normalization,
    })
}

#[must_use]
pub fn health(snapshot: &HostSnapshot, normalization: &NormalizationReport) -> String {
    let value = health_json(snapshot, normalization);
    let mut output = String::new();
    let _ = writeln!(
        output,
        "collector {} in {} ms, boot identity from {}",
        snapshot.collector_version, snapshot.elapsed_ms, snapshot.boot.boot_id_source
    );
    if snapshot.failures.is_empty() {
        output.push_str("network tables: all read\n");
    }
    let processes = &value["processes"];
    let _ = writeln!(
        output,
        "processes: {} seen, access {}, {} paths from the kernel process table, {} without a path",
        processes["total"],
        processes["access"],
        processes["image_path_from_kernel_process_table"],
        processes["without_image_path"]
    );
    let firewall = &snapshot.configuration.firewall;
    let cross_check = match firewall.com_rule_count {
        Some(count) if usize::try_from(count).ok() == Some(firewall.rules.len()) => {
            "matches the firewall service".to_owned()
        }
        Some(count) => format!("firewall service reports {count}"),
        None => "firewall service count unavailable".to_owned(),
    };
    let _ = writeln!(
        output,
        "firewall: {} rules read from the registry, {cross_check}; {} interfaces mapped to profiles; {} rules with fields svka does not model",
        firewall.rules.len(),
        firewall.interface_profiles.len(),
        value["firewall"]["rules_with_unmodeled_fields"]
    );
    for error in &firewall.errors {
        let _ = writeln!(output, "firewall error: {error}");
    }
    output.push_str(&render::wfp(&firewall.wfp));
    if normalization.is_clean() {
        output.push_str(
            "validation: every record passed
",
        );
    }
    output.push_str(&normalization_lines(normalization));
    if let Some(error) = &snapshot.configuration.hosts.error {
        let _ = writeln!(output, "hosts file error: {error}");
    }
    output.push_str("not collected in this version: per-process connection and DNS events, packet capture, Wi-Fi details, certificate stores; svka monitor streams interface, route, neighbor, and socket table changes\n");
    output.push_str(&render::limitations(snapshot));
    output
}

#[must_use]
pub fn baseline_status(previous: &Baseline, current: &Baseline) -> String {
    let changes = baseline::diff(previous, current);
    if changes.is_empty() {
        return "configuration matches the accepted baseline\n".to_owned();
    }
    let mut output = String::new();
    for change in changes {
        let _ = writeln!(
            output,
            "{}: {} added, {} removed, {} changed",
            baseline::section_label(&change.section),
            change.added.len(),
            change.removed.len(),
            change.changed.len()
        );
    }
    output.push_str("run svka baseline accept once these changes are expected\n");
    output
}
