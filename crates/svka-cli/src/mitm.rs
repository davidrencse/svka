use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::ExitCode;

use serde_json::json;
use svka_analyze::arp::Confidence;
use svka_analyze::mitm::{MitmEngine, MitmReport};
use svka_parse::{CaptureReader, ParseError};

const MAX_CAPTURE_BYTES: u64 = 1 << 30;
const PROFILE: &str = "capture";

fn level(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

fn names<T: std::fmt::Debug>(items: impl IntoIterator<Item = T>) -> String {
    items
        .into_iter()
        .map(|item| format!("{item:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_dhcp(report: &MitmReport, out: &mut String) {
    for finding in &report.dhcp {
        let _ = writeln!(
            out,
            "{} {} confidence: DHCP servers in {} indicators {}{}",
            finding.detection_id,
            level(finding.confidence),
            finding.profile,
            names(&finding.indicators),
            if finding.reverify_vpn {
                "; classless static routes changed, so VPN routing must be verified again"
            } else {
                ""
            }
        );
        for event in &finding.evidence {
            let servers: Vec<String> = event
                .servers
                .iter()
                .map(|server| {
                    format!(
                        "{} {}",
                        server
                            .server
                            .map_or_else(|| "?".to_owned(), |ip| ip.to_string()),
                        server
                            .mac
                            .map_or_else(|| "?".to_owned(), |mac| mac.to_string())
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "  {:?} transaction {:#010x} from {}{}",
                event.indicator,
                event.transaction_id,
                servers.join(", "),
                if event.changed.is_empty() {
                    String::new()
                } else {
                    format!(" changed {}", event.changed.join(" "))
                }
            );
        }
    }
}

fn render_tail(report: &MitmReport, out: &mut String) {
    for finding in &report.resolvers {
        let pids: Vec<String> = finding.pids.iter().map(ToString::to_string).collect();
        let _ = writeln!(
            out,
            "{} {} {} confidence: {} ({} contacts{})",
            finding.detection_id,
            finding.evidence_class,
            level(finding.confidence),
            finding.reason,
            finding.contacts,
            if pids.is_empty() {
                String::new()
            } else {
                format!(", processes {}", pids.join(" "))
            }
        );
    }
    for finding in &report.dns {
        let _ = writeln!(
            out,
            "{} {} confidence: answers for {} indicators {}",
            finding.detection_id,
            level(finding.confidence),
            finding.name,
            names(&finding.indicators)
        );
        for event in &finding.evidence {
            let addresses: Vec<String> = event.addresses.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                out,
                "  {:?} {} [{}]",
                event.indicator,
                event.detail,
                addresses.join(", ")
            );
        }
    }
    for finding in &report.proxies {
        for change in &finding.changes {
            let _ = writeln!(
                out,
                "{} suspected: {} changed from {} to {}",
                finding.detection_id,
                change.setting,
                if change.before.is_empty() {
                    "unset"
                } else {
                    &change.before
                },
                change.after
            );
        }
    }
    for finding in &report.routes {
        for change in &finding.changes {
            let _ = writeln!(
                out,
                "{} suspected: {} traffic now leaves interface {} via {} instead of interface {} via {}",
                finding.detection_id,
                finding.class,
                change.after.interface,
                change.after.next_hop,
                change.before.interface,
                change.before.next_hop
            );
        }
    }
    for finding in &report.redirects {
        let redirect = &finding.redirect;
        let _ = writeln!(
            out,
            "{} {} confidence: redirect from {} to gateway {}{}",
            finding.detection_id,
            level(finding.confidence),
            redirect.from,
            redirect.new_gateway,
            redirect
                .destination
                .map_or_else(String::new, |target| format!(" for {target}"))
        );
    }
}

pub fn render(report: &MitmReport, frames: u64, failures: &BTreeMap<ParseError, u64>) -> String {
    let mut out = String::new();
    let counters = &report.counters;
    let _ = writeln!(
        out,
        "{frames} frames: {} ARP, {} DHCP, {} DNS, {} ICMPv6 neighbor discovery, {} redirects",
        counters.arp, counters.dhcp, counters.dns, counters.ndp, counters.redirects
    );
    for (error, count) in failures {
        let _ = writeln!(out, "{count} frames not parsed: {error}");
    }
    if report.is_empty() {
        out.push_str("no manipulation indicators\n");
        return out;
    }
    for finding in &report.arp {
        let macs: Vec<String> = finding.macs.iter().map(ToString::to_string).collect();
        let _ = writeln!(
            out,
            "{} {} confidence: {} on interface {} claimed by {}{}",
            finding.detection_id,
            level(finding.confidence),
            finding.ip,
            finding.interface,
            macs.join(", "),
            if finding.benign_check {
                " (redundancy or trusted gateway failover)"
            } else {
                ""
            }
        );
        let _ = writeln!(out, "  indicators {}", names(&finding.indicators));
    }
    render_dhcp(report, &mut out);
    for finding in &report.ndp {
        let _ = writeln!(
            out,
            "{} {} confidence: IPv6 routers indicators {}",
            finding.detection_id,
            level(finding.confidence),
            names(&finding.indicators)
        );
        for event in &finding.evidence {
            let _ = writeln!(
                out,
                "  {:?} {} {}",
                event.indicator, event.router, event.detail
            );
        }
    }
    render_tail(report, &mut out);
    out
}

pub fn command(arguments: &[String], json: bool) -> ExitCode {
    let Some(path) = arguments.first() else {
        eprintln!("mitm needs a pcap or pcapng file");
        return ExitCode::from(64);
    };
    let mut protected = Vec::new();
    let mut resolvers = Vec::new();
    for text in &arguments[1..] {
        if let Some(resolver) = text.strip_prefix("dns=") {
            let Ok(address) = resolver.parse::<std::net::IpAddr>() else {
                eprintln!("{resolver} is not a resolver address");
                return ExitCode::from(64);
            };
            resolvers.push(address);
            continue;
        }
        let Ok(address) = text.parse::<Ipv4Addr>() else {
            eprintln!("{text} is not an IPv4 gateway address");
            return ExitCode::from(64);
        };
        protected.push(address);
    }
    let path = Path::new(path);
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() > MAX_CAPTURE_BYTES => {
            eprintln!("{}: larger than 1 GiB", path.display());
            return ExitCode::from(66);
        }
        Ok(_) => {}
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::from(66);
        }
    }
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            return ExitCode::from(66);
        }
    };
    let reader = match CaptureReader::new(&data) {
        Ok(reader) => reader,
        Err(error) => {
            eprintln!("{}: not a pcap or pcapng capture ({error})", path.display());
            return ExitCode::from(65);
        }
    };
    let mut engine = MitmEngine::default();
    engine.resolvers.configured(0, &resolvers);
    let mut frames = 0u64;
    let mut failures: BTreeMap<ParseError, u64> = BTreeMap::new();
    let mut file_error = None;
    for packet in reader {
        let packet = match packet {
            Ok(packet) => packet,
            Err(error) => {
                file_error = Some(error);
                break;
            }
        };
        for address in &protected {
            engine.arp.protect(packet.interface, *address);
        }
        frames += 1;
        match packet.link.parse(&packet.data) {
            Ok(frame) => {
                engine.observe_frame(
                    packet.interface,
                    PROFILE,
                    &frame,
                    packet.timestamp_ns / 1_000_000,
                );
            }
            Err(error) => *failures.entry(error).or_default() += 1,
        }
    }
    let report = engine.report();
    if json {
        let value = json!({
            "frames": frames,
            "unparsed": failures.iter().map(|(error, count)| (error.to_string(), *count)).collect::<BTreeMap<_, _>>(),
            "file_error": file_error.map(|error| error.to_string()),
            "report": report,
        });
        let printed = crate::emit_json(&value);
        if printed != ExitCode::SUCCESS {
            return printed;
        }
    } else {
        print!("{}", render(&report, frames, &failures));
    }
    if let Some(error) = file_error {
        eprintln!("{}: capture ends early ({error})", path.display());
        return ExitCode::from(65);
    }
    ExitCode::SUCCESS
}
