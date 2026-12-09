use svka_collect_windows::Adapter;

pub const MAX_CAPTURED_ADAPTERS: usize = 8;
pub const PACKET_QUEUE: usize = 32;
pub const FLUSH_MS: u128 = 200;
pub const STDERR_LIMIT: u64 = 4_096;
pub const CAPTURE_SOURCE: &str = "packet_capture";
const OPER_UP: i32 = 1;
const ETHERNET: u32 = 6;
const WIRELESS: u32 = 71;
const FILETIME_UNIX_OFFSET_100NS: u64 = 116_444_736_000_000_000;

#[must_use]
pub fn npcap_device(adapter_name: &str) -> String {
    format!("\\Device\\NPF_{adapter_name}")
}

#[must_use]
pub fn capture_targets(adapters: &[Adapter]) -> Vec<(u32, String)> {
    let mut targets: Vec<(u32, String)> = adapters
        .iter()
        .filter(|adapter| {
            adapter.oper_status == OPER_UP
                && matches!(adapter.if_type, ETHERNET | WIRELESS)
                && adapter.adapter_name.starts_with('{')
                && adapter.adapter_name.ends_with('}')
                && adapter.adapter_name.len() <= 64
        })
        .map(|adapter| (adapter.if_index, npcap_device(&adapter.adapter_name)))
        .collect();
    targets.sort();
    targets.dedup_by_key(|target| target.0);
    targets.truncate(MAX_CAPTURED_ADAPTERS);
    targets
}

#[must_use]
pub fn uptime_ms_at(timestamp_ns: u64, uptime_ms: u64, realtime_100ns: u64) -> u64 {
    let now_unix_ms = realtime_100ns.saturating_sub(FILETIME_UNIX_OFFSET_100NS) / 10_000;
    let packet_unix_ms = timestamp_ns / 1_000_000;
    let age_ms = now_unix_ms.saturating_sub(packet_unix_ms);
    uptime_ms.saturating_sub(age_ms)
}

#[cfg(windows)]
pub use windows_relay::{Relay, start};

#[cfg(windows)]
mod windows_relay {
    use std::io::{BufReader, Read};
    use std::path::Path;
    use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{SyncSender, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use svka_capture::stream::{HEARTBEAT_LINK, StreamReader};
    use svka_collect_windows::Adapter;
    use svka_ipc::{CollectorHealth, LimitationReport, Message, Packet, PacketBatcher};

    use super::{CAPTURE_SOURCE, FLUSH_MS, STDERR_LIMIT, capture_targets, uptime_ms_at};

    pub struct Relay {
        children: Vec<Arc<Mutex<Child>>>,
        threads: Vec<JoinHandle<()>>,
        stopping: Arc<AtomicBool>,
    }

    fn limitation(health: &Mutex<CollectorHealth>, reason: String) {
        if let Ok(mut current) = health.lock()
            && !current
                .limitations
                .iter()
                .any(|existing| existing.source == CAPTURE_SOURCE && existing.reason == reason)
        {
            current.limitations.push(LimitationReport {
                source: CAPTURE_SOURCE.to_owned(),
                reason,
            });
        }
    }

    fn send(
        sender: &SyncSender<Message>,
        health: &Mutex<CollectorHealth>,
        interface: u32,
        packets: Vec<Packet>,
    ) -> bool {
        let count = u64::try_from(packets.len()).unwrap_or(u64::MAX);
        let outcome = sender.try_send(Message::Packets { interface, packets });
        if let Ok(mut current) = health.lock() {
            match outcome {
                Ok(()) => current.packets_relayed = current.packets_relayed.saturating_add(count),
                Err(TrySendError::Full(_)) => {
                    current.packets_dropped = current.packets_dropped.saturating_add(count);
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        true
    }

    fn pump(
        interface: u32,
        stdout: ChildStdout,
        sender: &SyncSender<Message>,
        health: &Mutex<CollectorHealth>,
    ) -> Option<String> {
        let mut reader = StreamReader::new(BufReader::new(stdout));
        let mut batcher = PacketBatcher::default();
        let mut last = Instant::now();
        loop {
            let packet = match reader.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => return None,
                Err(error) => return Some(error.to_string()),
            };
            if packet.link_type != HEARTBEAT_LINK {
                let (uptime_ms, realtime_100ns) = svka_collect_windows::clock().unwrap_or((0, 0));
                let ready = batcher.push(Packet {
                    at_ms: uptime_ms_at(packet.timestamp_ns, uptime_ms, realtime_100ns),
                    wall_ns: packet.timestamp_ns,
                    link_type: packet.link_type,
                    data: packet.data,
                });
                if let Some(batch) = ready {
                    last = Instant::now();
                    if !send(sender, health, interface, batch) {
                        return None;
                    }
                }
            }
            if !batcher.is_empty() && last.elapsed().as_millis() >= FLUSH_MS {
                last = Instant::now();
                if !send(sender, health, interface, batcher.take()) {
                    return None;
                }
            }
        }
    }

    fn finish(
        interface: u32,
        child: &Mutex<Child>,
        stderr: Option<ChildStderr>,
        stream_error: Option<String>,
        stopping: &AtomicBool,
        health: &Mutex<CollectorHealth>,
    ) {
        let mut text = String::new();
        if let Some(stderr) = stderr {
            let _ = stderr.take(STDERR_LIMIT).read_to_string(&mut text);
        }
        let started = Instant::now();
        let code = loop {
            let Ok(mut current) = child.lock() else {
                break None;
            };
            match current.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) if started.elapsed().as_secs() < 2 => {}
                Ok(None) | Err(_) => {
                    let _ = current.kill();
                    break current.wait().ok().and_then(|status| status.code());
                }
            }
            drop(current);
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if stopping.load(Ordering::SeqCst) {
            return;
        }
        let detail = stream_error.unwrap_or_else(|| text.trim().to_owned());
        limitation(
            health,
            format!(
                "packet capture on interface {interface} stopped with exit code {}: {detail}",
                code.map_or_else(|| "unknown".to_owned(), |code| code.to_string())
            ),
        );
    }

    pub fn start(
        helper: &Path,
        adapters: &[Adapter],
        sender: &SyncSender<Message>,
        health: &Arc<Mutex<CollectorHealth>>,
    ) -> Relay {
        let stopping = Arc::new(AtomicBool::new(false));
        let mut relay = Relay {
            children: Vec::new(),
            threads: Vec::new(),
            stopping: Arc::clone(&stopping),
        };
        if !helper.exists() {
            limitation(
                health,
                format!(
                    "svka-capture.exe was not found at {}, so no packets are captured",
                    helper.display()
                ),
            );
            return relay;
        }
        let targets = capture_targets(adapters);
        if targets.is_empty() {
            limitation(
                health,
                "no connected Ethernet or Wi-Fi adapter to capture on".to_owned(),
            );
        }
        for (interface, device) in targets {
            let spawned = Command::new(helper)
                .args(["capture", &device])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            let mut child = match spawned {
                Ok(child) => child,
                Err(error) => {
                    limitation(health, format!("svka-capture.exe could not start: {error}"));
                    continue;
                }
            };
            let (Some(stdout), stderr) = (child.stdout.take(), child.stderr.take()) else {
                let _ = child.kill();
                continue;
            };
            let child = Arc::new(Mutex::new(child));
            relay.children.push(Arc::clone(&child));
            let sender = sender.clone();
            let health = Arc::clone(health);
            let stopping = Arc::clone(&stopping);
            relay.threads.push(std::thread::spawn(move || {
                let stream_error = pump(interface, stdout, &sender, &health);
                finish(interface, &child, stderr, stream_error, &stopping, &health);
            }));
        }
        relay
    }

    impl Relay {
        pub fn stop(self) {
            self.stopping.store(true, Ordering::SeqCst);
            for child in &self.children {
                if let Ok(mut child) = child.lock() {
                    let _ = child.kill();
                }
            }
            for thread in self.threads {
                let _ = thread.join();
            }
        }
    }
}
