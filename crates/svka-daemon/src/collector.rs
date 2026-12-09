use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use svka_collect_windows::{Adapter, EventTrace, Table};
use svka_ipc::{
    COLLECTOR_PIPE, CollectorHealth, LimitationReport, Message, PeerCheck, PipeListener,
    PipeStream, Role, current_user_sid, handshake, write_frame,
};
use svka_normalize::live::{self, LiveOptions};

use crate::relay::{self, PACKET_QUEUE};
use crate::sink::{QUEUE_FRAMES, channel};

pub struct CollectorConfig {
    pub peers: PeerCheck,
    pub client_sids: Vec<String>,
    pub duration: Option<Duration>,
    pub capture: Option<PathBuf>,
}

fn adapters() -> Vec<Adapter> {
    svka_collect_windows::read_table(Table::Adapters)
        .map(|(rows, _)| {
            rows.into_iter()
                .filter_map(|row| serde_json::from_value(row).ok())
                .collect()
        })
        .unwrap_or_default()
}

#[must_use]
pub fn capture_helper() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|path| {
        path.parent()
            .map(|directory| directory.join("svka-capture.exe"))
    })
}

#[must_use]
pub fn pipe_sddl(own_sid: &str, client_sids: &[String]) -> String {
    let mut sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{own_sid})");
    for sid in client_sids {
        let _ = write!(sddl, "(A;;GRGW;;;{sid})");
    }
    sddl
}

fn serve(
    mut stream: PipeStream,
    health: &Arc<Mutex<CollectorHealth>>,
    stop: &Arc<AtomicBool>,
    watcher: Option<&svka_collect_windows::ChangeWatcher>,
    trace: Option<&EventTrace>,
    duration: Option<Duration>,
    capture: Option<&Path>,
) -> Result<(), String> {
    handshake(&mut stream, Role::Collector, Role::Daemon).map_err(|error| error.to_string())?;
    if let Ok(mut current) = health.lock() {
        current.connections = current.connections.saturating_add(1);
    }
    let (mut sink, receiver) = channel(QUEUE_FRAMES, Arc::clone(health));
    let (packet_sender, packets) = sync_channel::<Message>(PACKET_QUEUE);
    let writer = std::thread::spawn(move || {
        loop {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(message) => {
                    if write_frame(&mut stream, &message).is_err() {
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            while let Ok(message) = packets.try_recv() {
                if write_frame(&mut stream, &message).is_err() {
                    return;
                }
            }
        }
    });
    let relay = capture.map(|helper| {
        let adapters = adapters();
        relay::start(helper, &adapters, &packet_sender, health)
    });
    drop(packet_sender);
    let options = LiveOptions {
        stop: Arc::clone(stop),
        duration,
        ..LiveOptions::default()
    };
    let outcome = live::run(&options, watcher, trace, &mut sink);
    let reason = match &outcome {
        Ok(()) => "collector stopping".to_owned(),
        Err(reason) => reason.clone(),
    };
    if let Some(relay) = relay {
        relay.stop();
    }
    sink.goodbye(reason);
    drop(sink);
    let _ = writer.join();
    outcome
}

pub fn run(config: &CollectorConfig, stop: &Arc<AtomicBool>) -> Result<(), String> {
    let own_sid = current_user_sid().map_err(|error| error.to_string())?;
    let (watcher, trace, limitations) = live::sources();
    let health = Arc::new(Mutex::new(CollectorHealth {
        account: own_sid.clone(),
        limitations: limitations
            .iter()
            .map(|limitation| LimitationReport {
                source: limitation.source.to_owned(),
                reason: limitation.reason.clone(),
            })
            .collect(),
        ..CollectorHealth::default()
    }));
    let sddl = pipe_sddl(&own_sid, &config.client_sids);
    let mut listener = PipeListener::new(COLLECTOR_PIPE, &sddl, config.peers.clone())
        .map_err(|error| error.to_string())?;
    let started = Instant::now();
    while !stop.load(Ordering::SeqCst)
        && config
            .duration
            .is_none_or(|limit| started.elapsed() < limit)
    {
        match listener.accept(Duration::from_secs(1)) {
            Ok(Some(stream)) => {
                if let Err(reason) = serve(
                    stream,
                    &health,
                    stop,
                    watcher.as_ref(),
                    trace.as_ref(),
                    config
                        .duration
                        .map(|limit| limit.saturating_sub(started.elapsed())),
                    config.capture.as_deref(),
                ) {
                    eprintln!("collector connection ended: {reason}");
                }
            }
            Ok(None) => {
                if let Some(trace) = trace.as_ref() {
                    let discarded = u64::try_from(trace.drain().len()).unwrap_or(u64::MAX);
                    if let Ok(mut current) = health.lock() {
                        current.trace_events_discarded_while_disconnected = current
                            .trace_events_discarded_while_disconnected
                            .saturating_add(discarded);
                    }
                }
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}
