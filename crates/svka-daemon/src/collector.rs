use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use svka_collect_windows::EventTrace;
use svka_ipc::{
    COLLECTOR_PIPE, CollectorHealth, LimitationReport, PeerCheck, PipeListener, PipeStream, Role,
    current_user_sid, handshake, write_frame,
};
use svka_normalize::live::{self, LiveOptions};

use crate::sink::{QUEUE_FRAMES, channel};

pub struct CollectorConfig {
    pub peers: PeerCheck,
    pub client_sids: Vec<String>,
    pub duration: Option<Duration>,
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
) -> Result<(), String> {
    handshake(&mut stream, Role::Collector, Role::Daemon).map_err(|error| error.to_string())?;
    if let Ok(mut current) = health.lock() {
        current.connections = current.connections.saturating_add(1);
    }
    let (mut sink, receiver) = channel(QUEUE_FRAMES, Arc::clone(health));
    let writer = std::thread::spawn(move || {
        for message in receiver {
            if write_frame(&mut stream, &message).is_err() {
                return;
            }
        }
    });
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
