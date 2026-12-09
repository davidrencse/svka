use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use svka_ipc::{
    API_PIPE, COLLECTOR_PIPE, Message, PeerCheck, PipeListener, PipeStream, Role, connect,
    current_user_sid, handshake, read_frame, write_frame,
};

use svka_capture::{Caps, CaptureStore, Dpapi};

use crate::record::FindingJournal;
use crate::state::{Caller, DaemonState};
use crate::worker::{FrameParser, ParserWorker, WORKER_CONTAINER};
use crate::{BACKOFF_START, next_backoff};

pub const MAX_CLIENTS: usize = 8;

pub struct DaemonConfig {
    pub collector: PeerCheck,
    pub duration: Option<Duration>,
    pub journal: Option<(PathBuf, Option<u32>)>,
    pub parser: Option<PathBuf>,
    pub capture: Option<(PathBuf, Caps)>,
}

#[must_use]
pub fn parser_helper() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|path| {
        path.parent()
            .map(|directory| directory.join("svka-parsed.exe"))
    })
}

#[must_use]
pub fn api_sddl(own_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;{own_sid})(A;;GRGW;;;BA)(A;;GRGW;;;IU)")
}

fn pause(stop: &AtomicBool, total: Duration) {
    let started = Instant::now();
    while !stop.load(Ordering::SeqCst) && started.elapsed() < total {
        std::thread::sleep(Duration::from_millis(50).min(total));
    }
}

fn with_state(state: &Mutex<DaemonState>, action: impl FnOnce(&mut DaemonState)) {
    if let Ok(mut current) = state.lock() {
        action(&mut current);
    }
}

fn follow(stream: &mut PipeStream, state: &Mutex<DaemonState>) -> String {
    loop {
        match read_frame(stream) {
            Ok(Message::Batch { events }) => with_state(state, |current| current.batch(&events)),
            Ok(Message::Health(health)) => {
                with_state(state, |current| current.collector_health(health));
            }
            Ok(Message::Packets { interface, packets }) => {
                with_state(state, |current| current.packets(interface, packets));
            }
            Ok(Message::Goodbye { reason }) => return reason,
            Ok(_) => {
                return "the collector sent a message that is not part of the stream".to_owned();
            }
            Err(error) => return error.to_string(),
        }
    }
}

fn read_collector(state: &Arc<Mutex<DaemonState>>, stop: &Arc<AtomicBool>, peers: &PeerCheck) {
    let mut backoff = BACKOFF_START;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match connect(COLLECTOR_PIPE, Duration::from_secs(2), peers) {
            Ok(stream) => stream,
            Err(error) => {
                with_state(state, |current| current.connect_failed(error.to_string()));
                pause(stop, backoff);
                backoff = next_backoff(backoff);
                continue;
            }
        };
        if let Err(error) = handshake(&mut stream, Role::Daemon, Role::Collector) {
            with_state(state, |current| current.connect_failed(error.to_string()));
            pause(stop, backoff);
            backoff = next_backoff(backoff);
            continue;
        }
        backoff = BACKOFF_START;
        with_state(state, DaemonState::connected);
        let reason = follow(&mut stream, state);
        with_state(state, |current| current.disconnected(reason));
    }
}

fn respond(state: &Mutex<DaemonState>, method: &str, caller: &Caller) -> Message {
    let answer = state
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())
        .and_then(|mut current| current.command(method, caller));
    match answer {
        Ok(body) => Message::Response { ok: true, body },
        Err(reason) => Message::Response {
            ok: false,
            body: Value::String(reason),
        },
    }
}

fn client(mut stream: PipeStream, state: &Mutex<DaemonState>) {
    if handshake(&mut stream, Role::Daemon, Role::Client).is_err() {
        return;
    }
    let caller = Caller {
        administrator: stream.peer_is_administrator().unwrap_or(false),
        sid: stream.peer_sid().map(str::to_owned),
    };
    while let Ok(Message::Request { method }) = read_frame(&mut stream) {
        let reply = respond(state, &method, &caller);
        if write_frame(&mut stream, &reply).is_err() {
            return;
        }
    }
}

pub fn run(config: &DaemonConfig, stop: &Arc<AtomicBool>) -> Result<(), String> {
    let own_sid = current_user_sid().map_err(|error| error.to_string())?;
    let mut initial = DaemonState::default();
    if let Some((directory, retention)) = &config.journal {
        match FindingJournal::open(directory, *retention) {
            Ok(journal) => initial.attach_journal(journal),
            Err(reason) => initial.journal_failed(reason),
        }
    }
    if let Some((directory, caps)) = &config.capture {
        let directory = directory.clone();
        let caps = *caps;
        initial.enable_capture(Box::new(move || {
            CaptureStore::open(&directory, caps, &Dpapi::default())
                .map_err(|error| error.to_string())
        }));
    }
    if let Some(executable) = &config.parser {
        let executable = executable.to_string_lossy().into_owned();
        initial.set_parser(Box::new(move || {
            ParserWorker::start(WORKER_CONTAINER, &executable)
                .map(|worker| Box::new(worker) as Box<dyn FrameParser>)
        }));
    }
    let state = Arc::new(Mutex::new(initial));
    let reader_state = Arc::clone(&state);
    let reader_stop = Arc::clone(stop);
    let peers = config.collector.clone();
    std::thread::spawn(move || read_collector(&reader_state, &reader_stop, &peers));
    let mut listener = PipeListener::new(API_PIPE, &api_sddl(&own_sid), PeerCheck::Any)
        .map_err(|error| error.to_string())?;
    let active = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    while !stop.load(Ordering::SeqCst)
        && config
            .duration
            .is_none_or(|limit| started.elapsed() < limit)
    {
        let Some(stream) = listener
            .accept(Duration::from_secs(1))
            .map_err(|error| error.to_string())?
        else {
            continue;
        };
        if active.load(Ordering::SeqCst) >= MAX_CLIENTS {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let client_state = Arc::clone(&state);
        let client_active = Arc::clone(&active);
        std::thread::spawn(move || {
            client(stream, &client_state);
            client_active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

pub fn request(method: &str, timeout: Duration, server: &PeerCheck) -> Result<Value, String> {
    let mut stream = connect(API_PIPE, timeout, server).map_err(|error| {
        if error.code == 2 {
            "svkad is not running: its pipe does not exist".to_owned()
        } else {
            error.to_string()
        }
    })?;
    handshake(&mut stream, Role::Client, Role::Daemon).map_err(|error| error.to_string())?;
    write_frame(
        &mut stream,
        &Message::Request {
            method: method.to_owned(),
        },
    )
    .map_err(|error| error.to_string())?;
    match read_frame(&mut stream).map_err(|error| error.to_string())? {
        Message::Response { ok: true, body } => Ok(body),
        Message::Response { ok: false, body } => Err(body
            .as_str()
            .map_or_else(|| body.to_string(), str::to_owned)),
        _ => Err("svkad answered with something other than a response".to_owned()),
    }
}
