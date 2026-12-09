use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::thread::JoinHandle;

use serde_json::Value;
use svka_capture::stream::{StreamPacket, write_header, write_packet};
use svka_parse::Frame;

use crate::ffi_sandbox::{Sandboxed, spawn_sandboxed};

pub const WORKER_CONTAINER: &str = "svka-parsed";
pub const QUEUE: usize = 4_096;
pub const MAX_LINE: u64 = 4 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerLine {
    Frame {
        timestamp_ns: u64,
        frame: Box<Frame>,
    },
    Unparsed {
        timestamp_ns: u64,
        error: String,
    },
    Done(u64),
    Failed(String),
}

pub struct ParserWorker {
    child: Sandboxed,
    sender: Option<SyncSender<StreamPacket>>,
    writer: Option<JoinHandle<()>>,
    reader: Option<JoinHandle<()>>,
    results: Receiver<WorkerLine>,
    pub dropped: u64,
}

#[must_use]
pub fn decode(line: &str) -> WorkerLine {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return WorkerLine::Failed("the parser worker wrote a line that is not JSON".to_owned());
    };
    if let Some(done) = value.get("done").and_then(Value::as_u64) {
        return WorkerLine::Done(done);
    }
    if let Some(error) = value.get("stream_error").and_then(Value::as_str) {
        return WorkerLine::Failed(error.to_owned());
    }
    let timestamp_ns = value
        .get("timestamp_ns")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if let Some(frame) = value.get("frame") {
        return match serde_json::from_value::<Frame>(frame.clone()) {
            Ok(frame) => WorkerLine::Frame {
                timestamp_ns,
                frame: Box::new(frame),
            },
            Err(error) => WorkerLine::Failed(format!(
                "the parser worker returned an unreadable frame: {error}"
            )),
        };
    }
    WorkerLine::Unparsed {
        timestamp_ns,
        error: value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
    }
}

fn read_lines(stdout: impl Read, results: &SyncSender<WorkerLine>) {
    let mut reader = BufReader::new(stdout);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let read = (&mut reader)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buffer);
        let line = match read {
            Ok(0) => return,
            Ok(_) if buffer.len() > usize::try_from(MAX_LINE).unwrap_or(usize::MAX) => {
                WorkerLine::Failed("the parser worker wrote a line over 4 MiB".to_owned())
            }
            Ok(_) => decode(String::from_utf8_lossy(&buffer).trim_end()),
            Err(error) => WorkerLine::Failed(error.to_string()),
        };
        let stop = matches!(line, WorkerLine::Failed(_) | WorkerLine::Done(_));
        if results.send(line).is_err() || stop {
            return;
        }
    }
}

impl ParserWorker {
    pub fn start(container: &str, executable: &str) -> Result<Self, String> {
        let mut child = spawn_sandboxed(container, executable, &["serve"])
            .map_err(|error| error.to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or("the parser worker has no input pipe")?;
        let stdout = child
            .stdout
            .try_clone()
            .map_err(|error| error.to_string())?;
        let (sender, packets) = sync_channel::<StreamPacket>(QUEUE);
        let (results_sender, results) = sync_channel::<WorkerLine>(QUEUE);
        let writer = std::thread::spawn(move || {
            let mut output = std::io::BufWriter::new(&mut stdin);
            if write_header(&mut output).is_err() {
                return;
            }
            while let Ok(packet) = packets.recv() {
                if write_packet(&mut output, &packet).is_err() {
                    return;
                }
                if packets.try_recv().is_err() && output.flush().is_err() {
                    return;
                }
            }
            let _ = output.flush();
        });
        let reader = std::thread::spawn(move || read_lines(stdout, &results_sender));
        Ok(Self {
            child,
            sender: Some(sender),
            writer: Some(writer),
            reader: Some(reader),
            results,
            dropped: 0,
        })
    }

    pub fn try_send(&mut self, packet: StreamPacket) -> bool {
        let Some(sender) = &self.sender else {
            self.dropped += 1;
            return false;
        };
        match sender.try_send(packet) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped += 1;
                false
            }
        }
    }

    pub fn poll(&mut self) -> Vec<WorkerLine> {
        let mut out = Vec::new();
        loop {
            match self.results.try_recv() {
                Ok(line) => out.push(line),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return out,
            }
        }
    }

    pub fn finish(mut self) -> (Vec<WorkerLine>, Result<u32, String>) {
        self.sender = None;
        let mut out = Vec::new();
        while let Ok(line) = self.results.recv() {
            out.push(line);
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let code = self.child.wait().map_err(|error| error.to_string());
        (out, code)
    }
}
