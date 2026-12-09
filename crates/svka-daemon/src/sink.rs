use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use svka_ipc::{Batcher, CollectorHealth, Message};
use svka_model::NetworkEvent;
use svka_normalize::live::EventSink;

pub const QUEUE_FRAMES: usize = 64;
pub const HEALTH_EVERY: Duration = Duration::from_secs(5);

pub struct ChannelSink {
    batcher: Batcher,
    sender: SyncSender<Message>,
    health: Arc<Mutex<CollectorHealth>>,
    last_health: Option<Instant>,
    overflowed: bool,
}

#[must_use]
pub fn channel(
    capacity: usize,
    health: Arc<Mutex<CollectorHealth>>,
) -> (ChannelSink, Receiver<Message>) {
    let (sender, receiver) = sync_channel(capacity);
    (
        ChannelSink {
            batcher: Batcher::default(),
            sender,
            health,
            last_health: None,
            overflowed: false,
        },
        receiver,
    )
}

impl ChannelSink {
    fn send(&mut self, message: Message) -> Result<(), String> {
        let events = match &message {
            Message::Batch { events } => u64::try_from(events.len()).unwrap_or(u64::MAX),
            _ => 0,
        };
        match self.sender.try_send(message) {
            Ok(()) => {
                if let Ok(mut health) = self.health.lock() {
                    health.events_sent = health.events_sent.saturating_add(events);
                }
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                if let Ok(mut health) = self.health.lock() {
                    health.events_dropped = health.events_dropped.saturating_add(events);
                }
                self.overflowed = true;
                Err("the daemon fell behind and the collector queue is full; the connection restarts with a fresh baseline".to_owned())
            }
            Err(TrySendError::Disconnected(_)) => Err("the daemon connection closed".to_owned()),
        }
    }

    pub fn goodbye(&mut self, reason: String) {
        let _ = self.sender.send(Message::Goodbye { reason });
    }

    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    fn health_due(&mut self) -> Result<(), String> {
        if self
            .last_health
            .is_some_and(|last| last.elapsed() < HEALTH_EVERY)
        {
            return Ok(());
        }
        self.last_health = Some(Instant::now());
        let snapshot = self
            .health
            .lock()
            .map_err(|_| "collector health lock poisoned".to_owned())?
            .clone();
        match self.sender.try_send(Message::Health(snapshot)) {
            Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
            Err(TrySendError::Disconnected(_)) => Err("the daemon connection closed".to_owned()),
        }
    }
}

impl EventSink for ChannelSink {
    fn emit(&mut self, event: &NetworkEvent) -> Result<(), String> {
        let oversized = self.batcher.oversized;
        let ready = self.batcher.push(event.clone());
        if self.batcher.oversized > oversized
            && let Ok(mut health) = self.health.lock()
        {
            health.events_dropped = health.events_dropped.saturating_add(1);
        }
        if let Some(batch) = ready {
            self.send(batch)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if let Some(batch) = self.batcher.take() {
            self.send(batch)?;
        }
        self.health_due()
    }
}
