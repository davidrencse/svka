use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use svka_collect_windows::{
    ChangeKind, ConnectionAction, ConnectionEvent, DnsQueryEvent, ProcessStartEvent,
    ProcessStopEvent, RowChange, Table, TcpEndpoint, TcpState,
};
use svka_model::{
    Attribution, AttributionMethod, Direction, EventKind, EvidenceClass, FlowId, FlowKey,
    L4Protocol, NetworkEvent, NetworkFlow, ProcessIdentity, Timestamp,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowLimits {
    pub max_open: usize,
    pub max_closed: usize,
    pub max_names: usize,
    pub max_processes: usize,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            max_open: 65_536,
            max_closed: 65_536,
            max_names: 65_536,
            max_processes: 65_536,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowCounters {
    pub opened: u64,
    pub closed: u64,
    pub reused_tuples: u64,
    pub directions_from_late_trace: u64,
    pub late_disconnects: u64,
    pub disconnects_without_open: u64,
    pub evicted_open: u64,
    pub evicted_closed: u64,
    pub evicted_names: u64,
    pub evicted_processes: u64,
    pub undecodable: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowReport {
    pub open: Vec<NetworkFlow>,
    pub closed: Vec<NetworkFlow>,
    pub counters: FlowCounters,
}

struct OpenFlow {
    flow: NetworkFlow,
    pid: u32,
    touch: u64,
}

#[derive(Deserialize)]
struct TcpKey {
    local_address: IpAddr,
    local_port: u16,
    remote_address: IpAddr,
    remote_port: u16,
    pid: u32,
}

pub struct FlowTracker {
    limits: FlowLimits,
    open: BTreeMap<FlowKey, OpenFlow>,
    recency: BTreeSet<(u64, FlowKey)>,
    closed: VecDeque<NetworkFlow>,
    recently_closed: BTreeMap<FlowKey, (u32, u64)>,
    recently_closed_order: VecDeque<(FlowKey, u64)>,
    processes: BTreeMap<u32, ProcessIdentity>,
    process_order: VecDeque<u32>,
    names: BTreeMap<(u32, IpAddr), String>,
    name_order: VecDeque<(u32, IpAddr)>,
    touch: u64,
    counters: FlowCounters,
}

fn flow_key(
    local_address: IpAddr,
    local_port: u16,
    remote_address: IpAddr,
    remote_port: u16,
) -> FlowKey {
    FlowKey {
        netns_id: 0,
        protocol: L4Protocol::Tcp,
        local_address,
        local_port,
        remote_address,
        remote_port,
        socket_cookie: None,
    }
}

fn flow_id(key: &FlowKey, first_seen: &Timestamp) -> FlowId {
    let canonical = format!(
        "tcp|{}|{}|{}|{}|{}|{}|{}",
        key.netns_id,
        key.local_address,
        key.local_port,
        key.remote_address,
        key.remote_port,
        first_seen.boot_id,
        first_seen.monotonic_ns
    );
    FlowId::derive(canonical.as_bytes())
}

const fn is_connected(state: TcpState) -> bool {
    !matches!(
        state,
        TcpState::Listen | TcpState::Closed | TcpState::DeleteTcb | TcpState::Unknown
    )
}

impl FlowTracker {
    #[must_use]
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            limits,
            open: BTreeMap::new(),
            recency: BTreeSet::new(),
            closed: VecDeque::new(),
            recently_closed: BTreeMap::new(),
            recently_closed_order: VecDeque::new(),
            processes: BTreeMap::new(),
            process_order: VecDeque::new(),
            names: BTreeMap::new(),
            name_order: VecDeque::new(),
            touch: 0,
            counters: FlowCounters::default(),
        }
    }

    pub fn apply(&mut self, event: &NetworkEvent) {
        let payload = Value::Object(event.payload.clone());
        let decoded = match event.kind {
            EventKind::SocketLifecycle => serde_json::from_value::<ConnectionEvent>(payload)
                .map(|connection| self.connection(&event.time, &connection)),
            EventKind::Dns => {
                serde_json::from_value::<DnsQueryEvent>(payload).map(|query| self.dns(&query))
            }
            EventKind::ProcessExec => serde_json::from_value::<ProcessStartEvent>(payload)
                .map(|start| self.process_start(&event.time, &start)),
            EventKind::ProcessExit => {
                serde_json::from_value::<ProcessStopEvent>(payload).map(|stop| {
                    self.process_stop(&stop);
                })
            }
            EventKind::Socket => serde_json::from_value::<RowChange>(payload)
                .map(|change| self.socket_row(&event.time, &change)),
            _ => Ok(()),
        };
        if decoded.is_err() {
            self.counters.undecodable = self.counters.undecodable.saturating_add(1);
        }
    }

    #[must_use]
    pub fn report(&self) -> FlowReport {
        FlowReport {
            open: self.open.values().map(|open| open.flow.clone()).collect(),
            closed: self.closed.iter().cloned().collect(),
            counters: self.counters.clone(),
        }
    }

    fn connection(&mut self, time: &Timestamp, connection: &ConnectionEvent) {
        let key = flow_key(
            connection.local_address,
            connection.local_port,
            connection.remote_address,
            connection.remote_port,
        );
        match connection.action {
            ConnectionAction::Connect | ConnectionAction::Accept => {
                let direction = if connection.action == ConnectionAction::Connect {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                };
                if self.upgrade(&key, connection.pid, direction) {
                    return;
                }
                if self.open.contains_key(&key) {
                    self.counters.reused_tuples = self.counters.reused_tuples.saturating_add(1);
                    self.close(&key, time);
                }
                self.open_flow(key, time, direction, connection.pid);
            }
            ConnectionAction::Disconnect => {
                if self.open.contains_key(&key) {
                    self.close(&key, time);
                } else if self
                    .recently_closed
                    .get(&key)
                    .is_some_and(|(pid, _)| *pid == connection.pid)
                {
                    self.recently_closed.remove(&key);
                    self.counters.late_disconnects =
                        self.counters.late_disconnects.saturating_add(1);
                } else {
                    self.counters.disconnects_without_open =
                        self.counters.disconnects_without_open.saturating_add(1);
                    self.open_flow(key, time, Direction::Unknown, connection.pid);
                    self.close(&key, time);
                }
            }
        }
    }

    fn upgrade(&mut self, key: &FlowKey, pid: u32, direction: Direction) -> bool {
        let Some(open) = self.open.get_mut(key) else {
            return false;
        };
        if open.flow.direction != Direction::Unknown || open.pid != pid {
            return false;
        }
        open.flow.direction = direction;
        self.counters.directions_from_late_trace =
            self.counters.directions_from_late_trace.saturating_add(1);
        true
    }

    fn socket_row(&mut self, time: &Timestamp, change: &RowChange) {
        if change.table != Table::Tcp {
            return;
        }
        match change.change {
            ChangeKind::Present | ChangeKind::Added | ChangeKind::Changed => {
                let Some(row) = change
                    .row
                    .clone()
                    .and_then(|row| serde_json::from_value::<TcpEndpoint>(row).ok())
                else {
                    self.counters.undecodable = self.counters.undecodable.saturating_add(1);
                    return;
                };
                if row.remote_address.is_unspecified() {
                    return;
                }
                let key = flow_key(
                    row.local_address,
                    row.local_port,
                    row.remote_address,
                    row.remote_port,
                );
                if !is_connected(row.state) {
                    if self.open.contains_key(&key) {
                        self.close(&key, time);
                    }
                    return;
                }
                if self.open.contains_key(&key) {
                    self.seen(&key, time);
                } else {
                    self.open_flow(key, time, Direction::Unknown, row.pid);
                }
            }
            ChangeKind::Removed => {
                let Ok(row) = serde_json::from_value::<TcpKey>(change.key.clone()) else {
                    self.counters.undecodable = self.counters.undecodable.saturating_add(1);
                    return;
                };
                let key = flow_key(
                    row.local_address,
                    row.local_port,
                    row.remote_address,
                    row.remote_port,
                );
                if self.open.get(&key).is_some_and(|open| open.pid == row.pid) {
                    self.close(&key, time);
                }
            }
        }
    }

    fn dns(&mut self, query: &DnsQueryEvent) {
        if query.status != 0 || query.name.is_empty() {
            return;
        }
        for result in &query.results {
            let Ok(address) = result.trim().parse::<IpAddr>() else {
                continue;
            };
            let slot = (query.pid, address);
            if self.names.insert(slot, query.name.clone()).is_none() {
                self.name_order.push_back(slot);
            }
            while self.names.len() > self.limits.max_names {
                let Some(oldest) = self.name_order.pop_front() else {
                    break;
                };
                if self.names.remove(&oldest).is_some() {
                    self.counters.evicted_names = self.counters.evicted_names.saturating_add(1);
                }
            }
        }
    }

    fn process_start(&mut self, time: &Timestamp, start: &ProcessStartEvent) {
        let identity = ProcessIdentity {
            boot_id: time.boot_id,
            pid: start.pid,
            start_time_ticks: start.creation_100ns,
        };
        if self.processes.insert(start.pid, identity).is_none() {
            self.process_order.push_back(start.pid);
        }
        while self.processes.len() > self.limits.max_processes {
            let Some(oldest) = self.process_order.pop_front() else {
                break;
            };
            if self.processes.remove(&oldest).is_some() {
                self.counters.evicted_processes = self.counters.evicted_processes.saturating_add(1);
            }
        }
    }

    fn process_stop(&mut self, stop: &ProcessStopEvent) {
        if self
            .processes
            .get(&stop.pid)
            .is_some_and(|identity| identity.start_time_ticks == stop.creation_100ns)
        {
            self.processes.remove(&stop.pid);
            self.process_order.retain(|pid| *pid != stop.pid);
        }
    }

    fn attribution(&self, pid: u32) -> Attribution {
        match self.processes.get(&pid) {
            Some(identity) => Attribution {
                candidates: vec![*identity],
                method: AttributionMethod::PlatformApi,
                evidence_class: EvidenceClass::Observed,
                unknown_reason: None,
            },
            None => Attribution {
                candidates: Vec::new(),
                method: AttributionMethod::PlatformApi,
                evidence_class: EvidenceClass::Observed,
                unknown_reason: Some(format!(
                    "process {pid} started before the event stream, so its start time is unknown"
                )),
            },
        }
    }

    fn open_flow(&mut self, key: FlowKey, time: &Timestamp, direction: Direction, pid: u32) {
        while self.open.len() >= self.limits.max_open {
            let Some((_, oldest)) = self.recency.pop_first() else {
                break;
            };
            if let Some(evicted) = self.open.remove(&oldest) {
                self.counters.evicted_open = self.counters.evicted_open.saturating_add(1);
                self.retain_closed(evicted.flow);
            }
        }
        self.touch = self.touch.saturating_add(1);
        self.recently_closed.remove(&key);
        let flow = NetworkFlow {
            flow_id: flow_id(&key, time),
            key,
            direction,
            is_connection: Some(true),
            first_seen: *time,
            last_seen: *time,
            closed_at: None,
            bytes_sent: None,
            bytes_received: None,
            egress_ifindex: None,
            attribution: self.attribution(pid),
            server_name: self.names.get(&(pid, key.remote_address)).cloned(),
            decrypt_later_risk: None,
            content_status: None,
            protection_layers: Vec::new(),
        };
        self.recency.insert((self.touch, key));
        self.open.insert(
            key,
            OpenFlow {
                flow,
                pid,
                touch: self.touch,
            },
        );
        self.counters.opened = self.counters.opened.saturating_add(1);
    }

    fn seen(&mut self, key: &FlowKey, time: &Timestamp) {
        self.touch = self.touch.saturating_add(1);
        let touch = self.touch;
        if let Some(open) = self.open.get_mut(key) {
            self.recency.remove(&(open.touch, *key));
            open.touch = touch;
            open.flow.last_seen = *time;
            self.recency.insert((touch, *key));
        }
    }

    fn close(&mut self, key: &FlowKey, time: &Timestamp) {
        if let Some(mut open) = self.open.remove(key) {
            self.recency.remove(&(open.touch, *key));
            open.flow.last_seen = *time;
            open.flow.closed_at = Some(*time);
            self.counters.closed = self.counters.closed.saturating_add(1);
            let generation = self.touch;
            self.recently_closed.insert(*key, (open.pid, generation));
            self.recently_closed_order.push_back((*key, generation));
            while self.recently_closed_order.len() > self.limits.max_closed {
                let Some((oldest, stamp)) = self.recently_closed_order.pop_front() else {
                    break;
                };
                if self
                    .recently_closed
                    .get(&oldest)
                    .is_some_and(|(_, current)| *current == stamp)
                {
                    self.recently_closed.remove(&oldest);
                }
            }
            self.retain_closed(open.flow);
        }
    }

    fn retain_closed(&mut self, flow: NetworkFlow) {
        self.closed.push_back(flow);
        while self.closed.len() > self.limits.max_closed {
            self.closed.pop_front();
            self.counters.evicted_closed = self.counters.evicted_closed.saturating_add(1);
        }
    }
}

#[must_use]
pub fn reconstruct(events: &[NetworkEvent], limits: FlowLimits) -> FlowReport {
    let mut tracker = FlowTracker::new(limits);
    for event in events {
        tracker.apply(event);
    }
    tracker.report()
}
