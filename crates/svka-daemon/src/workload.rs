use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Value, json};
use svka_collect_windows::{
    ConnectionAction, ConnectionEvent, DnsQueryEvent, Family, ProcessStartEvent, Table, TraceEvent,
    baseline, diff,
};
use svka_model::{NetworkEvent, SchemaVersion};
use svka_normalize::events::{Sequencer, timestamp};

pub struct Workload {
    pub concurrent: usize,
    pub new_per_second: usize,
    pub dns_per_second: usize,
    pub seconds: usize,
}

pub const WL_BROWSE: Workload = Workload {
    concurrent: 300,
    new_per_second: 30,
    dns_per_second: 20,
    seconds: 120,
};

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit.max(1)
    }
}

#[derive(Clone)]
struct Connection {
    pid: u32,
    local_port: u16,
    remote: Ipv4Addr,
}

impl Connection {
    fn row(&self) -> Value {
        json!({
            "family": "ipv4",
            "local_address": "10.0.0.5",
            "local_port": self.local_port,
            "remote_address": self.remote.to_string(),
            "remote_port": 443,
            "state": "established",
            "pid": self.pid
        })
    }

    fn trace(&self, action: ConnectionAction) -> TraceEvent {
        TraceEvent::Connection(ConnectionEvent {
            action,
            pid: self.pid,
            family: Family::Ipv4,
            local_address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            local_port: self.local_port,
            remote_address: IpAddr::V4(self.remote),
            remote_port: 443,
            observed_100ns: 0,
        })
    }
}

struct Generator {
    random: Random,
    sequencer: Sequencer,
    events: Vec<NetworkEvent>,
    clock_ms: u64,
    next_port: u16,
}

impl Generator {
    fn connection(&mut self) -> Connection {
        self.next_port = if self.next_port >= 65_000 {
            20_000
        } else {
            self.next_port + 1
        };
        let host = self.random.below(4000);
        Connection {
            pid: 1000 + u32::try_from(self.random.below(40)).unwrap_or(0),
            local_port: self.next_port,
            remote: Ipv4Addr::new(
                198,
                51,
                u8::try_from(host / 250).unwrap_or(0),
                u8::try_from(host % 250).unwrap_or(0),
            ),
        }
    }

    fn trace(&mut self, event: &TraceEvent) {
        let time = timestamp("bench", self.clock_ms, 0);
        self.events.push(self.sequencer.trace(time, event));
    }

    fn table(&mut self, before: &[Value], after: &[Value]) {
        let time = timestamp("bench", self.clock_ms, 0);
        for change in diff(Table::Tcp, before, after) {
            self.events.push(self.sequencer.change(time, &change));
        }
    }
}

#[must_use]
pub fn generate(workload: &Workload, seed: u64) -> Vec<NetworkEvent> {
    let mut generator = Generator {
        random: Random(seed | 1),
        sequencer: Sequencer::new(SchemaVersion::new(0, 1, 0)),
        events: Vec::new(),
        clock_ms: 1,
        next_port: 20_000,
    };
    for pid in 1000..1040u32 {
        generator.trace(&TraceEvent::ProcessStart(ProcessStartEvent {
            pid,
            creation_100ns: u64::from(pid) * 10,
            parent_pid: 4,
            session_id: 1,
            image_name: format!("app{pid}.exe"),
            observed_100ns: 0,
        }));
    }
    let mut live: Vec<Connection> = (0..workload.concurrent)
        .map(|_| generator.connection())
        .collect();
    let rows: Vec<Value> = live.iter().map(Connection::row).collect();
    let time = timestamp("bench", generator.clock_ms, 0);
    for change in baseline(Table::Tcp, &rows) {
        generator
            .events
            .push(generator.sequencer.change(time, &change));
    }
    for _ in 0..workload.seconds {
        generator.clock_ms += 1000;
        let before: Vec<Value> = live.iter().map(Connection::row).collect();
        for _ in 0..workload.dns_per_second {
            let target = live
                [usize::try_from(generator.random.below(live.len() as u64)).unwrap_or(0)]
            .clone();
            generator.trace(&TraceEvent::DnsQuery(DnsQueryEvent {
                pid: target.pid,
                name: format!("host{}.example.test", target.remote.octets()[3]),
                query_type: 1,
                options: 0,
                status: 0,
                results: vec![target.remote.to_string()],
                observed_100ns: 0,
            }));
        }
        for _ in 0..workload.new_per_second {
            let index = usize::try_from(generator.random.below(live.len() as u64)).unwrap_or(0);
            let ended = live.swap_remove(index);
            generator.trace(&ended.trace(ConnectionAction::Disconnect));
            let started = generator.connection();
            generator.trace(&started.trace(ConnectionAction::Connect));
            live.push(started);
        }
        let after: Vec<Value> = live.iter().map(Connection::row).collect();
        generator.table(&before, &after);
    }
    generator.events
}
