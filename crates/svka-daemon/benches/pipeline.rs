use std::time::Instant;

use serde_json::json;
use svka_daemon::state::DaemonState;
use svka_daemon::workload::{WL_BROWSE, generate};

const REPETITIONS: usize = 7;
const BATCH: usize = 1024;

fn main() {
    let events = generate(&WL_BROWSE, 0x5eed);
    let mut throughputs = Vec::with_capacity(REPETITIONS);
    let mut batch_micros: Vec<u128> = Vec::new();
    for _ in 0..REPETITIONS {
        let mut state = DaemonState::default();
        state.connected();
        let started = Instant::now();
        for chunk in events.chunks(BATCH) {
            let batch_started = Instant::now();
            state.batch(chunk);
            batch_micros.push(batch_started.elapsed().as_micros());
        }
        let seconds = started.elapsed().as_secs_f64();
        let status = state.status();
        assert_eq!(status["stream_problems"], 0, "{status}");
        let count = f64::from(u32::try_from(events.len()).unwrap_or(u32::MAX));
        throughputs.push(count / seconds);
    }
    throughputs.sort_by(f64::total_cmp);
    batch_micros.sort_unstable();
    let p99 = batch_micros[(batch_micros.len() * 99 / 100).min(batch_micros.len() - 1)];
    let median = throughputs[REPETITIONS / 2];
    println!(
        "{}",
        json!({
            "benchmark": "B-PIPE-01",
            "workload": "WL-BROWSE synthetic, 120 s",
            "events": events.len(),
            "repetitions": REPETITIONS,
            "batch_events": BATCH,
            "events_per_second_median": median.round(),
            "events_per_second_min": throughputs[0].round(),
            "events_per_second_max": throughputs[REPETITIONS - 1].round(),
            "batch_commit_p99_micros": p99,
        })
    );
}
