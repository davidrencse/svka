use std::time::Instant;

use serde_json::json;
use svka_daemon::state::DaemonState;
use svka_daemon::workload::{WL_BROWSE, generate};

const REPETITIONS: usize = 7;
const BATCH: usize = 1024;

fn calibration(events: &[svka_model::NetworkEvent]) -> f64 {
    let started = Instant::now();
    let mut total = 0usize;
    for event in events {
        let bytes = serde_json::to_vec(event).expect("serialize");
        let back: svka_model::NetworkEvent = serde_json::from_slice(&bytes).expect("parse");
        total += usize::from(back.sequence > 0);
    }
    let count = f64::from(u32::try_from(total).unwrap_or(u32::MAX));
    count / started.elapsed().as_secs_f64()
}

fn main() {
    let events = generate(&WL_BROWSE, 0x5eed);
    let mut throughputs = Vec::with_capacity(REPETITIONS);
    let mut calibrations = Vec::with_capacity(REPETITIONS);
    let mut batch_micros: Vec<u128> = Vec::new();
    for _ in 0..REPETITIONS {
        calibrations.push(calibration(&events));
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
    calibrations.sort_by(f64::total_cmp);
    let calibration_median = calibrations[REPETITIONS / 2];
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
            "calibration_round_trips_per_second_median": calibration_median.round(),
            "relative_throughput": (median / calibration_median * 1000.0).round() / 1000.0,
        })
    );
}
