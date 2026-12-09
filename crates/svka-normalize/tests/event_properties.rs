use serde_json::{Value, json};
use svka_collect_windows::{Table, baseline, diff, index_rows};
use svka_model::{NetworkEvent, SchemaVersion};
use svka_normalize::events::{Sequencer, fold, timestamp};

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }
}

fn table_rows(generator: &mut Generator, table: Table) -> Vec<Value> {
    let count = generator.below(9);
    (0..count)
        .map(|_| match table {
            Table::Routes => json!({
                "family": "ipv4",
                "luid": generator.below(3),
                "destination": format!("10.0.{}.0", generator.below(4)),
                "prefix_length": 24,
                "next_hop": "0.0.0.0",
                "metric": generator.below(3),
            }),
            _ => json!({
                "family": "ipv4",
                "local_address": "0.0.0.0",
                "local_port": generator.below(4),
                "pid": generator.below(2),
                "state": generator.below(3),
            }),
        })
        .collect()
}

#[test]
fn any_history_of_tables_folds_back_to_its_last_state() {
    let mut generator = Generator(0x5eed);
    for case in 0..1000u64 {
        let tables = [Table::Routes, Table::Tcp];
        let mut sequencer = Sequencer::new(SchemaVersion::new(0, 1, 0));
        let mut events: Vec<NetworkEvent> = Vec::new();
        let mut last = Vec::new();
        let mut clock = 0u64;
        for table in tables {
            let mut current = table_rows(&mut generator, table);
            for change in baseline(table, &current) {
                events.push(sequencer.change(timestamp("boot", clock, 0), &change));
            }
            for _ in 0..generator.below(6) {
                clock += generator.below(5);
                let next = table_rows(&mut generator, table);
                for change in diff(table, &current, &next) {
                    events.push(sequencer.change(timestamp("boot", clock, 0), &change));
                }
                current = next;
            }
            last.push((table, current));
        }
        let lines: Vec<String> = events
            .iter()
            .map(|event| serde_json::to_string(event).expect("serializes"))
            .collect();
        let replayed: Vec<NetworkEvent> = lines
            .iter()
            .map(|line| serde_json::from_str(line).expect("parses"))
            .collect();
        let folded = fold(&replayed);
        assert!(
            folded.problems.is_empty(),
            "case {case}: {:?}",
            folded.problems
        );
        for (table, rows) in last {
            let expected: Vec<Value> = index_rows(table, &rows).into_values().collect();
            assert_eq!(folded.state.rows(table), expected, "case {case} {table:?}");
        }
    }
}
