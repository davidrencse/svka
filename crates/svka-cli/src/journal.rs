use std::path::Path;
use std::process::ExitCode;

use svka_journal::{JournalError, purge, verify};

pub fn command(arguments: &[String], json: bool) -> ExitCode {
    let (Some(action), Some(directory)) = (arguments.first(), arguments.get(1)) else {
        eprintln!("journal needs verify DIR or purge DIR");
        return ExitCode::from(64);
    };
    let directory = Path::new(directory);
    match action.as_str() {
        "verify" => match verify(directory) {
            Ok(verification) => {
                if json {
                    return crate::emit_json(&verification);
                }
                println!(
                    "journal intact: {} entries in {} segments, last sequence {}",
                    verification.entries,
                    verification.segments,
                    verification
                        .last_sequence
                        .map_or_else(|| "none".to_owned(), |sequence| sequence.to_string())
                );
                ExitCode::SUCCESS
            }
            Err(error @ JournalError::Corrupt { .. }) => {
                eprintln!("{error}");
                ExitCode::from(65)
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(74)
            }
        },
        "purge" => match purge(directory) {
            Ok(removed) => {
                println!("removed {removed} journal files including the name hashing secret");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(74)
            }
        },
        other => {
            eprintln!("unknown journal action {other}; use verify or purge");
            ExitCode::from(64)
        }
    }
}
