use std::process::ExitCode;

const USAGE: &str = "usage: svka-capture devices | capture DEVICE [--seconds N] [--snap BYTES]";
const LIMITATION: u8 = 69;

#[cfg(windows)]
fn devices() -> ExitCode {
    let library = match svka_capture::Wpcap::load() {
        Ok(library) => library,
        Err(reason) => {
            eprintln!("{reason}");
            return ExitCode::from(LIMITATION);
        }
    };
    match library.devices() {
        Ok(devices) => {
            let body = serde_json::json!({"version": library.version(), "devices": devices});
            println!("{body}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::from(LIMITATION)
        }
    }
}

#[cfg(windows)]
fn capture(device: &str, seconds: Option<u64>, snap: u32) -> ExitCode {
    use std::io::Write;
    let library = match svka_capture::Wpcap::load() {
        Ok(library) => library,
        Err(reason) => {
            eprintln!("{reason}");
            return ExitCode::from(LIMITATION);
        }
    };
    let mut session = match library.open(device, snap, 250) {
        Ok(session) => session,
        Err(reason) => {
            eprintln!("{reason}");
            return ExitCode::from(LIMITATION);
        }
    };
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    if svka_capture::stream::write_header(&mut output).is_err() {
        return ExitCode::from(74);
    }
    let started = std::time::Instant::now();
    while seconds.is_none_or(|limit| started.elapsed().as_secs() < limit) {
        match session.next_packet() {
            Ok(Some(packet)) => {
                if svka_capture::stream::write_packet(&mut output, &packet).is_err() {
                    return ExitCode::from(74);
                }
            }
            Ok(None) => {
                if svka_capture::stream::write_packet(
                    &mut output,
                    &svka_capture::stream::heartbeat(),
                )
                .is_err()
                    || output.flush().is_err()
                {
                    return ExitCode::from(74);
                }
            }
            Err(reason) => {
                eprintln!("{reason}");
                return ExitCode::from(74);
            }
        }
    }
    if output.flush().is_err() {
        return ExitCode::from(74);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut seconds = None;
    let mut snap = 65_535u32;
    let mut positional = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--seconds" | "--snap" => {
                let Some(value) = arguments
                    .get(index + 1)
                    .and_then(|text| text.parse::<u64>().ok())
                else {
                    eprintln!("{} needs a whole number\n{USAGE}", arguments[index]);
                    return ExitCode::from(64);
                };
                if arguments[index] == "--seconds" {
                    seconds = Some(value);
                } else {
                    snap = u32::try_from(value.clamp(64, 262_144)).unwrap_or(65_535);
                }
                index += 2;
            }
            other => {
                positional.push(other.to_owned());
                index += 1;
            }
        }
    }
    #[cfg(windows)]
    {
        match positional.first().map(String::as_str) {
            Some("devices") => devices(),
            Some("capture") => positional.get(1).map_or_else(
                || {
                    eprintln!(
                        "capture needs a device name
{USAGE}"
                    );
                    ExitCode::from(64)
                },
                |device| capture(device, seconds, snap),
            ),
            _ => {
                eprintln!("{USAGE}");
                ExitCode::from(64)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (positional, seconds, snap);
        eprintln!("svka-capture uses Npcap and runs on Windows only");
        ExitCode::from(LIMITATION)
    }
}
