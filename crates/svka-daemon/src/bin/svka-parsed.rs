use std::io::{BufWriter, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use serde_json::json;
use svka_capture::stream::StreamReader;
use svka_parse::LinkType;

fn serve() -> ExitCode {
    let mut input = StreamReader::new(std::io::stdin().lock());
    let mut output = BufWriter::new(std::io::stdout().lock());
    let mut frames = 0u64;
    loop {
        let packet = match input.next_packet() {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(error) => {
                let _ = writeln!(output, "{}", json!({"stream_error": error.to_string()}));
                let _ = output.flush();
                return ExitCode::from(65);
            }
        };
        frames += 1;
        let line = match LinkType::from_code(packet.link_type).parse(&packet.data) {
            Ok(frame) => json!({"timestamp_ns": packet.timestamp_ns, "frame": frame}),
            Err(error) => {
                json!({"timestamp_ns": packet.timestamp_ns, "error": format!("{error:?}")})
            }
        };
        if writeln!(output, "{line}").is_err() {
            return ExitCode::from(74);
        }
    }
    let _ = writeln!(output, "{}", json!({"done": frames}));
    let _ = output.flush();
    ExitCode::SUCCESS
}

fn outcome<T>(result: std::io::Result<T>) -> String {
    match result {
        Ok(_) => "allowed".to_owned(),
        Err(error) => format!("denied {}", error.raw_os_error().unwrap_or(0)),
    }
}

fn probe(arguments: &[String]) -> ExitCode {
    let (Some(read), Some(write), Some(port)) =
        (arguments.first(), arguments.get(1), arguments.get(2))
    else {
        eprintln!("probe needs FILE DIRECTORY PORT");
        return ExitCode::from(64);
    };
    let Ok(port) = port.parse::<u16>() else {
        eprintln!("probe needs a port number");
        return ExitCode::from(64);
    };
    let read_result = outcome(std::fs::read(read));
    let write_result = outcome(std::fs::write(
        std::path::Path::new(write).join("svka-parsed-probe.txt"),
        b"probe",
    ));
    let connect_result = outcome(TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(3),
    ));
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
    let profile_result = outcome(std::fs::read_dir(&user_profile));
    println!(
        "{{\"read\":\"{read_result}\",\"write\":\"{write_result}\",\"connect\":\"{connect_result}\",\"user_profile\":\"{profile_result}\"}}"
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("serve") => serve(),
        Some("probe") => probe(&arguments[1..]),
        _ => {
            eprintln!("usage: svka-parsed serve | probe FILE DIRECTORY PORT");
            ExitCode::from(64)
        }
    }
}
