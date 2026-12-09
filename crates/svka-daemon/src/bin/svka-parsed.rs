use std::io::{BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use svka_parse::{Network, parse_ethernet};

const MAX_FRAME: usize = 262_144;

fn kind(network: &Network) -> &'static str {
    match network {
        Network::Arp(_) => "arp",
        Network::Ipv4 { .. } => "ipv4",
        Network::Ipv6 { .. } => "ipv6",
        Network::Other { .. } => "other",
    }
}

fn serve() -> ExitCode {
    let mut input = std::io::stdin().lock();
    let mut output = BufWriter::new(std::io::stdout().lock());
    let mut frames = 0u64;
    let mut buffer = vec![0u8; MAX_FRAME];
    loop {
        let mut length = [0u8; 4];
        if input.read_exact(&mut length).is_err() {
            break;
        }
        let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
        if length == 0 {
            break;
        }
        if length > MAX_FRAME {
            let _ = writeln!(output, "error frame of {length} bytes is too large");
            return ExitCode::from(65);
        }
        if input.read_exact(&mut buffer[..length]).is_err() {
            break;
        }
        frames += 1;
        let line = match parse_ethernet(&buffer[..length]) {
            Ok(frame) => format!("ok {}", kind(&frame.network)),
            Err(error) => format!("err {error:?}"),
        };
        if writeln!(output, "{line}").is_err() {
            return ExitCode::from(74);
        }
    }
    let _ = writeln!(output, "done {frames}");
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
