mod bench;
mod evidence;
mod fuzz;
mod gates;
mod replay;
mod scan;
mod spec;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use svka_model::VerificationProfile;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn parse_profile(arguments: &[String]) -> Result<(VerificationProfile, Vec<String>), String> {
    let mut profile = VerificationProfile::Quick;
    let mut selected = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--profile" => {
                let value = arguments
                    .get(index + 1)
                    .ok_or_else(|| "--profile needs a value".to_owned())?;
                profile = match value.as_str() {
                    "quick" => VerificationProfile::Quick,
                    "full" => VerificationProfile::Full,
                    "lab" => VerificationProfile::Lab,
                    "release" => VerificationProfile::Release,
                    other => return Err(format!("unknown profile {other}")),
                };
                index += 2;
            }
            "--gate" => {
                let value = arguments
                    .get(index + 1)
                    .ok_or_else(|| "--gate needs a gate id".to_owned())?;
                selected.push(value.clone());
                index += 2;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok((profile, selected))
}

const USAGE: &str =
    "usage: cargo xtask verify [--profile quick|full|lab|release] [--gate GATE-ID ...]";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().map(String::as_str) != Some("verify") {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    }
    match parse_profile(&arguments[1..]) {
        Ok((profile, selected)) => gates::verify(&repository_root(), profile, &selected),
        Err(message) => {
            eprintln!(
                "{message}
{USAGE}"
            );
            ExitCode::from(64)
        }
    }
}
