#![cfg(windows)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use serde_json::{Value, json};
use svka_daemon::{appcontainer_sid, delete_appcontainer, spawn_sandboxed};
use svka_parse::parse_ethernet;

const CONTAINER: &str = "svka-parsed-ci";
const FRAMES: usize = 50_000;

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn frames() -> Vec<Vec<u8>> {
    let arp = {
        let mut frame = vec![0xff; 6];
        frame.extend_from_slice(&[
            2, 0, 0, 0, 0, 1, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1,
        ]);
        frame.extend_from_slice(&[0; 6]);
        frame.extend_from_slice(&[192, 0, 2, 2]);
        frame
    };
    let dns = {
        let mut message = vec![
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7,
        ];
        message.extend_from_slice(b"example");
        message.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        let udp_length = u16::try_from(8 + message.len()).expect("length");
        let mut udp = vec![0xc3, 0x50, 0, 53];
        udp.extend_from_slice(&udp_length.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&message);
        let total = u16::try_from(20 + udp.len()).expect("length");
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0];
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1]);
        frame.extend_from_slice(&udp);
        frame
    };
    (0..FRAMES)
        .map(|index| {
            if index % 3 == 0 {
                arp.clone()
            } else {
                dns.clone()
            }
        })
        .collect()
}

fn feed(
    mut stdin: impl Write + Send + 'static,
    frames: Vec<Vec<u8>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        for frame in &frames {
            buffer.extend_from_slice(&u32::try_from(frame.len()).expect("length").to_le_bytes());
            buffer.extend_from_slice(frame);
        }
        buffer.extend_from_slice(&0u32.to_le_bytes());
        stdin.write_all(&buffer).expect("write frames");
    })
}

fn collect(stdout: impl Read) -> Vec<String> {
    BufReader::new(stdout)
        .lines()
        .map(|line| line.expect("line"))
        .collect()
}

fn rate(count: usize, started: Instant) -> f64 {
    let seconds = started.elapsed().as_secs_f64().max(1e-9);
    f64::from(u32::try_from(count).unwrap_or(u32::MAX)) / seconds
}

fn grant(directory: &Path, sid: &str) {
    let status = Command::new("icacls")
        .arg(directory)
        .args(["/grant", &format!("*{sid}:(OI)(CI)(RX)")])
        .stdout(Stdio::null())
        .status()
        .expect("icacls");
    assert!(status.success(), "icacls grant failed");
}

fn run_probe(worker_text: &str, secret: &Path, private: &Path) -> (Value, u32) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port().to_string();
    let mut probe = spawn_sandboxed(
        CONTAINER,
        worker_text,
        &[
            "probe",
            &secret.to_string_lossy(),
            &private.to_string_lossy(),
            &port,
        ],
    )
    .expect("spawn probe");
    probe.stdin = None;
    let mut text = String::new();
    probe
        .stdout
        .read_to_string(&mut text)
        .expect("probe output");
    let probe_code = probe.wait().expect("probe exit");
    let probed: Value = serde_json::from_str(text.trim()).unwrap_or_else(|_| json!({"raw": text}));

    (probed, probe_code)
}

#[test]
fn parser_worker_in_an_appcontainer_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let capture =
        PathBuf::from(std::env::var("SVKA_CAPTURE_DIR").unwrap_or_else(|_| "capture".to_owned()));
    std::fs::create_dir_all(&capture).expect("capture directory");
    let root = std::env::temp_dir().join(format!("svka-sandbox-{}", std::process::id()));
    let bin = root.join("bin");
    let private = root.join("private");
    std::fs::create_dir_all(&bin).expect("bin");
    std::fs::create_dir_all(&private).expect("private");
    let worker = bin.join("svka-parsed.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_svka-parsed"), &worker).expect("copy worker");
    let secret = private.join("secret.txt");
    std::fs::write(&secret, b"owner only").expect("secret");
    let _ = delete_appcontainer(CONTAINER);
    let sid = appcontainer_sid(CONTAINER).expect("container sid");
    grant(&bin, &sid);
    let worker_text = worker.to_string_lossy().into_owned();
    let (probed, probe_code) = run_probe(&worker_text, &secret, &private);

    let frames = frames();
    let started = Instant::now();
    let in_process: Vec<String> = frames
        .iter()
        .map(|frame| match parse_ethernet(frame) {
            Ok(_) => "ok".to_owned(),
            Err(error) => format!("err {error:?}"),
        })
        .collect();
    let in_process_rate = rate(frames.len(), started);

    let started = Instant::now();
    let mut plain = Command::new(&worker)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("plain worker");
    let writer = feed(plain.stdin.take().expect("stdin"), frames.clone());
    let plain_lines = collect(plain.stdout.take().expect("stdout"));
    writer.join().expect("writer");
    assert!(plain.wait().expect("plain exit").success());
    let plain_rate = rate(frames.len(), started);

    let started = Instant::now();
    let mut sandboxed = spawn_sandboxed(CONTAINER, &worker_text, &["serve"]).expect("spawn serve");
    let writer = feed(sandboxed.stdin.take().expect("stdin"), frames.clone());
    let sandbox_lines = collect(sandboxed.stdout.try_clone().expect("stdout"));
    writer.join().expect("writer");
    let serve_code = sandboxed.wait().expect("serve exit");
    let sandbox_rate = rate(frames.len(), started);
    drop(sandboxed);
    let removed = delete_appcontainer(CONTAINER).is_ok();
    let _ = std::fs::remove_dir_all(&root);

    let report = json!({
        "container_sid": sid,
        "probe": probed,
        "probe_exit": probe_code,
        "frames": frames.len(),
        "in_process_frames_per_second": in_process_rate,
        "child_process_frames_per_second": plain_rate,
        "appcontainer_frames_per_second": sandbox_rate,
        "serve_exit": serve_code,
        "sandbox_last_line": sandbox_lines.last(),
        "profile_removed": removed,
    });
    std::fs::write(
        capture.join("sandbox-check.json"),
        serde_json::to_vec_pretty(&report).expect("json"),
    )
    .expect("write report");
    assert_eq!(probe_code, 0, "{report}");
    for key in ["read", "write", "connect", "user_profile"] {
        assert!(
            probed[key]
                .as_str()
                .is_some_and(|value| value.starts_with("denied")),
            "{key} was not denied: {report}"
        );
    }
    assert_eq!(serve_code, 0, "{report}");
    assert_eq!(sandbox_lines.len(), frames.len() + 1, "{report}");
    assert_eq!(sandbox_lines, plain_lines, "{report}");
    assert_eq!(
        in_process
            .iter()
            .filter(|line| line.starts_with("ok"))
            .count(),
        sandbox_lines
            .iter()
            .filter(|line| line.starts_with("ok"))
            .count()
    );
    assert!(removed, "{report}");
}
