#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const SUBJECT: &str = "CN=svka root check";

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn powershell(script: &str) -> String {
    let output = Command::new("powershell.exe")
        .env_remove("PSModulePath")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    assert!(
        output.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn roots(previous: Option<&PathBuf>) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_svka"));
    command.arg("roots");
    if let Some(path) = previous {
        command.arg(path);
    }
    let output = command.arg("--json").output().expect("run svka roots");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json")
}

struct Installed(String);

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = Command::new("powershell.exe")
        .env_remove("PSModulePath")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Remove-Item -Path Cert:\\LocalMachine\\Root\\{0} -ErrorAction SilentlyContinue; Remove-Item -Path Cert:\\LocalMachine\\My\\{0} -ErrorAction SilentlyContinue; Remove-Item -Path Cert:\\LocalMachine\\Disallowed\\{0} -ErrorAction SilentlyContinue",
                    self.0
                ),
            ])
            .output();
    }
}

#[test]
fn s_tls_root_01_a_root_added_on_the_runner_is_flagged() {
    if !on_ci() {
        return;
    }
    let directory = PathBuf::from(std::env::var_os("SVKA_CAPTURE_DIR").expect("SVKA_CAPTURE_DIR"));
    std::fs::create_dir_all(&directory).expect("capture directory");
    let before = roots(None);
    let baseline = directory.join("roots-before.json");
    std::fs::write(&baseline, serde_json::to_vec_pretty(&before).expect("json"))
        .expect("write baseline");
    let thumbprint = powershell(&format!(
        "$ErrorActionPreference = 'Stop'; $c = New-SelfSignedCertificate -Subject '{SUBJECT}' -CertStoreLocation Cert:\\LocalMachine\\My -KeyUsage CertSign,CRLSign -TextExtension @('2.5.29.19={{text}}CA=true') -NotAfter (Get-Date).AddDays(2); $file = Join-Path $env:TEMP 'svka-root-check.cer'; Export-Certificate -Cert $c -FilePath $file | Out-Null; Import-Certificate -FilePath $file -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null; Remove-Item $file; $c.Thumbprint"
    ))
    .to_ascii_lowercase();
    let installed = Installed(thumbprint.clone());
    let after = roots(Some(&baseline));
    powershell(&format!(
        "$ErrorActionPreference = 'Stop'; $c = Get-Item Cert:\\LocalMachine\\Root\\{thumbprint}; $s = New-Object System.Security.Cryptography.X509Certificates.X509Store('Disallowed', 'LocalMachine'); $s.Open('ReadWrite'); $s.Add($c); $s.Close()"
    ));
    let distrusted = roots(Some(&baseline));
    drop(installed);
    let cleaned = roots(Some(&baseline));
    std::fs::write(
        directory.join("roots-check.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "thumbprint": thumbprint,
            "before": before["assessment"],
            "after": after["assessment"],
            "after_removal": cleaned["assessment"],
            "distrusted": distrusted["assessment"],
            "microsoft_roots": after["inventory"]["microsoft_roots"].as_array().map_or(0, Vec::len),
            "microsoft_list_error": after["inventory"]["microsoft_list_error"],
        }))
        .expect("json"),
    )
    .expect("write check");
    let anchors = before["inventory"]["anchors"]
        .as_array()
        .map_or(0, Vec::len);
    assert!(anchors > 0, "no anchors were enumerated");
    let finding = after["assessment"]["findings"]
        .as_array()
        .and_then(|findings| {
            findings
                .iter()
                .find(|finding| finding["sha1"] == thumbprint.as_str())
        })
        .unwrap_or_else(|| panic!("{thumbprint} not reported: {}", after["assessment"]));
    let indicators: Vec<&str> = finding["indicators"]
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(
        indicators.contains(&"R2") && indicators.contains(&"R3"),
        "{finding}"
    );
    if after["inventory"]["microsoft_list_error"].is_null() {
        assert!(indicators.contains(&"R1"), "{finding}");
        assert_eq!(finding["confidence"], "high", "{finding}");
    }
    assert!(
        distrusted["assessment"]["findings"]
            .as_array()
            .is_none_or(|findings| findings
                .iter()
                .all(|finding| finding["sha1"] != thumbprint.as_str())),
        "a root in the Disallowed store is still reported"
    );
    assert!(distrusted["assessment"]["distrusted"].as_u64().unwrap_or(0) >= 1);
    assert!(
        cleaned["assessment"]["findings"]
            .as_array()
            .is_none_or(|findings| findings
                .iter()
                .all(|finding| finding["sha1"] != thumbprint.as_str())),
        "the removed root is still reported"
    );
}
