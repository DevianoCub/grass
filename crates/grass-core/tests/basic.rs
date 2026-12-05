use grass_core::{discover_modules, run_scan, Profile, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("grass-test-{name}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn loads_profile() {
    let dir = tmp_dir("profile");
    let path = dir.join("desktop.toml");
    fs::write(
        &path,
        r#"
profile = "desktop-baseline"
target_role = "desktop"
target_os = "linux"

[modules.ssh-audit]
enabled = true
required = false
"#,
    )
    .unwrap();
    let p = Profile::load(&path).unwrap();
    assert_eq!(p.profile, "desktop-baseline");
    assert_eq!(p.target_role, "desktop");
    assert!(p.modules.get("ssh-audit").unwrap().enabled);
}

#[test]
fn discovers_module_manifest() {
    let dir = tmp_dir("modules");
    let mdir = dir.join("demo");
    fs::create_dir_all(&mdir).unwrap();
    fs::write(
        mdir.join("manifest.json"),
        r#"{
  "contract_version":"1.0",
  "id":"demo",
  "version":"0.1.0",
  "name":"Demo",
  "description":"demo",
  "type":"audit",
  "entrypoint":"./bin/demo.sh",
  "supported_targets":[{"os":"linux"}],
  "timeout_ms":1000
}"#,
    )
    .unwrap();
    let modules = discover_modules(&dir).unwrap();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].manifest.id, "demo");
}

#[test]
fn run_scan_with_fake_module() {
    let root = tmp_dir("scan");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(
        mdir.join("manifest.json"),
        r#"{
  "contract_version":"1.0",
  "id":"demo",
  "version":"0.1.0",
  "name":"Demo",
  "description":"demo",
  "type":"audit",
  "entrypoint":"./bin/demo.sh",
  "supported_targets":[{"os":"linux"}],
  "timeout_ms":5000
}"#,
    )
    .unwrap();
    fs::write(
        mdir.join("bin/demo.sh"),
        r#"#!/usr/bin/env bash
cat >/dev/null || true
echo '{"contract_version":"1.0","module_id":"demo","module_version":"0.1.0","status":"ok","findings":[],"errors":[]}'
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(mdir.join("bin/demo.sh"), perms).unwrap();
    }

    let profile_path = root.join("profile.toml");
    fs::write(
        &profile_path,
        r#"
profile = "test"
target_role = "desktop"
target_os = "linux"
"#,
    )
    .unwrap();

    let report = run_scan(ScanOptions {
        profile_path: &profile_path,
        modules_dir: &modules_dir,
        audit_log_path: None,
    })
    .unwrap();

    assert_eq!(report.summary.total_modules, 1);
    assert_eq!(report.summary.ok, 1);
    assert_eq!(report.summary.error, 0);
}

#[test]
fn ssh_private_keys_audit_detects_insecure_fixture() {
    let root = tmp_dir("sshkeys");
    let key_path = root.join("id_rsa");
    fs::write(
        &key_path,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBALfake\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&key_path).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&key_path, perms).unwrap();
    }

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join("modules/ssh-private-keys-audit/bin/ssh-private-keys-audit");
    let input = serde_json::json!({
        "contract_version":"1.0",
        "module_id":"ssh-private-keys-audit",
        "mode":"check",
        "target":{"os":"linux","role":"desktop","profile":"desktop-baseline"},
        "config":{"paths":[root.to_string_lossy()], "max_depth":2, "max_entries":100},
        "limits":{"timeout_ms":30000,"max_output_bytes":1048576}
    });

    let mut child = Command::new(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(input.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "warning");
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["id"] == "SK-001"));
    assert!(findings.iter().any(|f| f["id"] == "SK-002"));
}

#[test]
fn run_scan_handles_invalid_json_output() {
    let root = tmp_dir("badjson");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":5000
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\necho 'not json'\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "OUTPUT_INVALID_JSON"));
}

#[test]
fn run_scan_handles_timeout() {
    let root = tmp_dir("timeout");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":200
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\nsleep 5\necho '{}'\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "TIMEOUT"));
}

#[test]
fn run_scan_handles_nonzero_exit() {
    let root = tmp_dir("exit");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":5000
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\necho '{\"contract_version\":\"1.0\",\"module_id\":\"demo\",\"module_version\":\"0.1.0\",\"status\":\"ok\",\"findings\":[],\"errors\":[]}'\nexit 2\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "EXIT_NONZERO"));
}

#[test]
fn discover_rejects_invalid_manifest_id() {
    let dir = tmp_dir("badmanifest");
    let mdir = dir.join("demo");
    fs::create_dir_all(&mdir).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"Bad Id","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":1000
}"#).unwrap();
    let err = discover_modules(&dir).unwrap_err().to_string();
    assert!(err.contains("MANIFEST_ID_INVALID"));
}

#[test]
fn run_scan_rejects_output_module_id_mismatch() {
    let root = tmp_dir("mismatch");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":5000
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\necho '{\"contract_version\":\"1.0\",\"module_id\":\"other\",\"module_version\":\"0.1.0\",\"status\":\"ok\",\"findings\":[],\"errors\":[]}'\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "OUTPUT_MODULE_ID_MISMATCH"));
}

#[test]
fn run_scan_rejects_incompatible_contract_version() {
    let root = tmp_dir("ver");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":5000
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\necho '{\"contract_version\":\"2.0\",\"module_id\":\"demo\",\"module_version\":\"0.1.0\",\"status\":\"ok\",\"findings\":[],\"errors\":[]}'\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "OUTPUT_CONTRACT_VERSION"));
}

#[test]
fn run_scan_rejects_empty_recommendation() {
    let root = tmp_dir("emptyrec");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("demo");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::write(mdir.join("manifest.json"), r#"{
  "contract_version":"1.0","id":"demo","version":"0.1.0","name":"Demo","description":"demo",
  "type":"audit","entrypoint":"./bin/demo.sh","supported_targets":[{"os":"linux"}],"timeout_ms":5000
}"#).unwrap();
    fs::write(mdir.join("bin/demo.sh"), "#!/usr/bin/env bash\ncat <<'JSON'\n{\"contract_version\":\"1.0\",\"module_id\":\"demo\",\"module_version\":\"0.1.0\",\"status\":\"warning\",\"findings\":[{\"id\":\"X-1\",\"severity\":\"low\",\"title\":\"t\",\"recommendation\":\"\",\"remediation\":{\"supported\":false,\"kind\":\"none\"}}],\"errors\":[]}\nJSON\n").unwrap();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mut p = fs::metadata(mdir.join("bin/demo.sh")).unwrap().permissions(); p.set_mode(0o755); fs::set_permissions(mdir.join("bin/demo.sh"), p).unwrap(); }
    let profile_path = root.join("profile.toml");
    fs::write(&profile_path, "profile='t'\ntarget_role='desktop'\ntarget_os='linux'\n").unwrap();
    let report = run_scan(ScanOptions { profile_path: &profile_path, modules_dir: &modules_dir, audit_log_path: None }).unwrap();
    assert_eq!(report.summary.error, 1);
    assert!(report.modules[0].errors.iter().any(|e| e.code == "FINDING_RECOMMENDATION_EMPTY"));
}
