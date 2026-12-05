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

#[test]
fn services_audit_smoke_with_fake_ss() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = repo.join("modules/services-audit");
    assert!(src.join("manifest.json").exists(), "services-audit module missing");

    let root = tmp_dir("services-audit");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("services-audit");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::create_dir_all(root.join("fakebin")).unwrap();

    // Fake ss output: one allowed public tcp/22, one unexpected public udp/5353 (v4+v6 duplicate), one localhost.
    fs::write(
        root.join("fakebin/ss"),
        r#"#!/usr/bin/env bash
cat <<'OUT'
tcp   LISTEN 0      4096    0.0.0.0:22      0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      4096    127.0.0.1:631   0.0.0.0:*    users:(("cupsd",pid=2,fd=7))
udp   UNCONN 0      0       0.0.0.0:5353    0.0.0.0:*    users:(("mdns",pid=3,fd=5))
udp   UNCONN 0      0       [::]:5353       [::]:*       users:(("mdns",pid=3,fd=6))
OUT
"#,
    )
    .unwrap();

    // Wrapper entrypoint that injects fake ss into PATH then runs the real module script.
    let real_script = src.join("bin/services-audit").canonicalize().unwrap();
    fs::write(
        mdir.join("bin/services-audit"),
        format!(
            "#!/usr/bin/env bash\nexport PATH=\"{}:$PATH\"\nexec \"{}\"\n",
            root.join("fakebin").display(),
            real_script.display()
        ),
    )
    .unwrap();
    fs::copy(src.join("manifest.json"), mdir.join("manifest.json")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [root.join("fakebin/ss"), mdir.join("bin/services-audit")] {
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }

    let profile_path = root.join("profile.toml");
    fs::write(
        &profile_path,
        r#"
profile = "test"
target_role = "server"
target_os = "linux"

[modules.services-audit]
enabled = true

[modules.services-audit.config]
allowed_public_tcp_ports = [22]
allowed_public_udp_ports = []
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
    assert_eq!(report.summary.error, 0);
    assert_eq!(report.summary.warning, 1);
    assert_eq!(report.modules[0].module_id, "services-audit");
    let svc_findings: Vec<_> = report.modules[0].findings.iter().filter(|f| f.id == "SVC-001").collect();
    assert_eq!(svc_findings.len(), 1, "v4/v6 duplicate should be grouped");
    let f = svc_findings[0];
    assert_eq!(f.severity, grass_module_api::Severity::High);
    assert_eq!(f.evidence.as_ref().and_then(|e| e.extra.get("port")).and_then(|v| v.as_i64()), Some(5353));
    let addrs = f.evidence.as_ref().and_then(|e| e.extra.get("addresses")).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    assert!(addrs.iter().any(|v| v.as_str() == Some("0.0.0.0")));
    assert!(addrs.iter().any(|v| v.as_str() == Some("::")));
    assert!(!report.modules[0].findings.iter().any(|f| {
        f.evidence.as_ref().and_then(|e| e.extra.get("port")).and_then(|v| v.as_i64()) == Some(22)
    }));
}

#[test]
fn sysctl_hardening_smoke_with_fake_proc() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = repo.join("modules/sysctl-hardening");
    assert!(src.join("manifest.json").exists(), "sysctl-hardening module missing");

    let root = tmp_dir("sysctl");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("sysctl-hardening");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::copy(src.join("manifest.json"), mdir.join("manifest.json")).unwrap();
    fs::copy(src.join("bin/sysctl-hardening"), mdir.join("bin/sysctl-hardening")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(mdir.join("bin/sysctl-hardening")).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(mdir.join("bin/sysctl-hardening"), perms).unwrap();
    }

    // Fake proc/sys tree
    let proc = root.join("proc");
    fs::create_dir_all(proc.join("kernel")).unwrap();
    fs::create_dir_all(proc.join("net/ipv4/conf/all")).unwrap();
    fs::write(proc.join("kernel/randomize_va_space"), "2\n").unwrap();
    fs::write(proc.join("net/ipv4/conf/all/rp_filter"), "0\n").unwrap();

    let profile_path = root.join("profile.toml");
    fs::write(
        &profile_path,
        format!(
            r#"
profile = "test"
target_role = "desktop"
target_os = "linux"

[modules.sysctl-hardening]
enabled = true

[modules.sysctl-hardening.config]
proc_sys_root = "{}"
checks = [
  {{ key = "kernel.randomize_va_space", expected = 2, op = "eq", severity = "high" }},
  {{ key = "net.ipv4.conf.all.rp_filter", expected = 1, op = "ge", severity = "medium" }}
]
"#,
            proc.display()
        ),
    )
    .unwrap();

    let report = run_scan(ScanOptions {
        profile_path: &profile_path,
        modules_dir: &modules_dir,
        audit_log_path: None,
    })
    .unwrap();

    assert_eq!(report.summary.error, 0);
    assert_eq!(report.summary.warning, 1);
    let m = &report.modules[0];
    assert_eq!(m.module_id, "sysctl-hardening");
    assert_eq!(m.findings.len(), 1);
    assert_eq!(m.findings[0].id, "SYSCTL-001");
    assert_eq!(m.findings[0].evidence.as_ref().and_then(|e| e.extra.get("key")).and_then(|v| v.as_str()), Some("net.ipv4.conf.all.rp_filter"));
}

#[test]
fn updates_audit_smoke_simulated() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = repo.join("modules/updates-audit");
    assert!(src.join("manifest.json").exists(), "updates-audit module missing");

    let root = tmp_dir("updates");
    let modules_dir = root.join("modules");
    let mdir = modules_dir.join("updates-audit");
    fs::create_dir_all(mdir.join("bin")).unwrap();
    fs::copy(src.join("manifest.json"), mdir.join("manifest.json")).unwrap();
    fs::copy(src.join("bin/updates-audit"), mdir.join("bin/updates-audit")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(mdir.join("bin/updates-audit")).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(mdir.join("bin/updates-audit"), perms).unwrap();
    }

    let profile_path = root.join("profile.toml");
    fs::write(
        &profile_path,
        r#"
profile = "test"
target_role = "server"
target_os = "linux"

[modules.updates-audit]
enabled = true

[modules.updates-audit.config]
package_manager = "pacman"
simulate_output = "linux 6.9.1.arch1-1 -> 6.9.2.arch1-1\nopenssl 3.3.0-1 -> 3.3.0-2\n"
"#,
    )
    .unwrap();

    let report = run_scan(ScanOptions {
        profile_path: &profile_path,
        modules_dir: &modules_dir,
        audit_log_path: None,
    })
    .unwrap();

    assert_eq!(report.summary.error, 0);
    assert_eq!(report.summary.warning, 1);
    let m = &report.modules[0];
    assert_eq!(m.module_id, "updates-audit");
    assert_eq!(m.findings.len(), 1);
    assert_eq!(m.findings[0].id, "UPD-001");
    assert_eq!(m.findings[0].severity, grass_module_api::Severity::High);
    assert_eq!(m.findings[0].evidence.as_ref().and_then(|e| e.extra.get("count")).and_then(|v| v.as_i64()), Some(2));
}

#[test]
fn diff_reports_detects_new_and_resolved() {
    use grass_core::diff::diff_reports;
    use grass_core::report::{ModuleReport, ScanReport};
    use grass_module_api::{Finding, ModuleStatus, Remediation, Severity};

    let f = |id: &str, sev: Severity| Finding {
        id: id.to_string(),
        severity: sev,
        title: "t".into(),
        description: None,
        evidence: None,
        expected: None,
        actual: Some("a".into()),
        recommendation: "r".into(),
        remediation: Remediation { supported: false, kind: "none".into() },
        references: vec![],
        tags: vec![],
    };
    let old = ScanReport::from_modules("p".into(), "desktop".into(), vec![ModuleReport {
        module_id: "m".into(), module_version: "0.1.0".into(), status: ModuleStatus::Warning,
        findings: vec![f("A", Severity::High)], errors: vec![], duration_ms: 1, incomplete: false,
    }], "s1".into(), 1, 2);
    let new = ScanReport::from_modules("p".into(), "desktop".into(), vec![ModuleReport {
        module_id: "m".into(), module_version: "0.1.0".into(), status: ModuleStatus::Warning,
        findings: vec![f("B", Severity::Medium)], errors: vec![], duration_ms: 1, incomplete: false,
    }], "s2".into(), 3, 4);
    let d = diff_reports(&old, &new);
    assert_eq!(d.summary.new, 1);
    assert_eq!(d.summary.resolved, 1);
    assert_eq!(d.summary.changed, 0);
}
