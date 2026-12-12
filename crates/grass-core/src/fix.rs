use crate::plan::{build_plan, FixItem, FixPlan};
use crate::report::ScanReport;
use crate::append_audit_event;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixReport {
    pub scan_id: String,
    pub mode: String, // dry-run | apply
    pub started_at_ms: u128,
    pub finished_at_ms: u128,
    pub results: Vec<FixActionResult>,
    pub summary: FixSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FixSummary {
    pub total: usize,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixActionResult {
    pub module_id: String,
    pub finding_id: String,
    pub title: String,
    pub status: String, // planned|dry-run-ok|applied|failed|skipped|rolled-back
    pub requires_root: bool,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub output: Option<String>,   // merged stdout+stderr (truncated)
    pub stderr: Option<String>,   // stderr only (truncated)
    pub message: Option<String>,
    /// Files backed up before apply (paths to .grass-bak-* copies).
    pub backup_files: Option<Vec<String>>,
    /// Whether rollback was executed after a failed apply.
    pub rollback_executed: bool,
    pub rollback_exit_code: Option<i32>,
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

fn is_root() -> bool {
    std::env::var("EUID").ok().and_then(|v| v.parse::<u32>().ok()) == Some(0)
        || std::fs::read_to_string("/proc/self/status").ok().map(|s| s.lines().any(|l| l.starts_with("Uid:\t0\t"))).unwrap_or(false)
}

fn run_shell(cmd: &str) -> (i32, String, String) {
    let out = Command::new("sh").arg("-lc").arg(cmd).output();
    match out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout).to_string();
            let stderr = String::from_utf8_lossy(&o.stderr).to_string();
            let mut merged = String::new();
            merged.push_str(&stdout);
            if !stderr.is_empty() {
                if !merged.is_empty() { merged.push_str("\n"); }
                merged.push_str(&stderr);
            }
            let code = o.status.code().unwrap_or(-1);
            let max = 4000;
            let truncated = |s: &str| -> String {
                if s.len() > max { format!("{}...<truncated>", &s[..max]) } else { s.to_string() }
            };
            (code, truncated(&merged.trim()), truncated(&stderr.trim()))
        }
        Err(e) => (-1, e.to_string(), String::new())
    }
}

/// Back up each file that exists to `<path>.grass-bak-<ts_ms>`. Returns the list of backup paths created.
fn backup_files(paths: &[String]) -> Vec<String> {
    let mut created = Vec::new();
    let ts = now_ms();
    for p in paths {
        let path = Path::new(p);
        if path.exists() && path.is_file() {
            let backup = format!("{}.grass-bak-{}", p, ts);
            match fs::copy(path, &backup) {
                Ok(_) => { created.push(backup); }
                Err(e) => { eprintln!("backup failed for {p}: {e}"); }
            }
        }
    }
    created
}

fn selected(item: &FixItem, only: &[String]) -> bool {
    if only.is_empty() { return true; }
    let key1 = item.finding_id.to_lowercase();
    let key2 = format!("{}:{}", item.module_id.to_lowercase(), item.finding_id.to_lowercase());
    only.iter().any(|o| {
        let o = o.to_lowercase();
        o == key1 || o == key2 || o == item.module_id.to_lowercase()
    })
}

pub fn run_fix(
    report: &ScanReport,
    only: &[String],
    apply: bool,
    allow_unsafe: bool,
    audit_log_path: Option<&Path>,
) -> FixReport {
    let started_at_ms = now_ms();
    let plan: FixPlan = build_plan(report, false);
    let mut results = Vec::new();
    let mut summary = FixSummary::default();
    let root = is_root();

    for item in &plan.items {
        if !selected(item, only) {
            continue;
        }
        summary.total += 1;
        if !item.supported {
            summary.skipped += 1;
            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: "skipped".into(),
                requires_root: item.requires_root,
                command: None,
                exit_code: None,
                output: None,
                stderr: None,
                message: Some("remediation not supported".into()),
                backup_files: None,
                rollback_executed: false,
                rollback_exit_code: None,
            });
            continue;
        }

        let cmd = if apply { item.apply.clone() } else { item.dry_run.clone().or(item.apply.clone()) };
        let Some(cmd) = cmd else {
            summary.skipped += 1;
            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: "skipped".into(),
                requires_root: item.requires_root,
                command: None,
                exit_code: None,
                output: None,
                stderr: None,
                message: Some("no command available".into()),
                backup_files: None,
                rollback_executed: false,
                rollback_exit_code: None,
            });
            continue;
        };

        if apply && item.requires_root && !root && !allow_unsafe {
            summary.failed += 1;
            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: "failed".into(),
                requires_root: item.requires_root,
                command: Some(cmd),
                exit_code: None,
                output: None,
                stderr: None,
                message: Some("requires root; rerun as root or with --allow-unsafe".into()),
                backup_files: None,
                rollback_executed: false,
                rollback_exit_code: None,
            });
            continue;
        }

        // Safety: by default apply only "command" kind; others require --allow-unsafe.
        if apply && item.kind != "command" && !allow_unsafe {
            summary.skipped += 1;
            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: "skipped".into(),
                requires_root: item.requires_root,
                command: Some(cmd),
                exit_code: None,
                output: None,
                stderr: None,
                message: Some(format!("unsupported apply kind '{}' without --allow-unsafe", item.kind)),
                backup_files: None,
                rollback_executed: false,
                rollback_exit_code: None,
            });
            continue;
        }

        summary.attempted += 1;

        // --- apply path with backup + rollback ---
        if apply {
            // Back up declared files before applying.
            let backups: Option<Vec<String>> = if let Some(files) = &item.backup_files {
                if files.is_empty() { None } else { Some(backup_files(files)) }
            } else {
                None
            };

            let (code, output, stderr) = run_shell(&cmd);
            let ok = code == 0;

            // Guaranteed rollback on failure.
            let (rollback_executed, rollback_exit_code) = if ok {
                (false, None)
            } else if let Some(ref rb) = item.rollback {
                let (rc, _out, _err) = run_shell(rb);
                (true, Some(rc))
            } else {
                (false, None)
            };

            if ok { summary.succeeded += 1; } else { summary.failed += 1; }

            let status = if ok { "applied" } else { "failed" };

            append_audit_event(audit_log_path, serde_json::json!({
                "kind": "fix_action",
                "source": "core",
                "scan_id": report.scan_id,
                "module_id": item.module_id,
                "finding_id": item.finding_id,
                "title": item.title,
                "status": status,
                "command": cmd,
                "exit_code": code,
                "stdout": output,
                "stderr": stderr,
                "backup_files": backups,
                "rollback_executed": rollback_executed,
                "rollback_exit_code": rollback_exit_code,
                "requires_root": item.requires_root,
            }));

            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: status.into(),
                requires_root: item.requires_root,
                command: Some(cmd),
                exit_code: Some(code),
                output: if output.is_empty() { None } else { Some(output) },
                stderr: if stderr.is_empty() { None } else { Some(stderr) },
                message: None,
                backup_files: backups,
                rollback_executed,
                rollback_exit_code,
            });
        } else {
            // --- dry-run path ---
            let (code, output, stderr) = run_shell(&cmd);
            let ok = code == 0;
            if ok { summary.succeeded += 1; } else { summary.failed += 1; }

            append_audit_event(audit_log_path, serde_json::json!({
                "kind": "fix_action",
                "source": "core",
                "scan_id": report.scan_id,
                "module_id": item.module_id,
                "finding_id": item.finding_id,
                "title": item.title,
                "status": "dry-run-ok",
                "command": cmd,
                "exit_code": code,
                "stdout": output,
                "stderr": stderr,
                "backup_files": null,
                "rollback_executed": false,
                "rollback_exit_code": null,
                "requires_root": item.requires_root,
            }));

            results.push(FixActionResult {
                module_id: item.module_id.clone(),
                finding_id: item.finding_id.clone(),
                title: item.title.clone(),
                status: "dry-run-ok".into(),
                requires_root: item.requires_root,
                command: Some(cmd),
                exit_code: Some(code),
                output: if output.is_empty() { None } else { Some(output) },
                stderr: if stderr.is_empty() { None } else { Some(stderr) },
                message: None,
                backup_files: None,
                rollback_executed: false,
                rollback_exit_code: None,
            });
        }
    }

    FixReport {
        scan_id: report.scan_id.clone(),
        mode: if apply { "apply".into() } else { "dry-run".into() },
        started_at_ms,
        finished_at_ms: now_ms(),
        results,
        summary,
    }
}

impl FixReport {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Fix report (mode={}, scan={})\n", self.mode, self.scan_id));
        out.push_str(&format!("Summary: total={} attempted={} succeeded={} failed={} skipped={}\n\n", self.summary.total, self.summary.attempted, self.summary.succeeded, self.summary.failed, self.summary.skipped));
        for r in &self.results {
            out.push_str(&format!("[{}] {} {} - {}\n", r.status, r.module_id, r.finding_id, r.title));
            if let Some(c) = &r.command { out.push_str(&format!("  cmd: {c}\n")); }
            if let Some(m) = &r.message { out.push_str(&format!("  note: {m}\n")); }
            if let Some(code) = r.exit_code { out.push_str(&format!("  exit: {code}\n")); }
            if let Some(o) = &r.output { out.push_str(&format!("  output: {o}\n")); }
            if let Some(e) = &r.stderr { out.push_str(&format!("  stderr: {e}\n")); }
            if let Some(b) = &r.backup_files { out.push_str(&format!("  backup_files: {}\n", b.join(", "))); }
            if r.rollback_executed { out.push_str(&format!("  rollback_executed: true (exit: {:?})\n", r.rollback_exit_code)); }
        }
        if self.results.is_empty() { out.push_str("No actions selected.\n"); }
        out
    }
}
