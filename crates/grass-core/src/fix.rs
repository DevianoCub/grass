use crate::plan::{build_plan, FixItem, FixPlan};
use crate::report::ScanReport;
use serde::{Deserialize, Serialize};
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
    pub status: String, // planned|dry-run-ok|applied|failed|skipped
    pub requires_root: bool,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub output: Option<String>,
    pub message: Option<String>,
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

fn is_root() -> bool {
    std::env::var("EUID").ok().and_then(|v| v.parse::<u32>().ok()) == Some(0)
        || std::fs::read_to_string("/proc/self/status").ok().map(|s| s.lines().any(|l| l.starts_with("Uid:\t0\t"))).unwrap_or(false)
}

fn run_shell(cmd: &str) -> (i32, String) {
    let out = Command::new("sh").arg("-lc").arg(cmd).output();
    match out {
        Ok(o) => {
            let mut text = String::new();
            text.push_str(&String::from_utf8_lossy(&o.stdout));
            if !o.stderr.is_empty() {
                if !text.is_empty() { text.push_str("\n"); }
                text.push_str(&String::from_utf8_lossy(&o.stderr));
            }
            let code = o.status.code().unwrap_or(-1);
            let max = 4000;
            if text.len() > max { text.truncate(max); text.push_str("...<truncated>"); }
            (code, text.trim().to_string())
        }
        Err(e) => (-1, e.to_string())
    }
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

pub fn run_fix(report: &ScanReport, only: &[String], apply: bool, allow_unsafe: bool) -> FixReport {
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
            results.push(FixActionResult { module_id: item.module_id.clone(), finding_id: item.finding_id.clone(), title: item.title.clone(), status: "skipped".into(), requires_root: item.requires_root, command: None, exit_code: None, output: None, message: Some("remediation not supported".into()) });
            continue;
        }

        let cmd = if apply { item.apply.clone() } else { item.dry_run.clone().or(item.apply.clone()) };
        let Some(cmd) = cmd else {
            summary.skipped += 1;
            results.push(FixActionResult { module_id: item.module_id.clone(), finding_id: item.finding_id.clone(), title: item.title.clone(), status: "skipped".into(), requires_root: item.requires_root, command: None, exit_code: None, output: None, message: Some("no command available".into()) });
            continue;
        };

        if apply && item.requires_root && !root && !allow_unsafe {
            summary.failed += 1;
            results.push(FixActionResult { module_id: item.module_id.clone(), finding_id: item.finding_id.clone(), title: item.title.clone(), status: "failed".into(), requires_root: item.requires_root, command: Some(cmd), exit_code: None, output: None, message: Some("requires root; rerun as root or with --allow-unsafe".into()) });
            continue;
        }

        // Safety: by default apply only "command" kind; others require --allow-unsafe.
        if apply && item.kind != "command" && !allow_unsafe {
            summary.skipped += 1;
            results.push(FixActionResult { module_id: item.module_id.clone(), finding_id: item.finding_id.clone(), title: item.title.clone(), status: "skipped".into(), requires_root: item.requires_root, command: Some(cmd), exit_code: None, output: None, message: Some(format!("unsupported apply kind '{}' without --allow-unsafe", item.kind)) });
            continue;
        }

        summary.attempted += 1;
        let (code, output) = run_shell(&cmd);
        let ok = code == 0;
        if ok { summary.succeeded += 1; } else { summary.failed += 1; }
        results.push(FixActionResult {
            module_id: item.module_id.clone(),
            finding_id: item.finding_id.clone(),
            title: item.title.clone(),
            status: if !apply { "dry-run-ok".into() } else if ok { "applied".into() } else { "failed".into() },
            requires_root: item.requires_root,
            command: Some(cmd),
            exit_code: Some(code),
            output: if output.is_empty() { None } else { Some(output) },
            message: None,
        });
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
        }
        if self.results.is_empty() { out.push_str("No actions selected.\n"); }
        out
    }
}
