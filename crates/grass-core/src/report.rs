use grass_module_api::{Finding, ModuleError, ModuleStatus, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    #[serde(default)]
    pub scan_id: String,
    #[serde(default)]
    pub started_at_ms: u128,
    #[serde(default)]
    pub finished_at_ms: u128,
    #[serde(default)]
    pub core_version: String,
    pub profile: String,
    pub target_role: String,
    pub modules: Vec<ModuleReport>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleReport {
    pub module_id: String,
    pub module_version: String,
    pub status: ModuleStatus,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub errors: Vec<ModuleError>,
    #[serde(default)]
    pub duration_ms: u128,
    #[serde(default)]
    pub incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Summary {
    pub total_modules: usize,
    pub ok: usize,
    pub warning: usize,
    pub error: usize,
    pub skipped: usize,
    #[serde(default)]
    pub incomplete: usize,
    pub findings_total: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
}

impl ScanReport {
    pub fn from_modules(
        profile: String,
        target_role: String,
        modules: Vec<ModuleReport>,
        scan_id: String,
        started_at_ms: u128,
        finished_at_ms: u128,
    ) -> Self {
        let mut summary = Summary {
            total_modules: modules.len(),
            ..Summary::default()
        };

        for m in &modules {
            match m.status {
                ModuleStatus::Ok => summary.ok += 1,
                ModuleStatus::Warning => summary.warning += 1,
                ModuleStatus::Error => summary.error += 1,
                ModuleStatus::Skipped => summary.skipped += 1,
            }
            if m.incomplete {
                summary.incomplete += 1;
            }
            summary.findings_total += m.findings.len();
            for f in &m.findings {
                let key = severity_key(&f.severity).to_string();
                *summary.findings_by_severity.entry(key).or_insert(0) += 1;
            }
        }

        Self {
            scan_id,
            started_at_ms,
            finished_at_ms,
            core_version: env!("CARGO_PKG_VERSION").to_string(),
            profile,
            target_role,
            modules,
            summary,
        }
    }

    pub fn has_execution_errors(&self) -> bool {
        self.summary.error > 0
    }

    pub fn has_high_or_critical_findings(&self) -> bool {
        self.modules.iter().flat_map(|m| &m.findings).any(|f| {
            matches!(f.severity, Severity::High | Severity::Critical)
        })
    }

    pub fn to_html(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
        }
        let mut out = String::new();
        out.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        out.push_str("<title>grass scan report</title><style>");
        out.push_str("body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0f141a;color:#d7dde5;margin:0;padding:24px;line-height:1.45}");
        out.push_str(".wrap{max-width:1200px;margin:0 auto}.muted{color:#93a1b1}h1,h2,h3{margin:0 0 12px 0}h1{font-size:24px}h2{font-size:16px;margin-top:24px}h3{font-size:14px;margin-top:16px}");
        out.push_str(".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}.card{background:#151c24;border:1px solid #263241;border-radius:8px;padding:12px}");
        out.push_str(".label{font-size:12px;color:#93a1b1}.value{font-size:22px;margin-top:6px}");
        out.push_str("table{width:100%;border-collapse:collapse;margin-top:8px;background:#151c24;border:1px solid #263241}th,td{padding:8px 10px;border-bottom:1px solid #223041;vertical-align:top;text-align:left;font-size:13px}th{color:#93a1b1;font-weight:600}");
        out.push_str(".ok{color:#7ee787}.warning,.medium{color:#f2cc60}.error,.high,.critical{color:#ff7b72}.skipped,.info,.low{color:#93a1b1}");
        out.push_str("pre{white-space:pre-wrap;word-break:break-word;background:#10161d;border:1px solid #223041;padding:10px;border-radius:6px}");
        out.push_str("</style></head><body><div class=\"wrap\">");
        out.push_str("<h1>grass scan report</h1>");
        out.push_str(&format!("<div class=\"muted\">Scan: {} | Profile: {} ({}) | Core: {}</div>", esc(&self.scan_id), esc(&self.profile), esc(&self.target_role), esc(&self.core_version)));
        out.push_str("<div class=\"grid\">");
        for (label, value) in [
            ("Modules", self.summary.total_modules.to_string()),
            ("OK", self.summary.ok.to_string()),
            ("Warning", self.summary.warning.to_string()),
            ("Error", self.summary.error.to_string()),
            ("Skipped", self.summary.skipped.to_string()),
            ("Incomplete", self.summary.incomplete.to_string()),
            ("Findings", self.summary.findings_total.to_string()),
        ] {
            out.push_str(&format!("<div class=\"card\"><div class=\"label\">{}</div><div class=\"value\">{}</div></div>", label, esc(&value)));
        }
        out.push_str("</div>");

        out.push_str("<h2>Modules</h2><table><thead><tr><th>Status</th><th>Module</th><th>Version</th><th>Duration</th><th>Findings</th><th>Errors</th></tr></thead><tbody>");
        for m in &self.modules {
            let st = status_key(&m.status);
            let inc = if m.incomplete { " <span class=\"warning\">[INCOMPLETE]</span>" } else { "" };
            out.push_str(&format!("<tr><td class=\"{}\">{}{}</td><td>{}</td><td>{}</td><td>{} ms</td><td>{}</td><td>{}</td></tr>",
                st, esc(st), inc, esc(&m.module_id), esc(&m.module_version), m.duration_ms, m.findings.len(), m.errors.len()));
        }
        out.push_str("</tbody></table>");

        out.push_str("<h2>Findings</h2><table><thead><tr><th>Severity</th><th>ID</th><th>Module</th><th>Title</th><th>Recommendation</th></tr></thead><tbody>");
        for m in &self.modules {
            for f in &m.findings {
                let sev = severity_key(&f.severity);
                out.push_str(&format!("<tr><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}<div class=\"muted\">{}</div></td><td>{}</td></tr>",
                    sev, esc(sev), esc(&f.id), esc(&m.module_id), esc(&f.title), esc(f.description.as_deref().unwrap_or("")), esc(&f.recommendation)));
            }
        }
        if self.summary.findings_total == 0 {
            out.push_str("<tr><td colspan=\"5\" class=\"muted\">No findings</td></tr>");
        }
        out.push_str("</tbody></table>");

        out.push_str("<h2>Errors / Notes</h2>");
        let mut any = false;
        for m in &self.modules {
            if m.errors.is_empty() { continue; }
            any = true;
            out.push_str(&format!("<h3>{}</h3><pre>", esc(&m.module_id)));
            for e in &m.errors {
                out.push_str(&format!("[{}] {}{}\n", esc(&e.code), esc(&e.message), e.path.as_ref().map(|p| format!(" ({})", esc(p))).unwrap_or_default()));
            }
            out.push_str("</pre>");
        }
        if !any { out.push_str("<div class=\"muted\">No module errors.</div>"); }
        out.push_str("</div></body></html>");
        out
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        if !self.scan_id.is_empty() {
            out.push_str(&format!("Scan: {}\n", self.scan_id));
        }
        out.push_str(&format!(
            "Profile: {} ({})\n",
            self.profile, self.target_role
        ));
        out.push_str(&format!(
            "Modules: total={} ok={} warning={} error={} skipped={} incomplete={}\n",
            self.summary.total_modules,
            self.summary.ok,
            self.summary.warning,
            self.summary.error,
            self.summary.skipped,
            self.summary.incomplete
        ));
        out.push_str(&format!("Findings: {}\n", self.summary.findings_total));
        for (sev, count) in &self.summary.findings_by_severity {
            out.push_str(&format!("  - {sev}: {count}\n"));
        }
        out.push('\n');

        for m in &self.modules {
            let incomplete = if m.incomplete { " [INCOMPLETE]" } else { "" };
            out.push_str(&format!(
                "[{}] {} v{} ({} ms){}\n",
                status_key(&m.status),
                m.module_id,
                m.module_version,
                m.duration_ms,
                incomplete
            ));
            for f in &m.findings {
                out.push_str(&format!(
                    "  - [{}] {}: {}\n",
                    severity_key(&f.severity),
                    f.id,
                    f.title
                ));
                out.push_str(&format!("    recommendation: {}\n", f.recommendation));
            }
            for e in &m.errors {
                out.push_str(&format!("  ! [{}] {}\n", e.code, e.message));
            }
        }

        out
    }
}

fn severity_key(s: &Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn status_key(s: &ModuleStatus) -> &'static str {
    match s {
        ModuleStatus::Ok => "OK",
        ModuleStatus::Warning => "WARN",
        ModuleStatus::Error => "ERROR",
        ModuleStatus::Skipped => "SKIP",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    ScanStarted { profile: String, total_modules: usize },
    ModuleStarted { module_id: String, index: usize, total: usize },
    ModuleFinished { module_id: String, status: ModuleStatus, duration_ms: u128, findings: usize, errors: usize },
    ScanFinished { total_modules: usize, findings_total: usize, errors: usize },
}
