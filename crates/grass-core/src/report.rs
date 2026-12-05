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
