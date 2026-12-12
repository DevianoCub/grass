use crate::report::ScanReport;
use grass_module_api::Severity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPlan {
    pub scan_id: String,
    pub profile: String,
    pub total_findings: usize,
    pub actionable: usize,
    pub items: Vec<FixItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixItem {
    pub module_id: String,
    pub finding_id: String,
    pub severity: String,
    pub title: String,
    pub recommendation: String,
    pub supported: bool,
    pub kind: String,
    pub requires_root: bool,
    pub dry_run: Option<String>,
    pub apply: Option<String>,
    pub rollback: Option<String>,
    pub backup_files: Option<Vec<String>>,
    pub risk: Option<String>,
}

fn sev(s: &Severity) -> String {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }.to_string()
}

pub fn build_plan(report: &ScanReport, only_supported: bool) -> FixPlan {
    let mut items = Vec::new();
    for m in &report.modules {
        for f in &m.findings {
            if only_supported && !f.remediation.supported {
                continue;
            }
            items.push(FixItem {
                module_id: m.module_id.clone(),
                finding_id: f.id.clone(),
                severity: sev(&f.severity),
                title: f.title.clone(),
                recommendation: f.recommendation.clone(),
                supported: f.remediation.supported,
                kind: f.remediation.kind.clone(),
                requires_root: f.remediation.requires_root,
                dry_run: f.remediation.dry_run.clone(),
                apply: f.remediation.apply.clone(),
                rollback: f.remediation.rollback.clone(),
                backup_files: f.remediation.backup_files.clone(),
                risk: f.remediation.risk.clone(),
            });
        }
    }
    let actionable = items.iter().filter(|i| i.supported).count();
    FixPlan {
        scan_id: report.scan_id.clone(),
        profile: report.profile.clone(),
        total_findings: report.summary.findings_total,
        actionable,
        items,
    }
}

impl FixPlan {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Fix plan for scan {} ({})\n", self.scan_id, self.profile));
        out.push_str(&format!("Findings: {} | Actionable: {}\n\n", self.total_findings, self.actionable));
        if self.items.is_empty() {
            out.push_str("No remediation items.\n");
            return out;
        }
        for (i, it) in self.items.iter().enumerate() {
            out.push_str(&format!("{}. [{}] {} {} - {}\n", i + 1, it.severity, it.module_id, it.finding_id, it.title));
            out.push_str(&format!("   recommendation: {}\n", it.recommendation));
            out.push_str(&format!("   remediation: supported={} kind={} requires_root={}\n", it.supported, it.kind, it.requires_root));
            if let Some(v) = &it.dry_run { out.push_str(&format!("   dry_run: {v}\n")); }
            if let Some(v) = &it.apply { out.push_str(&format!("   apply: {v}\n")); }
            if let Some(v) = &it.rollback { out.push_str(&format!("   rollback: {v}\n")); }
            if let Some(v) = &it.risk { out.push_str(&format!("   risk: {v}\n")); }
        }
        out
    }
}
