use crate::report::ScanReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub old_scan_id: String,
    pub new_scan_id: String,
    pub summary: DiffSummary,
    pub new_findings: Vec<DiffFinding>,
    pub resolved_findings: Vec<DiffFinding>,
    pub changed_findings: Vec<ChangedFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffSummary {
    pub new: usize,
    pub resolved: usize,
    pub changed: usize,
    pub unchanged: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffFinding {
    pub module_id: String,
    pub id: String,
    pub severity: String,
    pub title: String,
    pub actual: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedFinding {
    pub module_id: String,
    pub id: String,
    pub title: String,
    pub old_severity: String,
    pub new_severity: String,
    pub old_actual: Option<String>,
    pub new_actual: Option<String>,
}

fn sev(s: &grass_module_api::Severity) -> String {
    match s {
        grass_module_api::Severity::Info => "info",
        grass_module_api::Severity::Low => "low",
        grass_module_api::Severity::Medium => "medium",
        grass_module_api::Severity::High => "high",
        grass_module_api::Severity::Critical => "critical",
    }.to_string()
}

fn key(module_id: &str, f: &grass_module_api::Finding) -> String {
    // Stable-enough key for MVP: module+id+title+actual. Includes actual to avoid collapsing repeated instances.
    format!("{}|{}|{}|{}", module_id, f.id, f.title, f.actual.clone().unwrap_or_default())
}

fn to_df(module_id: &str, f: &grass_module_api::Finding) -> DiffFinding {
    DiffFinding {
        module_id: module_id.to_string(),
        id: f.id.clone(),
        severity: sev(&f.severity),
        title: f.title.clone(),
        actual: f.actual.clone(),
    }
}

pub fn diff_reports(old: &ScanReport, new: &ScanReport) -> DiffReport {
    let mut old_map: BTreeMap<String, (String, grass_module_api::Finding)> = BTreeMap::new();
    for m in &old.modules {
        for f in &m.findings {
            old_map.insert(key(&m.module_id, f), (m.module_id.clone(), f.clone()));
        }
    }
    let mut new_map: BTreeMap<String, (String, grass_module_api::Finding)> = BTreeMap::new();
    for m in &new.modules {
        for f in &m.findings {
            new_map.insert(key(&m.module_id, f), (m.module_id.clone(), f.clone()));
        }
    }

    let mut report = DiffReport {
        old_scan_id: old.scan_id.clone(),
        new_scan_id: new.scan_id.clone(),
        summary: DiffSummary::default(),
        new_findings: Vec::new(),
        resolved_findings: Vec::new(),
        changed_findings: Vec::new(),
    };

    for (k, (mid, nf)) in &new_map {
        match old_map.get(k) {
            None => report.new_findings.push(to_df(mid, nf)),
            Some((_omid, of)) => {
                let os = sev(&of.severity);
                let ns = sev(&nf.severity);
                if os != ns || of.actual != nf.actual {
                    report.changed_findings.push(ChangedFinding {
                        module_id: mid.clone(),
                        id: nf.id.clone(),
                        title: nf.title.clone(),
                        old_severity: os,
                        new_severity: ns,
                        old_actual: of.actual.clone(),
                        new_actual: nf.actual.clone(),
                    });
                } else {
                    report.summary.unchanged += 1;
                }
            }
        }
    }
    for (k, (mid, of)) in &old_map {
        if !new_map.contains_key(k) {
            report.resolved_findings.push(to_df(mid, of));
        }
    }

    report.summary.new = report.new_findings.len();
    report.summary.resolved = report.resolved_findings.len();
    report.summary.changed = report.changed_findings.len();
    report
}

impl DiffReport {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Diff: {} -> {}\n", self.old_scan_id, self.new_scan_id));
        out.push_str(&format!("Summary: new={} resolved={} changed={} unchanged={}\n\n", self.summary.new, self.summary.resolved, self.summary.changed, self.summary.unchanged));
        if !self.new_findings.is_empty() {
            out.push_str("New findings:\n");
            for f in &self.new_findings {
                out.push_str(&format!("  + [{}] {} {}: {}\n", f.severity, f.module_id, f.id, f.title));
            }
            out.push('\n');
        }
        if !self.resolved_findings.is_empty() {
            out.push_str("Resolved findings:\n");
            for f in &self.resolved_findings {
                out.push_str(&format!("  - [{}] {} {}: {}\n", f.severity, f.module_id, f.id, f.title));
            }
            out.push('\n');
        }
        if !self.changed_findings.is_empty() {
            out.push_str("Changed findings:\n");
            for f in &self.changed_findings {
                out.push_str(&format!("  * {} {}: {} ({} -> {})\n", f.module_id, f.id, f.title, f.old_severity, f.new_severity));
            }
            out.push('\n');
        }
        if self.summary.new == 0 && self.summary.resolved == 0 && self.summary.changed == 0 {
            out.push_str("No changes.\n");
        }
        out
    }
}
