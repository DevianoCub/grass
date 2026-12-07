use crate::config::Profile;
use crate::registry::discover_modules;
use crate::report::{ModuleReport, ScanEvent, ScanReport};
use anyhow::Context;
use grass_module_api::{Limits, Mode, ModuleInput, ModuleStatus, Target, CONTRACT_VERSION};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ScanOptions<'a> {
    pub profile_path: &'a Path,
    pub modules_dir: &'a Path,
    pub audit_log_path: Option<&'a Path>,
}

pub fn run_scan(opts: ScanOptions<'_>) -> anyhow::Result<ScanReport> {
    run_scan_with_progress(opts, |_| {})
}

pub fn run_scan_with_progress<F: FnMut(ScanEvent)>(
    opts: ScanOptions<'_>,
    mut on_event: F,
) -> anyhow::Result<ScanReport> {
    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let scan_id = format!("scan-{started_at_ms}");

    let profile = Profile::load(opts.profile_path)
        .with_context(|| format!("failed to load profile {}", opts.profile_path.display()))?;
    let modules = discover_modules(opts.modules_dir)
        .with_context(|| format!("failed to discover modules in {}", opts.modules_dir.display()))?;

    let profile_name = if profile.profile.is_empty() {
        opts.profile_path.display().to_string()
    } else {
        profile.profile.clone()
    };
    on_event(ScanEvent::ScanStarted {
        profile: profile_name.clone(),
        total_modules: modules.len(),
    });

    let mut reports = Vec::new();
    for (index, m) in modules.into_iter().enumerate() {
        on_event(ScanEvent::ModuleStarted {
            module_id: m.manifest.id.clone(),
            index,
            total: reports.capacity().max(index + 1),
        });

        let module_cfg = profile.modules.get(&m.manifest.id);
        let enabled = module_cfg.map(|c| c.enabled).unwrap_or(true);
        if !enabled {
            let report = ModuleReport {
                module_id: m.manifest.id,
                module_version: m.manifest.version,
                status: ModuleStatus::Skipped,
                findings: Vec::new(),
                errors: Vec::new(),
                duration_ms: 0,
                incomplete: false,
            };
            write_audit_log(opts.audit_log_path, &profile_name, &report);
            on_event(ScanEvent::ModuleFinished {
                module_id: report.module_id.clone(),
                status: report.status.clone(),
                duration_ms: report.duration_ms,
                findings: report.findings.len(),
                errors: report.errors.len(),
            });
            reports.push(report);
            continue;
        }

        let config = module_cfg
            .and_then(|c| {
                if c.config.is_null() {
                    None
                } else {
                    Some(c.config.clone())
                }
            })
            .unwrap_or_else(|| serde_json::json!({}));

        let input = ModuleInput {
            contract_version: CONTRACT_VERSION.to_string(),
            module_id: m.manifest.id.clone(),
            mode: Mode::Check,
            target: Target {
                os: profile
                    .target_os
                    .clone()
                    .unwrap_or_else(|| "linux".to_string()),
                distro: profile.target_distro.clone(),
                version: profile.target_version.clone(),
                role: if profile.target_role.is_empty() {
                    None
                } else {
                    Some(profile.target_role.clone())
                },
                profile: if profile.profile.is_empty() {
                    None
                } else {
                    Some(profile.profile.clone())
                },
            },
            config,
            limits: Limits {
                timeout_ms: m.manifest.timeout_ms,
                max_output_bytes: 1_048_576,
            },
        };

        let input_errors = crate::validate::validate_input(&input);
        if !input_errors.is_empty() {
            let report = ModuleReport {
                module_id: m.manifest.id,
                module_version: m.manifest.version,
                status: ModuleStatus::Error,
                findings: Vec::new(),
                errors: input_errors.into_iter().map(|e| grass_module_api::ModuleError {
                    code: e.code,
                    message: e.message,
                    path: None,
                    recoverable: false,
                }).collect(),
                duration_ms: 0,
                incomplete: false,
            };
            write_audit_log(opts.audit_log_path, &profile_name, &report);
            on_event(ScanEvent::ModuleFinished {
                module_id: report.module_id.clone(),
                status: report.status.clone(),
                duration_ms: report.duration_ms,
                findings: report.findings.len(),
                errors: report.errors.len(),
            });
            reports.push(report);
            continue;
        }

        let exec = crate::runner::run_module(
            &m.manifest,
            &m.module_dir,
            &input,
            m.manifest.timeout_ms,
            1_048_576,
        );

        let (findings, mut errors, mut status) = match exec.output {
            Some(out) => (out.findings, out.errors, out.status),
            None => (Vec::new(), Vec::new(), ModuleStatus::Error),
        };
        errors.extend(exec.errors);

        let has_non_recoverable = errors.iter().any(|e| !e.recoverable);
        let has_recoverable = errors.iter().any(|e| e.recoverable);
        if has_non_recoverable {
            status = ModuleStatus::Error;
        } else if has_recoverable && matches!(status, ModuleStatus::Ok) {
            status = ModuleStatus::Warning;
        }

        let report = ModuleReport {
            module_id: m.manifest.id,
            module_version: m.manifest.version,
            status,
            findings,
            errors,
            duration_ms: exec.duration_ms,
            incomplete: has_recoverable,
        };
        write_audit_log(opts.audit_log_path, &profile_name, &report);
        on_event(ScanEvent::ModuleFinished {
            module_id: report.module_id.clone(),
            status: report.status.clone(),
            duration_ms: report.duration_ms,
            findings: report.findings.len(),
            errors: report.errors.len(),
        });
        reports.push(report);
    }

    let finished_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let report = ScanReport::from_modules(
        profile_name,
        profile.target_role,
        reports,
        scan_id,
        started_at_ms,
        finished_at_ms,
    );
    on_event(ScanEvent::ScanFinished {
        total_modules: report.summary.total_modules,
        findings_total: report.summary.findings_total,
        errors: report.summary.error,
    });
    Ok(report)
}

pub fn append_audit_event(path: Option<&Path>, event: serde_json::Value) {
    let Some(path) = path else { return };
    let mut event = event;
    if let Some(obj) = event.as_object_mut() {
        obj.entry("ts_ms".to_string()).or_insert_with(|| {
            json!(SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0))
        });
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", event);
    }
}

fn write_audit_log(path: Option<&Path>, profile: &str, report: &ModuleReport) {
    append_audit_event(path, json!({
        "kind": "module_result",
        "profile": profile,
        "module_id": report.module_id,
        "module_version": report.module_version,
        "status": report.status,
        "duration_ms": report.duration_ms,
        "findings": report.findings.len(),
        "errors": report.errors.len(),
    }));
}
