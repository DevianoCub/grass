use crate::registry::discover_modules;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub modules: Vec<ModuleDoctorResult>,
    pub summary: DoctorSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DoctorSummary {
    pub total: usize,
    pub ok: usize,
    pub warning: usize,
    pub error: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDoctorResult {
    pub module_id: String,
    pub module_version: String,
    pub status: String, // ok|warning|error
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String, // ok|warning|error
    pub message: String,
}

pub fn run_doctor(modules_dir: &Path) -> anyhow::Result<DoctorReport> {
    let modules = discover_modules(modules_dir)?;
    let mut results = Vec::new();
    for m in modules {
        let mut checks = Vec::new();

        // entrypoint
        let entrypoint = m.module_dir.join(&m.manifest.entrypoint);
        if entrypoint.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&entrypoint).map(|md| md.permissions().mode()).unwrap_or(0);
                if mode & 0o111 != 0 {
                    checks.push(DoctorCheck { name: "entrypoint".into(), status: "ok".into(), message: format!("executable: {}", entrypoint.display()) });
                } else {
                    checks.push(DoctorCheck { name: "entrypoint".into(), status: "error".into(), message: format!("not executable: {}", entrypoint.display()) });
                }
            }
            #[cfg(not(unix))]
            {
                checks.push(DoctorCheck { name: "entrypoint".into(), status: "ok".into(), message: format!("exists: {}", entrypoint.display()) });
            }
        } else {
            checks.push(DoctorCheck { name: "entrypoint".into(), status: "error".into(), message: format!("missing: {}", entrypoint.display()) });
        }

        // commands
        for cmd in &m.manifest.privileges.commands {
            if command_exists(cmd) {
                checks.push(DoctorCheck { name: "command".into(), status: "ok".into(), message: format!("found: {cmd}") });
            } else {
                checks.push(DoctorCheck { name: "command".into(), status: "warning".into(), message: format!("missing command: {cmd}") });
            }
        }

        // read paths
        for p in &m.manifest.privileges.paths_read {
            let path = Path::new(p);
            if path.exists() {
                checks.push(DoctorCheck { name: "path_read".into(), status: "ok".into(), message: format!("exists: {p}") });
            } else {
                checks.push(DoctorCheck { name: "path_read".into(), status: "warning".into(), message: format!("missing path: {p}") });
            }
        }

        let status = if checks.iter().any(|c| c.status == "error") {
            "error"
        } else if checks.iter().any(|c| c.status == "warning") {
            "warning"
        } else {
            "ok"
        };

        results.push(ModuleDoctorResult {
            module_id: m.manifest.id,
            module_version: m.manifest.version,
            status: status.to_string(),
            checks,
        });
    }

    let mut summary = DoctorSummary { total: results.len(), ..Default::default() };
    for r in &results {
        match r.status.as_str() {
            "ok" => summary.ok += 1,
            "warning" => summary.warning += 1,
            _ => summary.error += 1,
        }
    }
    Ok(DoctorReport { modules: results, summary })
}

fn command_exists(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(cmd).is_file()))
        .unwrap_or(false)
}

impl DoctorReport {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Doctor: total={} ok={} warning={} error={}\n\n",
            self.summary.total, self.summary.ok, self.summary.warning, self.summary.error
        ));
        for m in &self.modules {
            out.push_str(&format!("[{}] {} v{}\n", m.status.to_uppercase(), m.module_id, m.module_version));
            for c in &m.checks {
                out.push_str(&format!("  - [{}] {}: {}\n", c.status, c.name, c.message));
            }
        }
        out
    }
}
