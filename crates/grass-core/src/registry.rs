use anyhow::Context;
use grass_module_api::Manifest;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct DiscoveredModule {
    pub manifest_path: PathBuf,
    pub module_dir: PathBuf,
    pub manifest: Manifest,
}

pub fn discover_modules(modules_dir: impl AsRef<Path>) -> anyhow::Result<Vec<DiscoveredModule>> {
    let mut modules = Vec::new();
    if !modules_dir.as_ref().exists() {
        return Ok(modules);
    }

    for entry in WalkDir::new(modules_dir.as_ref()).max_depth(3) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.file_name() != "manifest.json" {
            continue;
        }

        let manifest_path = entry.path().to_path_buf();
        let content = fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed to read {}", manifest_path.display()))?;
        let manifest: Manifest = serde_json::from_str(&content)
            .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

        let validation_errors = crate::validate::validate_manifest(&manifest);
        if !validation_errors.is_empty() {
            let msg = validation_errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join("; ");
            anyhow::bail!("invalid manifest {}: {}", manifest_path.display(), msg);
        }

        let module_dir = manifest_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| modules_dir.as_ref().to_path_buf());

        modules.push(DiscoveredModule {
            manifest_path,
            module_dir,
            manifest,
        });
    }

    modules.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
    Ok(modules)
}
