use grass_module_api::{Manifest, ModuleOutput, CONTRACT_VERSION};

#[derive(Debug, Clone)]
pub struct ValidationError {
    pub code: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

pub fn validate_manifest(m: &Manifest) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    if m.contract_version != CONTRACT_VERSION {
        errs.push(ValidationError::new("MANIFEST_CONTRACT_VERSION", format!("unsupported contract_version: {}", m.contract_version)));
    }
    if m.id.trim().is_empty() {
        errs.push(ValidationError::new("MANIFEST_ID_EMPTY", "manifest id is empty"));
    }
    if !m.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        errs.push(ValidationError::new("MANIFEST_ID_INVALID", "manifest id must match [a-z0-9-]+"));
    }
    if m.version.trim().is_empty() {
        errs.push(ValidationError::new("MANIFEST_VERSION_EMPTY", "manifest version is empty"));
    }
    if m.name.trim().is_empty() {
        errs.push(ValidationError::new("MANIFEST_NAME_EMPTY", "manifest name is empty"));
    }
    if m.entrypoint.trim().is_empty() {
        errs.push(ValidationError::new("MANIFEST_ENTRYPOINT_EMPTY", "manifest entrypoint is empty"));
    }
    if m.timeout_ms == 0 {
        errs.push(ValidationError::new("MANIFEST_TIMEOUT_INVALID", "timeout_ms must be > 0"));
    }
    errs
}

pub fn validate_output(out: &ModuleOutput, expected_module_id: &str) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    if out.contract_version != CONTRACT_VERSION {
        errs.push(ValidationError::new("OUTPUT_CONTRACT_VERSION", format!("unsupported contract_version: {}", out.contract_version)));
    }
    if out.module_id != expected_module_id {
        errs.push(ValidationError::new("OUTPUT_MODULE_ID_MISMATCH", format!("output module_id '{}' != expected '{}'", out.module_id, expected_module_id)));
    }
    for f in &out.findings {
        if f.id.trim().is_empty() { errs.push(ValidationError::new("FINDING_ID_EMPTY", "finding id is empty")); }
        if f.title.trim().is_empty() { errs.push(ValidationError::new("FINDING_TITLE_EMPTY", format!("finding {} title is empty", f.id))); }
        if f.recommendation.trim().is_empty() { errs.push(ValidationError::new("FINDING_RECOMMENDATION_EMPTY", format!("finding {} recommendation is empty", f.id))); }
    }
    errs
}
