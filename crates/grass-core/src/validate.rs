use grass_module_api::{Manifest, ModuleInput, ModuleOutput, Mode, CONTRACT_VERSION};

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
    if m.entrypoint.starts_with('/') {
        errs.push(ValidationError::new("MANIFEST_ENTRYPOINT_UNSAFE", "entrypoint must be relative to module directory"));
    }
    if m.entrypoint.contains("..") {
        errs.push(ValidationError::new("MANIFEST_ENTRYPOINT_UNSAFE", "entrypoint must not contain '..'"));
    }
    if m.timeout_ms == 0 || m.timeout_ms > 300_000 {
        errs.push(ValidationError::new("MANIFEST_TIMEOUT_INVALID", "timeout_ms must be between 1 and 300000"));
    }
    for t in &m.supported_targets {
        if t.os.trim().is_empty() {
            errs.push(ValidationError::new("MANIFEST_TARGET_INVALID", "supported target os is empty"));
        }
    }
    errs
}

pub fn validate_input(input: &ModuleInput) -> Vec<ValidationError> {
    let mut errs = Vec::new();
    if input.contract_version != CONTRACT_VERSION {
        errs.push(ValidationError::new("INPUT_CONTRACT_VERSION", format!("unsupported contract_version: {}", input.contract_version)));
    }
    if input.module_id.trim().is_empty() {
        errs.push(ValidationError::new("INPUT_MODULE_ID_EMPTY", "module_id is empty"));
    }
    if matches!(input.mode, Mode::Unknown) {
        errs.push(ValidationError::new("INPUT_MODE_INVALID", "unsupported mode"));
    }
    if input.target.os.trim().is_empty() {
        errs.push(ValidationError::new("INPUT_TARGET_OS_EMPTY", "target.os is empty"));
    }
    if input.limits.timeout_ms == 0 || input.limits.max_output_bytes == 0 {
        errs.push(ValidationError::new("INPUT_LIMITS_INVALID", "limits must be > 0"));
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
    for e in &out.errors {
        if e.code.trim().is_empty() { errs.push(ValidationError::new("ERROR_CODE_EMPTY", "module error code is empty")); }
        if e.message.trim().is_empty() { errs.push(ValidationError::new("ERROR_MESSAGE_EMPTY", "module error message is empty")); }
    }
    errs
}
