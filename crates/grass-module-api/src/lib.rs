use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CONTRACT_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleType {
    Audit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Check,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleStatus {
    Ok,
    Warning,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SupportedTarget {
    pub os: String,
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Privileges {
    #[serde(default)]
    pub required: bool,
    #[serde(default = "default_privilege_mode")]
    pub mode: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub paths_read: Vec<String>,
    #[serde(default)]
    pub paths_write: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

fn default_privilege_mode() -> String {
    "unprivileged".to_string()
}

impl Default for Privileges {
    fn default() -> Self {
        Self {
            required: false,
            mode: default_privilege_mode(),
            capabilities: Vec::new(),
            paths_read: Vec::new(),
            paths_write: Vec::new(),
            commands: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub contract_version: String,
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub module_type: ModuleType,
    pub entrypoint: String,
    #[serde(default)]
    pub supported_targets: Vec<SupportedTarget>,
    #[serde(default)]
    pub privileges: Privileges,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub os: String,
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
}

fn default_max_output_bytes() -> u64 {
    1_048_576
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout_ms: default_timeout_ms(),
            max_output_bytes: default_max_output_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModuleInput {
    pub contract_version: String,
    pub module_id: String,
    pub mode: Mode,
    pub target: Target,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub observed: Option<String>,
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Remediation {
    #[serde(default)]
    pub supported: bool,
    #[serde(default = "default_remediation_kind")]
    pub kind: String,
    #[serde(default)]
    pub requires_root: bool,
    #[serde(default)]
    pub dry_run: Option<String>,
    #[serde(default)]
    pub apply: Option<String>,
    #[serde(default)]
    pub rollback: Option<String>,
    #[serde(default)]
    pub backup_files: Option<Vec<String>>,
    #[serde(default)]
    pub risk: Option<String>,
}

fn default_remediation_kind() -> String {
    "none".to_string()
}

impl Default for Remediation {
    fn default() -> Self {
        Self {
            supported: false,
            kind: default_remediation_kind(),
            requires_root: false,
            dry_run: None,
            apply: None,
            rollback: None,
            backup_files: None,
            risk: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub evidence: Option<Evidence>,
    #[serde(default)]
    pub expected: Option<String>,
    #[serde(default)]
    pub actual: Option<String>,
    pub recommendation: String,
    #[serde(default)]
    pub remediation: Remediation,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub recoverable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModuleOutput {
    pub contract_version: String,
    pub module_id: String,
    #[serde(default)]
    pub module_version: Option<String>,
    pub status: ModuleStatus,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub errors: Vec<ModuleError>,
}
