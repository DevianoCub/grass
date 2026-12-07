pub mod audit;
pub mod config;
pub mod diff;
pub mod doctor;
pub mod fix;
pub mod plan;
pub mod registry;
pub mod report;
pub mod runner;
pub mod validate;

pub use audit::{run_scan, run_scan_with_progress, append_audit_event, ScanOptions};
pub use config::Profile;
pub use registry::discover_modules;
pub use report::{ScanEvent, ScanReport};
