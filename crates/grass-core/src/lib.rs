pub mod audit;
pub mod config;
pub mod registry;
pub mod report;
pub mod runner;

pub use audit::{run_scan, ScanOptions};
pub use config::Profile;
pub use registry::discover_modules;
pub use report::ScanReport;
