use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use grass_core::{discover_modules, run_scan, ScanOptions};
use grass_core::report::ScanReport;
use grass_core::diff::diff_reports;
use grass_core::plan::build_plan;
use grass_core::fix::run_fix;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(name = "grass", version, about = "Modular Linux security audit environment")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Module operations
    Modules {
        #[command(subcommand)]
        command: ModuleCommands,
    },
    /// Check module readiness (entrypoint/commands/paths)
    Doctor {
        /// Modules directory
        #[arg(long, default_value = "modules")]
        modules_dir: PathBuf,
        /// Output format
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
    /// Compare two JSON scan reports
    Diff {
        /// Old/baseline report JSON
        #[arg(long)]
        old: PathBuf,
        /// New report JSON
        #[arg(long)]
        new: PathBuf,
        /// Output format
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
    /// Build remediation plan from a JSON scan report (dry-run, no changes)
    Plan {
        /// Scan report JSON path
        #[arg(long)]
        report: PathBuf,
        /// Show only findings with remediation.supported=true
        #[arg(long, default_value_t = false)]
        only_supported: bool,
        /// Output format
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
    /// Execute remediation actions from a scan report (dry-run by default)
    Fix {
        /// Scan report JSON path
        #[arg(long)]
        report: PathBuf,
        /// Apply changes (default is dry-run)
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Required confirmation for --apply
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// Comma-separated filter (finding id, module:finding, or module id)
        #[arg(long)]
        only: Option<String>,
        /// Allow non-command kinds / root checks override (dangerous)
        #[arg(long, default_value_t = false)]
        allow_unsafe: bool,
        /// Run verification scan after actions and show diff
        #[arg(long, default_value_t = false)]
        verify: bool,
        /// Profile path (required when --verify)
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Modules directory (used when --verify)
        #[arg(long, default_value = "modules")]
        modules_dir: PathBuf,
        /// Optional audit log file path (JSON lines)
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Output format
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
    /// Run security scan using a profile
    Scan {
        /// Path to profile TOML file
        #[arg(long)]
        profile: PathBuf,

        /// Modules directory
        #[arg(long, default_value = "modules")]
        modules_dir: PathBuf,

        /// Output format
        #[arg(long, default_value = "text")]
        format: OutputFormat,

        /// Optional output file path (JSON/text content)
        #[arg(long)]
        output: Option<PathBuf>,

        /// Optional audit log file path (JSON lines)
        #[arg(long)]
        audit_log: Option<PathBuf>,

        /// Exit with code 1 when any finding is present (not only high/critical)
        #[arg(long, default_value_t = false)]
        fail_on_findings: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ModuleCommands {
    /// List discovered modules
    List {
        /// Modules directory
        #[arg(long, default_value = "modules")]
        modules_dir: PathBuf,
    },
}

#[derive(Clone, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Html,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Modules { command } => match command {
            ModuleCommands::List { modules_dir } => {
                let modules = discover_modules(&modules_dir)?;
                if modules.is_empty() {
                    println!("No modules found in {}", modules_dir.display());
                    return Ok(ExitCode::SUCCESS);
                }
                for m in modules {
                    println!(
                        "{}\t{}\t{}\t{}",
                        m.manifest.id,
                        m.manifest.version,
                        m.manifest.entrypoint,
                        m.manifest_path.display()
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Doctor { modules_dir, format } => {
            let report = grass_core::doctor::run_doctor(&modules_dir)?;
            let rendered = match format {
                OutputFormat::Text => report.to_text(),
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Html => report.to_text(), // doctor HTML not implemented yet; text fallback
            };
            println!("{rendered}");
            if report.summary.error > 0 {
                return Ok(ExitCode::from(2));
            }
            if report.summary.warning > 0 {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        },
        Commands::Diff { old, new, format } => {
            let old_report: ScanReport = serde_json::from_str(&std::fs::read_to_string(&old)?)?;
            let new_report: ScanReport = serde_json::from_str(&std::fs::read_to_string(&new)?)?;
            let report = diff_reports(&old_report, &new_report);
            let rendered = match format {
                OutputFormat::Text => report.to_text(),
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Html => report.to_text(),
            };
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        },
        Commands::Plan { report, only_supported, format } => {
            let scan: ScanReport = serde_json::from_str(&std::fs::read_to_string(&report)?)?;
            let plan = build_plan(&scan, only_supported);
            let rendered = match format {
                OutputFormat::Text => plan.to_text(),
                OutputFormat::Json => serde_json::to_string_pretty(&plan)?,
                OutputFormat::Html => plan.to_text(),
            };
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        },
        Commands::Fix { report, apply, yes, only, allow_unsafe, verify, profile, modules_dir, audit_log, format } => {
            if apply && !yes {
                anyhow::bail!("--apply requires --yes (safety confirmation)");
            }
            let scan: ScanReport = serde_json::from_str(&std::fs::read_to_string(&report)?)?;
            let only_vec = only
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            let result = run_fix(&scan, &only_vec, apply, allow_unsafe, audit_log.as_deref());
            grass_core::append_audit_event(audit_log.as_deref(), serde_json::json!({
                "kind": "fix",
                "scan_id": scan.scan_id,
                "mode": result.mode,
                "apply": apply,
                "verify": verify,
                "selected_only": only_vec,
                "summary": result.summary,
                "actions": result.results.iter().map(|r| serde_json::json!({
                    "module_id": r.module_id,
                    "finding_id": r.finding_id,
                    "status": r.status,
                    "exit_code": r.exit_code,
                    "requires_root": r.requires_root,
                })).collect::<Vec<_>>()
            }));
            let mut rendered = match format {
                OutputFormat::Text => result.to_text(),
                OutputFormat::Json => serde_json::to_string_pretty(&result)?,
                OutputFormat::Html => result.to_text(),
            };

            if verify {
                let profile = profile.ok_or_else(|| anyhow::anyhow!("--profile is required when --verify is set"))?;
                let after = run_scan(ScanOptions {
                    profile_path: &profile,
                    modules_dir: &modules_dir,
                    audit_log_path: None,
                })?;
                let diff = diff_reports(&scan, &after);
                match format {
                    OutputFormat::Text => {
                        rendered.push_str("
=== Post-fix verification ===
");
                        rendered.push_str(&diff.to_text());
                    }
                    OutputFormat::Json => {
                        let combined = serde_json::json!({"fix": result, "verify_diff": diff});
                        rendered = serde_json::to_string_pretty(&combined)?;
                    }
                    OutputFormat::Html => {
                        rendered.push_str("
=== Post-fix verification ===
");
                        rendered.push_str(&diff.to_text());
                    }
                }
            }

            println!("{rendered}");
            if result.summary.failed > 0 {
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        },
        Commands::Scan {
            profile,
            modules_dir,
            format,
            output,
            audit_log,
            fail_on_findings,
        } => {
            let report = run_scan(ScanOptions {
                profile_path: &profile,
                modules_dir: &modules_dir,
                audit_log_path: audit_log.as_deref(),
            })?;

            let rendered = match format {
                OutputFormat::Text => report.to_text(),
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Html => report.to_html(),
            };

            if let Some(path) = output {
                std::fs::write(&path, &rendered)?;
                println!("Report written to {}", path.display());
            } else {
                println!("{rendered}");
            }

            if report.has_execution_errors() {
                return Ok(ExitCode::from(2));
            }
            if report.has_high_or_critical_findings()
                || (fail_on_findings && report.summary.findings_total > 0)
            {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
