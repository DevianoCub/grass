use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use grass_core::{discover_modules, run_scan, ScanOptions, ScanReport};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::RwLock;
use tower_http::{cors::CorsLayer, services::ServeDir};

#[derive(Parser, Debug)]
#[command(name = "grass-web", about = "Web UI for grass security audit platform")]
struct Args {
    /// Bind address (default localhost only)
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

    /// Modules directory
    #[arg(long, default_value = "modules")]
    modules_dir: PathBuf,

    /// Profiles directory
    #[arg(long, default_value = "profiles")]
    profiles_dir: PathBuf,

    /// Reports directory
    #[arg(long, default_value = "reports")]
    reports_dir: PathBuf,

    /// Static frontend directory
    #[arg(long, default_value = "crates/grass-web/static")]
    static_dir: PathBuf,
}

#[derive(Clone)]
struct AppState {
    args: Arc<Args>,
    latest: Arc<RwLock<Option<ScanReport>>>,
}

#[derive(Debug, Deserialize)]
struct ScanRequest {
    profile: String,
    #[serde(default)]
    modules_dir: Option<String>,
    #[serde(default)]
    audit_log: Option<String>,
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
}

struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(err: E) -> Self {
        Self(err.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiError {
                error: format!("{:#}", self.0),
            }),
        )
            .into_response()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Arc::new(Args::parse());
    std::fs::create_dir_all(&args.reports_dir)?;

    let state = AppState {
        args: args.clone(),
        latest: Arc::new(RwLock::new(None)),
    };

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/modules", get(modules))
        .route("/api/profiles", get(profiles))
        .route("/api/scans/latest", get(latest_scan))
        .route("/api/scans", post(run_scan_api))
        .route("/api/audit-log", get(audit_log))
        .nest_service("/", ServeDir::new(&args.static_dir))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    println!("grass-web listening on http://{}", args.bind);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok"}))
}

async fn modules(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let modules = discover_modules(&state.args.modules_dir)?;
    let items: Vec<_> = modules
        .into_iter()
        .map(|m| {
            serde_json::json!({
                "id": m.manifest.id,
                "version": m.manifest.version,
                "name": m.manifest.name,
                "description": m.manifest.description,
                "type": m.manifest.module_type,
                "entrypoint": m.manifest.entrypoint,
                "supported_targets": m.manifest.supported_targets,
                "privileges": m.manifest.privileges,
                "timeout_ms": m.manifest.timeout_ms,
                "tags": m.manifest.tags,
                "manifest_path": m.manifest_path,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"modules": items})))
}

async fn profiles(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let mut items = Vec::new();
    if state.args.profiles_dir.exists() {
        for entry in std::fs::read_dir(&state.args.profiles_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                items.push(serde_json::json!({
                    "name": path.file_stem().and_then(|s| s.to_str()).unwrap_or_default(),
                    "path": path,
                }));
            }
        }
    }
    items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(Json(serde_json::json!({"profiles": items})))
}

async fn latest_scan(State(state): State<AppState>) -> Result<Json<serde_json::Value>, AppError> {
    let latest = state.latest.read().await;
    match &*latest {
        Some(report) => Ok(Json(serde_json::json!({"report": report}))),
        None => Ok(Json(serde_json::json!({"report": null}))),
    }
}

async fn run_scan_api(
    State(state): State<AppState>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let profile_path = if PathBuf::from(&req.profile).is_absolute() {
        PathBuf::from(&req.profile)
    } else {
        state.args.profiles_dir.join(&req.profile)
    };
    let profile_path = if profile_path.extension().is_none() {
        profile_path.with_extension("toml")
    } else {
        profile_path
    };

    let modules_dir = req
        .modules_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| state.args.modules_dir.clone());
    let audit_log = req
        .audit_log
        .map(PathBuf::from)
        .or_else(|| Some(state.args.reports_dir.join("audit.log.jsonl")));

    let report = run_scan(ScanOptions {
        profile_path: &profile_path,
        modules_dir: &modules_dir,
        audit_log_path: audit_log.as_deref(),
    })?;

    let report_path = state.args.reports_dir.join("latest-report.json");
    std::fs::write(&report_path, serde_json::to_string_pretty(&report)?)?;

    *state.latest.write().await = Some(report.clone());
    Ok(Json(serde_json::json!({"report": report, "saved_to": report_path})))
}

#[derive(Debug, Deserialize)]
struct AuditLogQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    100
}

async fn audit_log(
    State(state): State<AppState>,
    Query(q): Query<AuditLogQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let path = state.args.reports_dir.join("audit.log.jsonl");
    if !path.exists() {
        return Ok(Json(serde_json::json!({"events": []})));
    }
    let content = std::fs::read_to_string(path)?;
    let mut events: Vec<serde_json::Value> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if events.len() > q.limit {
        events = events.split_off(events.len() - q.limit);
    }
    Ok(Json(serde_json::json!({"events": events})))
}
