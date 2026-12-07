use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use clap::Parser;
use grass_core::{discover_modules, run_scan_with_progress, ScanEvent, ScanOptions, ScanReport};
use grass_core::diff::diff_reports;
use grass_core::plan::build_plan;
use grass_core::fix::run_fix;
use grass_core::append_audit_event;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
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

    /// Optional API token. If set, /api/* requests require Authorization: Bearer <token>
    #[arg(long)]
    token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
struct ScanStatus {
    running: bool,
    started_at_ms: Option<u128>,
    finished_at_ms: Option<u128>,
    profile: Option<String>,
    current_module: Option<String>,
    completed_modules: usize,
    total_modules: usize,
    last_error: Option<String>,
}

#[derive(Clone)]
struct AppState {
    args: Arc<Args>,
    latest: Arc<RwLock<Option<ScanReport>>>,
    running: Arc<AtomicBool>,
    status: Arc<std::sync::RwLock<ScanStatus>>,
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

async fn auth_middleware(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let Some(expected) = state.args.token.as_deref() else {
        return next.run(req).await;
    };
    let provided = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .or_else(|| req.headers().get("x-grass-token").and_then(|v| v.to_str().ok()));
    if provided == Some(expected) {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(ApiError { error: "unauthorized".to_string() })).into_response()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Arc::new(Args::parse());
    std::fs::create_dir_all(&args.reports_dir)?;

    let state = AppState {
        args: args.clone(),
        latest: Arc::new(RwLock::new(None)),
        running: Arc::new(AtomicBool::new(false)),
        status: Arc::new(std::sync::RwLock::new(ScanStatus::default())),
    };

    let api = Router::new()
        .route("/api/health", get(health))
        .route("/api/modules", get(modules))
        .route("/api/profiles", get(profiles))
        .route("/api/scans", get(list_scans).post(run_scan_api))
        .route("/api/scans/latest", get(latest_scan))
        .route("/api/scans/latest/html", get(latest_scan_html))
        .route("/api/scans/status", get(scan_status))
        .route("/api/diff", get(diff_scans))
        .route("/api/plan", get(get_plan))
        .route("/api/fix", axum::routing::post(post_fix))
        .route("/api/scans/:id/html", get(get_scan_html))
        .route("/api/scans/:id", get(get_scan))
        .route("/api/audit-log", get(audit_log))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), auth_middleware));

    let app = Router::new()
        .merge(api)
        .nest_service("/", ServeDir::new(&args.static_dir))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    println!("grass-web listening on http://{}", args.bind);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok", "running": state.running.load(Ordering::SeqCst)}))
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

async fn scan_status(State(state): State<AppState>) -> Json<ScanStatus> {
    let s = state.status.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(s)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn resolve_under(base: &std::path::Path, user: &str) -> anyhow::Result<PathBuf> {
    let base = base.canonicalize().unwrap_or_else(|_| base.to_path_buf());
    let candidate = if std::path::Path::new(user).is_absolute() {
        PathBuf::from(user)
    } else {
        base.join(user)
    };
    let resolved = candidate.canonicalize().unwrap_or(candidate);
    if !resolved.starts_with(&base) {
        anyhow::bail!("path escapes allowed directory");
    }
    Ok(resolved)
}

async fn run_scan_api(
    State(state): State<AppState>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(Json(serde_json::json!({
            "error": "scan already running",
            "running": true
        })));
    }

    {
        let mut s = state.status.write().unwrap_or_else(|e| e.into_inner());
        *s = ScanStatus {
            running: true,
            started_at_ms: Some(now_ms()),
            finished_at_ms: None,
            profile: Some(req.profile.clone()),
            current_module: None,
            completed_modules: 0,
            total_modules: 0,
            last_error: None,
        };
    }

    let result = run_scan_inner(&state, req).await;
    state.running.store(false, Ordering::SeqCst);
    {
        let mut s = state.status.write().unwrap_or_else(|e| e.into_inner());
        s.running = false;
        s.finished_at_ms = Some(now_ms());
        s.current_module = None;
        if let Err(ref e) = result {
            s.last_error = Some(format!("{:#}", e.0));
        } else {
            s.last_error = None;
        }
    }
    result
}

async fn run_scan_inner(
    state: &AppState,
    req: ScanRequest,
) -> Result<Json<serde_json::Value>, AppError> {
    let profile_name = if req.profile.ends_with(".toml") {
        req.profile.clone()
    } else {
        format!("{}.toml", req.profile)
    };
    let profile_path = resolve_under(&state.args.profiles_dir, &profile_name)?;

    let modules_dir = if let Some(ref m) = req.modules_dir {
        resolve_under(&state.args.modules_dir, m)?
    } else {
        state.args.modules_dir.clone()
    };
    let audit_log = req
        .audit_log
        .map(PathBuf::from)
        .or_else(|| Some(state.args.reports_dir.join("audit.log.jsonl")));

    let status_ref = state.status.clone();
    let report = run_scan_with_progress(
        ScanOptions {
            profile_path: &profile_path,
            modules_dir: &modules_dir,
            audit_log_path: audit_log.as_deref(),
        },
        |event| {
            let mut s = status_ref.write().unwrap_or_else(|e| e.into_inner());
            match event {
                ScanEvent::ScanStarted { total_modules, .. } => {
                    s.total_modules = total_modules;
                }
                ScanEvent::ModuleStarted { module_id, .. } => {
                    s.current_module = Some(module_id);
                }
                ScanEvent::ModuleFinished { .. } => {
                    s.completed_modules += 1;
                }
                ScanEvent::ScanFinished { .. } => {
                    s.current_module = None;
                }
            }
        },
    )?;

    let id = format!("{}", now_ms());
    let history_path = state.args.reports_dir.join(format!("scan-{id}.json"));
    let report_path = state.args.reports_dir.join("latest-report.json");
    let payload = serde_json::to_string_pretty(&report)?;
    std::fs::write(&history_path, &payload)?;
    std::fs::write(&report_path, &payload)?;

    *state.latest.write().await = Some(report.clone());
    Ok(Json(serde_json::json!({
        "id": id,
        "report": report,
        "saved_to": report_path,
        "history_path": history_path
    })))
}

#[derive(Debug, Deserialize)]
struct ScansQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    profile: Option<String>,
}

async fn list_scans(
    State(state): State<AppState>,
    Query(q): Query<ScansQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let mut scans = Vec::new();
    if state.args.reports_dir.exists() {
        for entry in std::fs::read_dir(&state.args.reports_dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if !(name.starts_with("scan-") && name.ends_with(".json")) {
                continue;
            }
            let id = name.trim_start_matches("scan-").trim_end_matches(".json").to_string();
            let content = std::fs::read_to_string(&path).ok();
            let report: Option<ScanReport> = content.as_deref().and_then(|c| serde_json::from_str(c).ok());
            let profile = report.as_ref().map(|r| r.profile.clone());
            if let Some(ref p) = q.profile {
                if profile.as_deref() != Some(p.as_str()) {
                    continue;
                }
            }
            scans.push(serde_json::json!({
                "id": id,
                "path": path,
                "profile": profile,
                "target_role": report.as_ref().map(|r| r.target_role.clone()),
                "summary": report.as_ref().map(|r| r.summary.clone()),
            }));
        }
    }
    scans.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    if scans.len() > q.limit {
        scans.truncate(q.limit);
    }
    Ok(Json(serde_json::json!({"scans": scans})))
}

fn load_scan_by_id(state: &AppState, id: &str) -> anyhow::Result<Option<(String, ScanReport)>> {
    let safe_id: String = id.chars().filter(|c| c.is_ascii_digit()).collect();
    if safe_id.is_empty() {
        return Ok(None);
    }
    let path = state.args.reports_dir.join(format!("scan-{safe_id}.json"));
    if !path.exists() {
        return Ok(None);
    }
    let content = std::fs::read_to_string(path)?;
    let report: ScanReport = serde_json::from_str(&content)?;
    Ok(Some((safe_id, report)))
}

async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    match load_scan_by_id(&state, &id)? {
        Some((safe_id, report)) => Ok(Json(serde_json::json!({"id": safe_id, "report": report}))),
        None => Ok(Json(serde_json::json!({"error":"not found","report":null}))),
    }
}

async fn get_scan_html(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    match load_scan_by_id(&state, &id)? {
        Some((_id, report)) => Ok(Html(report.to_html()).into_response()),
        None => Ok((StatusCode::NOT_FOUND, "scan not found").into_response()),
    }
}

async fn latest_scan_html(State(state): State<AppState>) -> Result<Response, AppError> {
    let report = state.latest.read().await.clone();
    match report {
        Some(r) => Ok(Html(r.to_html()).into_response()),
        None => Ok((StatusCode::NOT_FOUND, "no scan yet").into_response()),
    }
}

#[derive(Debug, Deserialize)]
struct DiffQuery {
    old: String,
    new: String,
}

async fn diff_scans(
    State(state): State<AppState>,
    Query(q): Query<DiffQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let old = load_scan_by_id(&state, &q.old)?;
    let new = load_scan_by_id(&state, &q.new)?;
    match (old, new) {
        (Some((_oid, old_r)), Some((_nid, new_r))) => {
            let diff = diff_reports(&old_r, &new_r);
            Ok(Json(serde_json::json!({"diff": diff})))
        }
        _ => Ok(Json(serde_json::json!({"error":"old or new scan not found","diff":null}))),
    }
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

#[derive(Debug, Deserialize)]
struct PlanQuery {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    only_supported: bool,
}

async fn get_plan(
    State(state): State<AppState>,
    Query(q): Query<PlanQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let report = if let Some(id) = q.id {
        load_scan_by_id(&state, &id)?.map(|(_, r)| r)
    } else {
        state.latest.read().await.clone()
    };
    let Some(report) = report else {
        return Ok(Json(serde_json::json!({"error":"no report","plan":null})));
    };
    let plan = build_plan(&report, q.only_supported);
    Ok(Json(serde_json::json!({"plan": plan})))
}

#[derive(Debug, Deserialize)]
struct FixRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    only: Vec<String>,
    #[serde(default)]
    apply: bool,
    #[serde(default)]
    yes: bool,
    #[serde(default)]
    allow_unsafe: bool,
    #[serde(default)]
    verify: bool,
}

async fn post_fix(
    State(state): State<AppState>,
    Json(req): Json<FixRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let report = if let Some(id) = req.id.clone() {
        load_scan_by_id(&state, &id)?.map(|(_, r)| r)
    } else {
        state.latest.read().await.clone()
    };
    let Some(report) = report else {
        return Ok(Json(serde_json::json!({"error":"no report","fix":null})));
    };
    if req.apply && !req.yes {
        return Ok(Json(serde_json::json!({"error":"--apply requires yes confirmation","fix":null})));
    }
    let result = run_fix(&report, &req.only, req.apply, req.allow_unsafe);
    append_audit_event(Some(&state.args.reports_dir.join("audit.log.jsonl")), serde_json::json!({
        "kind": "fix",
        "source": "web",
        "scan_id": report.scan_id,
        "mode": result.mode,
        "apply": req.apply,
        "verify": req.verify,
        "selected_only": req.only,
        "summary": result.summary,
        "actions": result.results.iter().map(|r| serde_json::json!({
            "module_id": r.module_id,
            "finding_id": r.finding_id,
            "status": r.status,
            "exit_code": r.exit_code,
            "requires_root": r.requires_root,
        })).collect::<Vec<_>>()
    }));

    let mut verify_diff = None;
    let mut verified_report = None;
    if req.verify {
        let verify_profile = state.args.profiles_dir.join(format!("{}.toml", report.profile));
        let profile_path = if verify_profile.exists() { verify_profile } else { state.args.profiles_dir.join("desktop-baseline.toml") };
        let after = run_scan_with_progress(ScanOptions {
            profile_path: &profile_path,
            modules_dir: &state.args.modules_dir,
            audit_log_path: Some(&state.args.reports_dir.join("audit.log.jsonl")),
        }, |_| {})?;
        verify_diff = Some(diff_reports(&report, &after));
        *state.latest.write().await = Some(after.clone());
        let id = format!("{}", now_ms());
        let history_path = state.args.reports_dir.join(format!("scan-{id}.json"));
        let latest_path = state.args.reports_dir.join("latest-report.json");
        let payload = serde_json::to_string_pretty(&after)?;
        std::fs::write(&history_path, &payload)?;
        std::fs::write(&latest_path, &payload)?;
        verified_report = Some(serde_json::json!({"id": id, "report": after}));
    }

    Ok(Json(serde_json::json!({"fix": result, "verify_diff": verify_diff, "verified_report": verified_report})))
}
