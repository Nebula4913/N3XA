use axum::{
    routing::{get, post},
    Router,
    response::{Html, IntoResponse, Response},
    Json,
    extract::State,
    middleware::{self, Next},
    extract::Request,
};
use serde::{Serialize, Deserialize};
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

use crate::auth::{JwtConfig, Claims, AuthError};
use crate::admin_session::AdminSessionManager;
use crate::ledger::{MerkleTreeLedger, LedgerEntryInfo};

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
    pub threat_confidence: f64,
    pub anomaly_status: String,
    pub traffic_state: String,
    pub zero_day_indicator: String,
    pub kill_chain_stage: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorIndicators {
    pub packet_flood: bool,
    pub high_bandwidth: bool,
    pub abnormal_flow: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct BlockedIp {
    pub ip: String,
    pub time: String,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AlertFlags {
    pub burst: bool,
    pub high_bandwidth: bool,
    pub anomaly: bool,
    pub zero_day: bool,
    pub behavioral_error: f64,
    pub stage: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub timestamp: String,
    pub source_ip: String,
    pub dest_ip: String,
    pub prediction: String,
    pub confidence: f64,
    pub flags: AlertFlags,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StatsResponse {
    pub metrics: Metrics,
    pub behavior_indicators: BehaviorIndicators,
    pub blocked_ips: Vec<BlockedIp>,
    pub ips_mode: bool,
    pub system_narrative: String,
}

#[derive(Deserialize)]
pub struct UnblockRequest {
    pub ip: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeRequest {
    pub ips_mode: bool,
}

pub struct SharedState {
    pub metrics: Metrics,
    pub behavior_indicators: BehaviorIndicators,
    pub blocked_ips: Vec<BlockedIp>,
    pub alerts: Vec<Alert>,
    pub ips_mode: bool,
    pub jwt_config: Arc<JwtConfig>,
    pub admin_sessions: Arc<RwLock<AdminSessionManager>>,
    pub ledger: Arc<Mutex<MerkleTreeLedger>>,
}

// ---------------------------------------------------------------------------
// JWT Auth Middleware & Extractor
// ---------------------------------------------------------------------------
async fn require_auth(
    State(state): State<Arc<RwLock<SharedState>>>,
    headers: axum::http::HeaderMap,
    mut request: Request,
    next: Next,
) -> Result<Response, AuthError> {
    let jwt_config = {
        let s = state.read().unwrap();
        s.jwt_config.clone()
    };

    let auth_header = headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or(AuthError::MissingToken)?;

    if !auth_header.starts_with("Bearer ") {
        return Err(AuthError::MissingToken);
    }

    let token = &auth_header[7..];
    let claims = jwt_config.decode_token(token).map_err(|_| AuthError::InvalidToken)?;

    // Inject claims into request extensions so handlers can use them
    request.extensions_mut().insert(claims);

    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------
pub async fn run_server(state: Arc<RwLock<SharedState>>) {
    // Restricted CORS: allow only configured origins (default localhost), explicit methods and headers
    let allowed_origins_str = std::env::var("N3XA_ALLOWED_ORIGINS")
        .unwrap_or_else(|_| "http://localhost:5000,http://127.0.0.1:5000".to_string());
    let mut origins = Vec::new();
    for orig in allowed_origins_str.split(',') {
        let trimmed = orig.trim();
        if let Ok(parsed) = trimmed.parse::<axum::http::HeaderValue>() {
            origins.push(parsed);
        }
    }

    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST, axum::http::Method::OPTIONS])
        .allow_headers([axum::http::header::AUTHORIZATION, axum::http::header::CONTENT_TYPE]);

    // Unauthenticated public routes (Telemetry & Login)
    let public_routes = Router::new()
        .route("/", get(serve_index))
        .route("/api/stats", get(get_stats))
        .route("/api/alerts", get(get_alerts))
        .route("/api/auth/login", post(login));

    // Authenticated & role-authorized administrative routes
    let protected_routes = Router::new()
        .route("/api/unblock", post(unblock_ip))
        .route("/api/mode", post(set_mode))
        .route("/api/ledger/recent", get(get_recent_ledger))
        .route("/api/admin/action", post(record_admin_action))
        .route("/api/admin/session-status", get(get_session_status))
        .route("/api/break-glass", post(break_glass))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let app = Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .with_state(state)
        .layer(cors);

    let bind_addr = std::env::var("N3XA_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:5000".to_string());
    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    println!("Axum server listening on http://{}", bind_addr);
    axum::serve(listener, app).await.unwrap();
}

async fn serve_index() -> impl IntoResponse {
    let html_content = match std::fs::read_to_string("static/n3xa-dashboard.html") {
        Ok(content) => content,
        Err(_) => match std::fs::read_to_string("n3xa-core/static/n3xa-dashboard.html") {
            Ok(content) => content,
            Err(_) => String::from("<h1>N3XA Dashboard Not Found</h1>"),
        }
    };
    Html(html_content)
}

fn generate_system_narrative(state: &SharedState) -> String {
    let mut parts = Vec::new();

    let threat = state.metrics.threat_confidence;
    if threat > 80.0 {
        parts.push(format!(
            "CRITICAL THREAT TRIGGERED: The boundary agent has detected high-severity exploits under active execution (threat confidence: {:.1}%).",
            threat
        ));
    } else if threat > 35.0 {
        parts.push(format!(
            "ALERT - ELEVATED ACTIVITY: Moderate anomalies and network scanning behaviors are flagged (threat confidence: {:.1}%).",
            threat
        ));
    } else if threat > 5.0 {
        parts.push(format!(
            "MINIMAL ACTIVITY: Low-level background reconnaissance or connection spikes observed (threat confidence: {:.1}%).",
            threat
        ));
    } else {
        parts.push("HEALTH NOMINAL: The local node is healthy. No active security incidents are registered.".to_string());
    }

    let mut anomalies = Vec::new();
    if state.behavior_indicators.packet_flood {
        anomalies.push("high-density packet bursts (potential DoS/SYN flood)");
    }
    if state.behavior_indicators.high_bandwidth {
        anomalies.push("unusually high network load/bandwidth spikes");
    }
    if state.behavior_indicators.abnormal_flow {
        anomalies.push("abnormal edge sequence patterns flagged by the GRU autoencoder");
    }

    if !anomalies.is_empty() {
        parts.push(format!(
            "The system is currently observing the following anomalous parameters: {}.",
            anomalies.join(", ")
        ));
    } else if threat > 5.0 {
        parts.push("Network flow indicators match standard baseline traffic shapes.".to_string());
    }

    if !state.alerts.is_empty() {
        let alert = &state.alerts[0];
        let cvss = (alert.confidence / 10.0).to_string();
        parts.push(format!(
            "The latest incident recorded is a '{}' signature originating from source IP {} targeting our gateways (CVSS score: {}).",
            alert.prediction, alert.source_ip, cvss
        ));
    }

    let blocked_count = state.blocked_ips.len();
    if blocked_count > 0 {
        if state.ips_mode {
            parts.push(format!(
                "IPS ACTIVE RESPONSE: Automatically isolated {} offending IP address(es) via direct Windows Defender Firewall inbound drop rules.",
                blocked_count
            ));
        } else {
            parts.push(format!(
                "IDS PASSIVE WARNING: {} offending IP address(es) are identified. We recommend toggling IPS Mode to automatically execute firewall drop rules.",
                blocked_count
            ));
        }
    } else if state.ips_mode {
        parts.push("Active IPS state is armed. The firewall is prepared to immediately quarantine lateral movements.".to_string());
    } else {
        parts.push("The boundary agent is running in passive IDS mode. Threat alerts will be logged without auto-isolation rule execution.".to_string());
    }

    parts.join(" ")
}

async fn get_stats(State(state): State<Arc<RwLock<SharedState>>>) -> impl IntoResponse {
    let s = state.read().unwrap();
    let narrative = generate_system_narrative(&s);
    Json(StatsResponse {
        metrics: s.metrics.clone(),
        behavior_indicators: s.behavior_indicators.clone(),
        blocked_ips: s.blocked_ips.clone(),
        ips_mode: s.ips_mode,
        system_narrative: narrative,
    })
}

async fn get_alerts(State(state): State<Arc<RwLock<SharedState>>>) -> impl IntoResponse {
    let s = state.read().unwrap();
    Json(s.alerts.clone())
}

fn verify_admin_role(claims: &Claims) -> Result<(), AuthError> {
    if claims.role == "admin" {
        Ok(())
    } else {
        Err(AuthError::Forbidden("Insufficient permissions: administrative role required".to_string()))
    }
}

fn verify_admin_credentials(username: &str, password: &str) -> bool {
    if username != "admin" {
        return false;
    }
    // 1. Check SHA-256 hash if configured
    if let Ok(expected_hash) = std::env::var("N3XA_ADMIN_PASSWORD_HASH") {
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        let computed = format!("{:x}", hasher.finalize());
        return computed.eq_ignore_ascii_case(expected_hash.trim());
    }
    // 2. Check explicit env variable password
    if let Ok(expected_pw) = std::env::var("N3XA_ADMIN_PASSWORD") {
        return !expected_pw.trim().is_empty() && password == expected_pw;
    }
    // 3. Fallback check: strictly denied in production
    let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "development".to_string());
    if env_mode == "production" {
        eprintln!("[SECURITY ERROR] N3XA_ADMIN_PASSWORD or N3XA_ADMIN_PASSWORD_HASH must be configured in production.");
        false
    } else {
        // Development default with explicit warning
        if password == "n3xa-dev-admin" {
            eprintln!("[⚠️] Authenticated using development default credentials. Configure N3XA_ADMIN_PASSWORD for production.");
            true
        } else {
            false
        }
    }
}

async fn unblock_ip(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<UnblockRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;

    // Validate IP address format
    if payload.ip.trim().parse::<std::net::IpAddr>().is_err() {
        return Ok((axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "success": false,
            "error": "Invalid IP address format. Expected valid IPv4 or IPv6 address."
        }))).into_response());
    }

    let mut s = state.write().unwrap();
    let before = s.blocked_ips.len();
    s.blocked_ips.retain(|b| b.ip != payload.ip);
    let after = s.blocked_ips.len();

    if before > after {
        println!("[🔒] IP UNBLOCKED BY {}: {}", claims.user, payload.ip);
        crate::bio_isolation::remove_firewall_rule(&payload.ip);
    }

    Ok(Json(serde_json::json!({ "success": true })).into_response())
}

async fn set_mode(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<ModeRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let mut s = state.write().unwrap();
    s.ips_mode = payload.ips_mode;
    println!("[⚙️] IPS ACTIVE STATE CHANGED BY {}: {}", claims.user, s.ips_mode);
    Ok(Json(serde_json::json!({ "success": true })).into_response())
}

// ---------------------------------------------------------------------------
// Auth & Admin Endpoints
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: Option<String>,
}

async fn login(
    State(state): State<Arc<RwLock<SharedState>>>,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let username = payload.username.trim();
    let password = payload.password.unwrap_or_default();

    if verify_admin_credentials(username, &password) {
        let (jwt_config, admin_sessions) = {
            let s = state.read().unwrap();
            (s.jwt_config.clone(), s.admin_sessions.clone())
        };

        let session_id = Uuid::new_v4().to_string();

        // Start admin session
        {
            let mut mgr = admin_sessions.write().unwrap();
            mgr.start_session(session_id.clone(), username.to_string(), "admin".to_string());
        }

        // Issue token
        if let Ok(token) = jwt_config.encode_token(&session_id, username, "admin") {
            return Json(serde_json::json!({ "token": token })).into_response();
        }
    }

    (axum::http::StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "Invalid credentials" }))).into_response()
}

#[derive(Deserialize)]
pub struct AdminActionRequest {
    pub action_type: String,
    pub description: String,
    pub bytes: u32,
}

async fn record_admin_action(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<AdminActionRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let admin_sessions = {
        let s = state.read().unwrap();
        s.admin_sessions.clone()
    };

    let mut mgr = admin_sessions.write().unwrap();
    if mgr.record_action(&claims.session_id, payload.action_type, payload.description, payload.bytes) {
        Ok(Json(serde_json::json!({ "success": true })).into_response())
    } else {
        Ok(Json(serde_json::json!({ "success": false, "error": "Session not found" })).into_response())
    }
}

async fn get_session_status(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let admin_sessions = {
        let s = state.read().unwrap();
        s.admin_sessions.clone()
    };

    let mgr = admin_sessions.read().unwrap();
    if let Some(session) = mgr.sessions.get(&claims.session_id) {
        let action_count = session.actions.len();
        let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64() - session.start_time;
        Ok(Json(serde_json::json!({
            "session_id": claims.session_id,
            "action_count": action_count,
            "elapsed_seconds": elapsed,
        })).into_response())
    } else {
        Ok((axum::http::StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "Session not found" }))).into_response())
    }
}

// ---------------------------------------------------------------------------
// Ledger & Break-glass Endpoints
// ---------------------------------------------------------------------------

async fn get_recent_ledger(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(_claims): axum::extract::Extension<Claims>,
) -> impl IntoResponse {
    let ledger = {
        let s = state.read().unwrap();
        s.ledger.clone()
    };

    let ledger_lock = ledger.lock().await;
    let entries = ledger_lock.get_recent_entries(50);

    Json(entries)
}

#[derive(Deserialize)]
pub struct BreakGlassRequest {
    pub reason: String,
    pub target_ip: String,
}

async fn break_glass(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<BreakGlassRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;

    // Validate target IP address format
    if payload.target_ip.trim().parse::<std::net::IpAddr>().is_err() {
        return Ok((axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "success": false,
            "error": "Invalid target IP address format. Expected valid IPv4 or IPv6 address."
        }))).into_response());
    }

    let ledger = {
        let s = state.read().unwrap();
        s.ledger.clone()
    };

    let mut ledger_lock = ledger.lock().await;
    match ledger_lock.append_break_glass(&claims.user, &payload.reason, &payload.target_ip) {
        Ok(hash) => {
            println!("[🚨] BREAK-GLASS EVENT RECORDED BY {}: {} -> {}", claims.user, payload.reason, payload.target_ip);
            Ok(Json(serde_json::json!({ "success": true, "hash": hash })).into_response())
        },
        Err(e) => {
            Ok((axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response())
        }
    }
}

/// Atomically save alert history to disk by writing to a temporary file, syncing, and renaming.
pub fn save_alert_to_disk_atomic(log_path: &std::path::Path, alert: &Alert) -> Result<(), std::io::Error> {
    use std::fs::File;
    use std::io::{Read, Write};

    let mut history: Vec<Alert> = Vec::new();
    if log_path.exists() {
        if let Ok(mut file) = File::open(log_path) {
            let mut content = String::new();
            if file.read_to_string(&mut content).is_ok() && !content.trim().is_empty() {
                if let Ok(parsed) = serde_json::from_str::<Vec<Alert>>(&content) {
                    history = parsed;
                }
            }
        }
    }

    history.insert(0, alert.clone());
    history.truncate(1000);

    let tmp_path = log_path.with_extension(format!("tmp.{}", std::process::id()));
    let json_str = serde_json::to_string_pretty(&history)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

    let mut file = File::create(&tmp_path)?;
    file.write_all(json_str.as_bytes())?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp_path, log_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admin_role_authorization_sec14() {
        let admin_claims = Claims {
            session_id: "sess_1".into(),
            user: "admin".into(),
            role: "admin".into(),
            exp: 9999999999,
        };
        assert!(verify_admin_role(&admin_claims).is_ok(), "Admin role must be authorized");

        let non_admin_claims = Claims {
            session_id: "sess_2".into(),
            user: "analyst1".into(),
            role: "analyst".into(),
            exp: 9999999999,
        };
        assert!(verify_admin_role(&non_admin_claims).is_err(), "Non-admin role must be denied");

        let empty_role_claims = Claims {
            session_id: "sess_3".into(),
            user: "guest".into(),
            role: "".into(),
            exp: 9999999999,
        };
        assert!(verify_admin_role(&empty_role_claims).is_err(), "Empty role must be denied");
    }

    #[test]
    fn test_admin_credentials_verification_sec02() {
        // Hash for "correct_password" is:
        // sha256("correct_password") = 5f4dcc3b5aa765d61d8327deb882cf992b95d040a8374283ff928645b23a71b3 (for "password")
        std::env::set_var("N3XA_ADMIN_PASSWORD", "test_secure_pass_2026");
        assert!(verify_admin_credentials("admin", "test_secure_pass_2026"), "Matching password must succeed");
        assert!(!verify_admin_credentials("admin", "wrong_password"), "Wrong password must fail");
        assert!(!verify_admin_credentials("attacker", "test_secure_pass_2026"), "Non-admin user must fail");
        std::env::remove_var("N3XA_ADMIN_PASSWORD");
    }

    #[test]
    fn test_atomic_alert_persistence_sec16() {
        let temp_dir = std::env::temp_dir();
        let log_path = temp_dir.join(format!("test_alerts_atomic_{}.json", std::process::id()));

        let alert1 = Alert {
            timestamp: "2026-10-03 12:00:00".into(),
            source_ip: "192.168.1.50".into(),
            dest_ip: "10.0.0.1".into(),
            prediction: "Port Scan".into(),
            confidence: 85.0,
            flags: AlertFlags {
                burst: true,
                high_bandwidth: false,
                anomaly: false,
                zero_day: false,
                behavioral_error: 0.1,
                stage: "Reconnaissance".into(),
            },
        };

        let alert2 = Alert {
            timestamp: "2026-10-03 12:01:00".into(),
            source_ip: "192.168.1.51".into(),
            dest_ip: "10.0.0.1".into(),
            prediction: "Exploit Attempt".into(),
            confidence: 95.0,
            flags: AlertFlags {
                burst: false,
                high_bandwidth: true,
                anomaly: true,
                zero_day: false,
                behavioral_error: 0.8,
                stage: "Exploitation".into(),
            },
        };

        // First write
        assert!(save_alert_to_disk_atomic(&log_path, &alert1).is_ok());
        assert!(log_path.exists(), "Target file must exist after atomic save");

        // Second write (prepends alert2)
        assert!(save_alert_to_disk_atomic(&log_path, &alert2).is_ok());

        // Read and verify contents
        let content = std::fs::read_to_string(&log_path).unwrap();
        let parsed: Vec<Alert> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].source_ip, "192.168.1.51"); // Most recent prepended first
        assert_eq!(parsed[1].source_ip, "192.168.1.50");

        // Verify no leftover temporary files in directory
        let tmp_path = log_path.with_extension(format!("tmp.{}", std::process::id()));
        assert!(!tmp_path.exists(), "Temporary file must not linger after atomic rename");

        let _ = std::fs::remove_file(log_path);
    }
}
