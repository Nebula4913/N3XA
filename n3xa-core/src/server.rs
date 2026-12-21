use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex as StdMutex, OnceLock, RwLock,
};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsAcceptor;
use tower_http::cors::CorsLayer;
use tower_service::Service;
use uuid::Uuid;

use crate::admin_session::AdminSessionManager;
use crate::auth::{AuthError, Claims, JwtConfig};
use crate::brain::Brain;
use crate::flow::FlowManager;
use crate::ledger::MerkleTreeLedger;
use crate::rules::RuleEngineHandle;

const LOGIN_RATE_LIMIT_MAX_ATTEMPTS: usize = 10;
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_RATE_LIMIT_MAX_IPS: usize = 4096;

static ALERT_DISK_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
static LOGIN_RATE_LIMITER: OnceLock<StdMutex<LoginRateLimiter>> = OnceLock::new();

#[derive(Debug, Default)]
struct LoginRateLimiter {
    buckets: HashMap<IpAddr, VecDeque<Instant>>,
}

impl LoginRateLimiter {
    fn prune_bucket(bucket: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&front) = bucket.front() {
            if now.duration_since(front) >= LOGIN_RATE_LIMIT_WINDOW {
                bucket.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_limited(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            Self::prune_bucket(bucket, now);
            let limited = bucket.len() >= LOGIN_RATE_LIMIT_MAX_ATTEMPTS;
            if bucket.is_empty() {
                self.buckets.remove(&ip);
            }
            limited
        } else {
            false
        }
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        // Bound tracked IP table size against distributed DoS memory exhaustion.
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= LOGIN_RATE_LIMIT_MAX_IPS {
            self.buckets.retain(|_, b| {
                Self::prune_bucket(b, now);
                !b.is_empty()
            });
            if self.buckets.len() >= LOGIN_RATE_LIMIT_MAX_IPS {
                if let Some(oldest_ip) = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.back().copied())
                    .map(|(k, _)| *k)
                {
                    self.buckets.remove(&oldest_ip);
                }
            }
        }
        let bucket = self.buckets.entry(ip).or_default();
        Self::prune_bucket(bucket, now);
        if bucket.len() < LOGIN_RATE_LIMIT_MAX_ATTEMPTS * 2 {
            bucket.push_back(now);
        }
    }

    fn clear_ip(&mut self, ip: IpAddr) {
        self.buckets.remove(&ip);
    }
}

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
    #[serde(default)]
    pub reason: String,
    pub flags: AlertFlags,
    #[serde(default)]
    pub triggered_rule_ids: Vec<String>,
    #[serde(default)]
    pub detection_method: String,
    #[serde(default)]
    pub classification_state: String,
    #[serde(default)]
    pub recommended_response: String,
    #[serde(default)]
    pub response_executed: bool,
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
pub struct QuarantineRequest {
    pub ip: String,
    pub reason: Option<String>,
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
    pub auth_store_path: PathBuf,
    pub current_auth_generation: Arc<AtomicU64>,
    pub trusted_proxies: Vec<IpAddr>,
    pub ledger: Arc<Mutex<MerkleTreeLedger>>,
    pub rule_engine: Arc<RuleEngineHandle>,
    pub brain: Option<Arc<Brain>>,
    pub flow_manager: Option<Arc<StdMutex<FlowManager>>>,
}

fn login_limiter() -> &'static StdMutex<LoginRateLimiter> {
    LOGIN_RATE_LIMITER.get_or_init(|| StdMutex::new(LoginRateLimiter::default()))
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
    let (jwt_config, admin_sessions, auth_store_path, current_auth_generation) = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.jwt_config.clone(),
            s.admin_sessions.clone(),
            s.auth_store_path.clone(),
            s.current_auth_generation.clone(),
        )
    };

    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or(AuthError::MissingToken)?;

    if !auth_header.starts_with("Bearer ") {
        return Err(AuthError::MissingToken);
    }

    let token = &auth_header[7..];
    let claims = jwt_config.decode_token(token).map_err(|e| {
        if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature) {
            AuthError::ExpiredToken
        } else {
            AuthError::InvalidToken
        }
    })?;

    // Enforce persisted credential generation so password rotation (or CLI rotation / restart)
    // immediately invalidates all previously issued tokens and sessions.
    let mem_gen = current_auth_generation.load(Ordering::SeqCst);
    let disk_gen = crate::auth::current_admin_auth_generation(Some(&auth_store_path))
        .map_err(|_| AuthError::ExpiredToken)?;
    let active_gen = if disk_gen != mem_gen {
        current_auth_generation.store(disk_gen, Ordering::SeqCst);
        let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
        mgr.invalidate_stale_generations(disk_gen);
        disk_gen
    } else {
        mem_gen
    };

    if claims.auth_gen != active_gen {
        return Err(AuthError::ExpiredToken);
    }

    // Verify session still exists, matches active generation, and has not expired or been terminated
    {
        let mgr = admin_sessions.read().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = mgr.sessions.get(&claims.session_id) else {
            return Err(AuthError::ExpiredToken);
        };
        if sess.auth_generation != active_gen {
            return Err(AuthError::ExpiredToken);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        if mgr.is_expired(sess, now) {
            return Err(AuthError::ExpiredToken);
        }
    }

    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

pub fn resolve_bind_addr() -> String {
    if let Ok(addr) = std::env::var("N3XA_BIND_ADDR") {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let raw_host = std::env::var("N3XA_HOST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let host = if raw_host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        raw_host
    };
    let port = std::env::var("N3XA_PORT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "5000".to_string());
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let t = entry.trim();
        if t.is_empty() {
            continue;
        }
        let ip: IpAddr = t
            .parse()
            .map_err(|_| format!("Invalid IP address '{}' in N3XA_TRUSTED_PROXIES.", t))?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

pub fn resolve_trusted_proxies() -> Vec<IpAddr> {
    std::env::var("N3XA_TRUSTED_PROXIES")
        .ok()
        .and_then(|v| parse_trusted_proxies(&v).ok())
        .unwrap_or_default()
}

/// Determine the client's effective IP address without trusting arbitrary forwarded headers.
/// `X-Forwarded-For` and `X-Real-IP` are completely ignored unless `peer_ip` belongs to
/// explicitly configured `trusted_proxies`.
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &axum::http::HeaderMap,
    trusted_proxies: &[IpAddr],
) -> IpAddr {
    if !trusted_proxies.contains(&peer_ip) {
        return peer_ip;
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let mut parsed_chain = Vec::new();
        for tok in xff.split(',') {
            let trimmed = tok.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                parsed_chain.push(ip);
            }
        }
        // Walk right-to-left skipping known trusted proxy hops to defeat spoofed prefixes
        for ip in parsed_chain.into_iter().rev() {
            if !trusted_proxies.contains(&ip) {
                return ip;
            }
        }
    }

    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            return ip;
        }
    }

    peer_ip
}

#[derive(Clone)]
pub struct ServerTransportConfig {
    pub bind_addr: SocketAddr,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub is_loopback: bool,
    pub is_production: bool,
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

#[allow(deprecated)]
fn tls_ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Pure-Rust ring CryptoProvider avoids native C/cmake builds (aws-lc-sys) while
    // post-quantum cryptography in N3XA is handled explicitly via FIPS 204 ML-DSA-65.
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn load_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    if let Ok(cmeta) = std::fs::symlink_metadata(cert_path) {
        if cmeta.file_type().is_symlink() || !cmeta.is_file() {
            return Err(format!(
                "CRITICAL: TLS certificate path '{}' is a symlink or non-regular file.",
                cert_path.display()
            ));
        }
    }
    crate::security_acl::verify_secret_file_permissions(key_path)?;

    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        format!(
            "Failed reading TLS certificate '{}': {}",
            cert_path.display(),
            e
        )
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "Malformed TLS PEM certificate '{}': {}",
                cert_path.display(),
                e
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "CRITICAL: TLS certificate file '{}' contains zero PEM certificates.",
            cert_path.display()
        ));
    }

    let key_bytes = std::fs::read(key_path).map_err(|e| {
        format!(
            "Failed reading TLS private key '{}': {}",
            key_path.display(),
            e
        )
    })?;
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        format!(
            "CRITICAL: TLS key file '{}' does not contain a valid PEM private key ({}).",
            key_path.display(),
            e
        )
    })?;

    let provider = tls_ring_crypto_provider();
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed configuring TLS protocol versions: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Invalid TLS certificate/key pair: {}", e))?;

    Ok(Arc::new(server_cfg))
}

/// Resolve and fail-closed-validate API bind address + TLS transport policy (`AUD-V101R-002`).
pub fn resolve_server_transport_config() -> Result<ServerTransportConfig, String> {
    let bind_raw = resolve_bind_addr();
    let bind_addr: SocketAddr = bind_raw.parse().map_err(|_| {
        format!(
            "CRITICAL: Invalid server bind address '{}'. Expected IP:PORT (e.g. 127.0.0.1:5000).",
            bind_raw
        )
    })?;
    let is_loopback = bind_addr.ip().is_loopback();
    let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "production".to_string());
    let is_production = !env_mode.trim().eq_ignore_ascii_case("development");
    let allow_loopback_http = env_truthy("N3XA_ALLOW_LOOPBACK_HTTP");

    let cert_env = std::env::var("N3XA_TLS_CERT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let key_env = std::env::var("N3XA_TLS_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let tls = match (cert_env, key_env) {
        (Some(cert), Some(key)) => Some(load_tls_server_config(Path::new(&cert), Path::new(&key))?),
        (Some(_), None) | (None, Some(_)) => {
            return Err(
                "CRITICAL: Both N3XA_TLS_CERT and N3XA_TLS_KEY must be configured together."
                    .to_string(),
            );
        }
        (None, None) => {
            if !is_loopback {
                return Err(format!(
                    "CRITICAL: Refusing plain HTTP on non-loopback address '{}'. Set N3XA_TLS_CERT and N3XA_TLS_KEY, or bind loopback (127.0.0.1) behind a TLS-terminating reverse proxy.",
                    bind_addr
                ));
            }
            if is_production && !allow_loopback_http {
                return Err(format!(
                    "CRITICAL: N3XA_ENV=production on '{}' requires TLS (N3XA_TLS_CERT + N3XA_TLS_KEY) unless N3XA_ALLOW_LOOPBACK_HTTP=true is explicitly configured for a local reverse proxy.",
                    bind_addr
                ));
            }
            None
        }
    };

    if !std::env::var("N3XA_TRUSTED_PROXIES")
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        parse_trusted_proxies(&std::env::var("N3XA_TRUSTED_PROXIES").unwrap_or_default())?;
    }

    Ok(ServerTransportConfig {
        bind_addr,
        tls,
        is_loopback,
        is_production,
    })
}

pub fn build_router(state: Arc<RwLock<SharedState>>) -> Router {
    let default_origins = if std::env::var("N3XA_TLS_CERT")
        .ok()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        "https://localhost:5000,https://127.0.0.1:5000".to_string()
    } else {
        "http://localhost:5000,http://127.0.0.1:5000".to_string()
    };
    let allowed_origins_str = std::env::var("N3XA_ALLOWED_ORIGINS").unwrap_or(default_origins);
    let mut origins = Vec::new();
    for orig in allowed_origins_str.split(',') {
        let trimmed = orig.trim();
        if let Ok(parsed) = trimmed.parse::<axum::http::HeaderValue>() {
            origins.push(parsed);
        }
    }

    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
        ]);

    let public_routes = Router::new()
        .route("/", get(serve_index))
        .route("/api/health", get(get_health))
        .route("/api/auth/login", post(login));

    let protected_routes = Router::new()
        .route("/api/stats", get(get_stats))
        .route("/api/alerts", get(get_alerts))
        .route("/api/rules/status", get(get_rules_status))
        .route("/api/rules/reload", post(reload_rules))
        .route("/api/unblock", post(unblock_ip))
        .route("/api/quarantine", post(quarantine_ip))
        .route("/api/mode", post(set_mode))
        .route("/api/ledger/recent", get(get_recent_ledger))
        .route("/api/admin/action", post(record_admin_action))
        .route("/api/admin/session-status", get(get_session_status))
        .route("/api/admin/change-password", post(change_admin_password))
        .route("/api/admin/logout", post(logout))
        .route("/api/break-glass", post(break_glass))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .with_state(state)
        .layer(cors)
}

pub async fn run_server_with_transport(
    state: Arc<RwLock<SharedState>>,
    transport: ServerTransportConfig,
) {
    let app = build_router(state);
    let bind_addr = transport.bind_addr;

    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "CRITICAL ERROR: Failed to bind server on {}: {}",
                bind_addr, e
            );
            std::process::exit(1);
        }
    };

    if let Some(tls_cfg) = transport.tls {
        println!("Axum TLS server listening on https://{}", bind_addr);
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = tx.send(true);
        });
        if let Err(e) = serve_tls_until_shutdown(listener, tls_cfg, app, rx).await {
            eprintln!("Axum TLS server exited with error: {}", e);
        }
    } else {
        println!(
            "Axum loopback HTTP server listening on http://{} (loopback-only)",
            bind_addr
        );
        if let Err(e) = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        {
            eprintln!("Axum server exited with error: {}", e);
        }
    }
}

pub async fn run_server(state: Arc<RwLock<SharedState>>) {
    let transport = match resolve_server_transport_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    run_server_with_transport(state, transport).await;
}

pub async fn serve_tls_until_shutdown(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let (tcp_stream, remote_addr) = accept_res?;
                let acceptor_c = acceptor.clone();
                let router_c = app.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor_c.accept(tcp_stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = service_fn(move |mut req: axum::http::Request<Incoming>| {
                        let mut svc = router_c.clone();
                        req.extensions_mut().insert(ConnectInfo(remote_addr));
                        async move { svc.call(req.map(axum::body::Body::new)).await }
                    });
                    let _ = Http1Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn get_health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn serve_index() -> impl IntoResponse {
    let candidates = [
        "static/n3xa-dashboard.html",
        "n3xa-core/static/n3xa-dashboard.html",
    ];
    for path in candidates {
        if let Ok(content) = std::fs::read_to_string(path) {
            return Html(content);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                for rel in [
                    "static/n3xa-dashboard.html",
                    "n3xa-core/static/n3xa-dashboard.html",
                ] {
                    let p = dir.join(rel);
                    if let Ok(content) = std::fs::read_to_string(p) {
                        return Html(content);
                    }
                }
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    Html(String::from("<h1>N3XA Dashboard Not Found</h1>"))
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
        anomalies.push("abnormal flow sequence patterns flagged by behavioral analytics");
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
        let cvss = format!("{:.1}", alert.confidence / 10.0);
        parts.push(format!(
            "The latest incident recorded is a '{}' signature originating from source IP {} targeting our gateways (CVSS score: {}).",
            alert.prediction, alert.source_ip, cvss
        ));
    }

    let blocked_count = state.blocked_ips.len();
    if blocked_count > 0 {
        if state.ips_mode {
            parts.push(format!(
                "IPS ACTIVE RESPONSE: Automatically isolated {} offending IP address(es) via native host firewall inbound drop rules.",
                blocked_count
            ));
        } else {
            parts.push(format!(
                "IDS PASSIVE WARNING: {} offending IP address(es) are identified. Enable IPS Mode to automatically execute host firewall drop rules.",
                blocked_count
            ));
        }
    } else if state.ips_mode {
        parts.push("Active IPS state is armed. The host firewall is prepared to immediately quarantine validated threats.".to_string());
    } else {
        parts.push("The boundary agent is running in passive IDS mode. Threat alerts are logged without auto-isolation rule execution.".to_string());
    }

    parts.join(" ")
}

async fn get_stats(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_telemetry_read_role(&claims)?;
    let s = state.read().unwrap_or_else(|e| e.into_inner());
    let narrative = generate_system_narrative(&s);
    Ok(Json(StatsResponse {
        metrics: s.metrics.clone(),
        behavior_indicators: s.behavior_indicators.clone(),
        blocked_ips: s.blocked_ips.clone(),
        ips_mode: s.ips_mode,
        system_narrative: narrative,
    })
    .into_response())
}

async fn get_alerts(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_telemetry_read_role(&claims)?;
    let s = state.read().unwrap_or_else(|e| e.into_inner());
    Ok(Json(s.alerts.clone()).into_response())
}

async fn get_rules_status(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_telemetry_read_role(&claims)?;
    let rule_engine = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.rule_engine.clone()
    };
    let snap = rule_engine.snapshot();
    let protected_count = snap.config.rules.iter().filter(|r| r.protected).count();
    let enabled_count = snap.config.rules.iter().filter(|r| r.enabled).count();
    Ok(Json(serde_json::json!({
        "schemaVersion": snap.config.schema_version,
        "rulesetId": snap.config.ruleset_id,
        "rulesetVersion": snap.config.ruleset_version,
        "sha256": snap.sha256,
        "signatureVerified": snap.signature_verified,
        "verifiedSource": snap.verified_source,
        "totalRules": snap.config.rules.len(),
        "enabledRules": enabled_count,
        "protectedRules": protected_count,
        "loadedAtMs": snap.loaded_at_ms,
    }))
    .into_response())
}

async fn reload_rules(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let (rule_engine, ledger, brain, flow_manager) = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.rule_engine.clone(),
            s.ledger.clone(),
            s.brain.clone(),
            s.flow_manager.clone(),
        )
    };

    let reloaded = {
        let ledger_lock = ledger.lock().await;
        match rule_engine.reload_verified(Some(&*ledger_lock)) {
            Ok(rs) => rs,
            Err(e) => {
                return Ok((
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": e
                    })),
                )
                    .into_response());
            }
        }
    };

    if let Some(fm) = flow_manager {
        let mut guard = fm.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_http_patterns(
            reloaded.config.telemetry.max_payload_inspect_bytes,
            reloaded.config.telemetry.http_sqli_patterns.clone(),
            reloaded.config.telemetry.http_xss_patterns.clone(),
        );
    }

    if let Some(b) = brain {
        let path_str = rule_engine.path().to_string_lossy().to_string();
        let py_res = tokio::task::spawn_blocking(move || b.reload_rules(Some(&path_str))).await;
        if let Ok(Err(e)) = py_res {
            return Ok((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "success": false,
                    "error": format!("Rust rules reloaded, but Python rule reload failed: {}", e)
                })),
            )
                .into_response());
        }
    }

    {
        let mut ledger_lock = ledger.lock().await;
        let _ = ledger_lock.append_key_event(
            "RULE_RELOAD_API",
            &reloaded.config.ruleset_version,
            &format!(
                "Reloaded by {} (sha256={})",
                claims.user,
                &reloaded.sha256[..16.min(reloaded.sha256.len())]
            ),
        );
    }

    Ok(Json(serde_json::json!({
        "success": true,
        "rulesetVersion": reloaded.config.ruleset_version,
        "sha256": reloaded.sha256,
        "signatureVerified": reloaded.signature_verified,
        "totalRules": reloaded.config.rules.len(),
    }))
    .into_response())
}

fn verify_telemetry_read_role(claims: &Claims) -> Result<(), AuthError> {
    if claims.role == "admin" || claims.role == "viewer" {
        Ok(())
    } else {
        Err(AuthError::Forbidden(
            "Insufficient permissions: authenticated SOC role required".to_string(),
        ))
    }
}

fn verify_admin_role(claims: &Claims) -> Result<(), AuthError> {
    if claims.role == "admin" {
        Ok(())
    } else {
        Err(AuthError::Forbidden(
            "Insufficient permissions: administrative role required".to_string(),
        ))
    }
}

async fn unblock_ip(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<UnblockRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;

    let trimmed_ip = payload.ip.trim();
    if trimmed_ip.parse::<std::net::IpAddr>().is_err() {
        return Ok((
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Invalid IP address format. Expected valid IPv4 or IPv6 address."
            })),
        )
            .into_response());
    }

    let removed_any = {
        let mut s = state.write().unwrap_or_else(|e| e.into_inner());
        let before = s.blocked_ips.len();
        s.blocked_ips.retain(|b| b.ip != trimmed_ip);
        before > s.blocked_ips.len()
    };

    if removed_any {
        println!("[🔒] IP UNBLOCKED BY {}: {}", claims.user, trimmed_ip);
        crate::bio_isolation::remove_firewall_rule(trimmed_ip);
    }

    Ok(Json(serde_json::json!({ "success": true })).into_response())
}

async fn quarantine_ip(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<QuarantineRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;

    let trimmed_ip = payload.ip.trim();
    if trimmed_ip.parse::<std::net::IpAddr>().is_err() {
        return Ok((
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Invalid IP address format."
            })),
        )
            .into_response());
    }
    if crate::bio_isolation::is_protected_infrastructure(trimmed_ip) {
        return Ok((
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "success": false,
                "error": "Refusing to quarantine protected infrastructure IP."
            })),
        )
            .into_response());
    }

    let bio = crate::bio_isolation::BioIsolation::new(String::from("blocked_ips.json"));
    let isolated = bio.isolate(trimmed_ip, 1.0).unwrap_or(false);
    if isolated {
        let reason: String = payload
            .reason
            .unwrap_or_else(|| format!("Manual quarantine by {}", claims.user))
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        let mut s = state.write().unwrap_or_else(|e| e.into_inner());
        if !s.blocked_ips.iter().any(|b| b.ip == trimmed_ip) {
            if s.blocked_ips.len() >= 10_000 {
                let excess = s.blocked_ips.len() + 1 - 10_000;
                s.blocked_ips.drain(0..excess);
            }
            s.blocked_ips.push(BlockedIp {
                ip: trimmed_ip.to_string(),
                time: chrono::Local::now().format("%H:%M:%S").to_string(),
                reason,
            });
        }
        Ok(Json(serde_json::json!({ "success": true })).into_response())
    } else {
        Ok((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "success": false,
                "error": "Host firewall rule failed (elevated privileges required)."
            })),
        )
            .into_response())
    }
}

async fn set_mode(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<ModeRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let mut s = state.write().unwrap_or_else(|e| e.into_inner());
    s.ips_mode = payload.ips_mode;
    println!(
        "[⚙️] IPS ACTIVE STATE CHANGED BY {}: {}",
        claims.user, s.ips_mode
    );
    Ok(Json(serde_json::json!({ "success": true })).into_response())
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: Option<String>,
}

async fn login(
    State(state): State<Arc<RwLock<SharedState>>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let peer_ip = connect_info
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (jwt_config, admin_sessions, auth_store_path, current_auth_generation, trusted_proxies) = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.jwt_config.clone(),
            s.admin_sessions.clone(),
            s.auth_store_path.clone(),
            s.current_auth_generation.clone(),
            s.trusted_proxies.clone(),
        )
    };
    let client_ip = extract_client_ip(peer_ip, &headers, &trusted_proxies);
    let now = Instant::now();

    {
        let mut lim = login_limiter().lock().unwrap_or_else(|e| e.into_inner());
        if lim.is_limited(client_ip, now) {
            return (
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "Too many failed authentication attempts from this source. Try again shortly."
                })),
            )
                .into_response();
        }
    }

    let username = payload.username.trim();
    let password = payload.password.unwrap_or_default();

    let session_id = Uuid::new_v4().to_string();
    let issued_token = {
        let _auth_guard = crate::auth::auth_store_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(auth_gen) = crate::auth::verify_admin_and_get_generation_unlocked(
            username,
            &password,
            &auth_store_path,
        ) {
            current_auth_generation.store(auth_gen, Ordering::SeqCst);
            let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
            mgr.invalidate_stale_generations(auth_gen);
            mgr.start_session_with_generation(
                session_id.clone(),
                username.to_string(),
                "admin".to_string(),
                auth_gen,
            );
            jwt_config
                .encode_token(&session_id, username, "admin", auth_gen)
                .ok()
        } else {
            None
        }
    };

    if let Some(token) = issued_token {
        {
            let mut lim = login_limiter().lock().unwrap_or_else(|e| e.into_inner());
            lim.clear_ip(client_ip);
        }
        return Json(serde_json::json!({ "token": token })).into_response();
    } else {
        let mut lim = login_limiter().lock().unwrap_or_else(|e| e.into_inner());
        lim.record_failure(client_ip, now);
    }

    (
        axum::http::StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "Invalid credentials" })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

async fn change_admin_password(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
    Json(payload): Json<ChangePasswordRequest>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let (auth_path, admin_sessions, current_auth_generation, ledger) = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        (
            s.auth_store_path.clone(),
            s.admin_sessions.clone(),
            s.current_auth_generation.clone(),
            s.ledger.clone(),
        )
    };

    let (rotate_res, invalidated_sessions) = {
        let _auth_guard = crate::auth::auth_store_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let res = crate::auth::rotate_admin_password_with_generation_locked(
            &auth_path,
            &claims.user,
            &payload.current_password,
            &payload.new_password,
        );
        let invalidated = if let Ok(rot) = res {
            current_auth_generation.store(rot.session_generation, Ordering::SeqCst);
            let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
            mgr.invalidate_all_sessions()
        } else {
            0
        };
        (res, invalidated)
    };

    match rotate_res {
        Ok(rot) => {
            let mut ledger_lock = ledger.lock().await;
            let _ = ledger_lock.append_key_event(
                "ADMIN_PASSWORD_ROTATED",
                &claims.user,
                &format!(
                    "rotation_count={} session_generation={} sessions_invalidated={}",
                    rot.rotation_count, rot.session_generation, invalidated_sessions
                ),
            );
            Ok(Json(serde_json::json!({
                "success": true,
                "rotationCount": rot.rotation_count,
                "sessionGeneration": rot.session_generation,
                "sessionsInvalidated": invalidated_sessions
            }))
            .into_response())
        }
        Err(msg) => {
            let status = if msg.contains("incorrect") {
                axum::http::StatusCode::UNAUTHORIZED
            } else {
                axum::http::StatusCode::BAD_REQUEST
            };
            Ok((
                status,
                Json(serde_json::json!({ "success": false, "error": msg })),
            )
                .into_response())
        }
    }
}

async fn logout(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let admin_sessions = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.admin_sessions.clone()
    };
    let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
    mgr.end_session(&claims.session_id);
    Ok(Json(serde_json::json!({ "success": true })).into_response())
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
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.admin_sessions.clone()
    };

    let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
    if mgr.record_action(
        &claims.session_id,
        payload.action_type,
        payload.description,
        payload.bytes,
    ) {
        Ok(Json(serde_json::json!({ "success": true })).into_response())
    } else {
        Ok((
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "success": false, "error": "Session not found or expired" })),
        )
            .into_response())
    }
}

async fn get_session_status(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let admin_sessions = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.admin_sessions.clone()
    };

    let mgr = admin_sessions.read().unwrap_or_else(|e| e.into_inner());
    if let Some(session) = mgr.sessions.get(&claims.session_id) {
        let action_count = session.actions.len();
        let elapsed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
            - session.start_time;
        Ok(Json(serde_json::json!({
            "session_id": claims.session_id,
            "action_count": action_count,
            "elapsed_seconds": elapsed,
        }))
        .into_response())
    } else {
        Ok((
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Session not found" })),
        )
            .into_response())
    }
}

async fn get_recent_ledger(
    State(state): State<Arc<RwLock<SharedState>>>,
    axum::extract::Extension(claims): axum::extract::Extension<Claims>,
) -> Result<Response, AuthError> {
    verify_admin_role(&claims)?;
    let ledger = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.ledger.clone()
    };

    let ledger_lock = ledger.lock().await;
    let entries = ledger_lock.get_recent_entries(50);
    Ok(Json(entries).into_response())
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

    if payload
        .target_ip
        .trim()
        .parse::<std::net::IpAddr>()
        .is_err()
    {
        return Ok((
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "Invalid target IP address format. Expected valid IPv4 or IPv6 address."
            })),
        )
            .into_response());
    }

    let ledger = {
        let s = state.read().unwrap_or_else(|e| e.into_inner());
        s.ledger.clone()
    };

    let mut ledger_lock = ledger.lock().await;
    match ledger_lock.append_break_glass(&claims.user, &payload.reason, &payload.target_ip) {
        Ok(hash) => {
            println!(
                "[🚨] BREAK-GLASS EVENT RECORDED BY {}: {} -> {}",
                claims.user, payload.reason, payload.target_ip
            );
            Ok(Json(serde_json::json!({ "success": true, "hash": hash })).into_response())
        }
        Err(e) => Ok((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response()),
    }
}

/// Atomically save alert history to disk under mutex & O_NOFOLLOW protection.
pub fn save_alert_to_disk_atomic(
    log_path: &std::path::Path,
    alert: &Alert,
) -> Result<(), std::io::Error> {
    use std::fs::File;
    use std::io::Read;

    let lock = ALERT_DISK_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    let mut history: Vec<Alert> = Vec::new();
    if log_path.exists() {
        if let Ok(meta) = std::fs::symlink_metadata(log_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(std::io::Error::other(format!(
                    "Refusing symlink or non-regular alert log '{}'",
                    log_path.display()
                )));
            }
        }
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

    let json_str =
        serde_json::to_string_pretty(&history).map_err(|e| std::io::Error::other(e.to_string()))?;

    crate::security_acl::write_restricted_atomic(log_path, json_str.as_bytes(), false, false)
        .map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::util::ServiceExt;

    type TestSharedStateWithPw = ((Arc<RwLock<SharedState>>, Arc<JwtConfig>), Option<String>);

    fn build_test_shared_state(
        dir: &std::path::Path,
    ) -> (Arc<RwLock<SharedState>>, Arc<JwtConfig>) {
        build_test_shared_state_with_pw(dir, true).0
    }

    fn build_test_shared_state_with_pw(
        dir: &std::path::Path,
        reset_auth: bool,
    ) -> TestSharedStateWithPw {
        crate::security_acl::ensure_secure_dir(dir).unwrap();
        let auth_store_path = dir.join("n3xa_auth.json");
        let generated_pw = if reset_auth || !auth_store_path.exists() {
            Some(
                crate::auth::init_random_admin_password_at(&auth_store_path)
                    .unwrap()
                    .to_string(),
            )
        } else {
            None
        };
        let auth_gen =
            crate::auth::current_admin_auth_generation(Some(&auth_store_path)).unwrap_or(1);

        let ledger_path = dir.join("ledger.log");
        let ledger = MerkleTreeLedger::try_new(ledger_path.to_string_lossy().to_string()).unwrap();
        let ruleset = crate::rules::CompiledRuleSet::load_verified(
            std::path::Path::new("rules/default_rules.toml"),
            Some(&ledger),
        )
        .unwrap();
        let rule_engine = Arc::new(RuleEngineHandle::new(
            std::path::PathBuf::from("rules/default_rules.toml"),
            ruleset,
        ));
        let jwt_config = Arc::new(JwtConfig::new().unwrap());
        let state = Arc::new(RwLock::new(SharedState {
            metrics: Metrics {
                threat_confidence: 12.5,
                anomaly_status: "Normal".into(),
                traffic_state: "Low".into(),
                zero_day_indicator: "None".into(),
                kill_chain_stage: "Normal".into(),
            },
            behavior_indicators: BehaviorIndicators {
                packet_flood: false,
                high_bandwidth: false,
                abnormal_flow: false,
            },
            blocked_ips: Vec::new(),
            alerts: Vec::new(),
            ips_mode: false,
            jwt_config: jwt_config.clone(),
            admin_sessions: Arc::new(RwLock::new(AdminSessionManager::new())),
            auth_store_path,
            current_auth_generation: Arc::new(AtomicU64::new(auth_gen)),
            trusted_proxies: Vec::new(),
            ledger: Arc::new(Mutex::new(ledger)),
            rule_engine,
            brain: None,
            flow_manager: None,
        }));
        ((state, jwt_config), generated_pw)
    }

    #[test]
    fn test_admin_role_authorization_sec14() {
        let admin_claims = Claims {
            session_id: "sess_1".into(),
            user: "admin".into(),
            role: "admin".into(),
            auth_gen: 1,
            iss: crate::auth::JWT_ISSUER.into(),
            aud: crate::auth::JWT_AUDIENCE.into(),
            sub: "admin".into(),
            exp: 9999999999,
        };
        assert!(verify_admin_role(&admin_claims).is_ok());
        assert!(verify_telemetry_read_role(&admin_claims).is_ok());

        let viewer_claims = Claims {
            session_id: "sess_v".into(),
            user: "soc_viewer".into(),
            role: "viewer".into(),
            auth_gen: 1,
            iss: crate::auth::JWT_ISSUER.into(),
            aud: crate::auth::JWT_AUDIENCE.into(),
            sub: "soc_viewer".into(),
            exp: 9999999999,
        };
        assert!(verify_telemetry_read_role(&viewer_claims).is_ok());
        assert!(verify_admin_role(&viewer_claims).is_err());

        let non_admin_claims = Claims {
            session_id: "sess_2".into(),
            user: "analyst1".into(),
            role: "analyst".into(),
            auth_gen: 1,
            iss: crate::auth::JWT_ISSUER.into(),
            aud: crate::auth::JWT_AUDIENCE.into(),
            sub: "analyst1".into(),
            exp: 9999999999,
        };
        assert!(verify_admin_role(&non_admin_claims).is_err());
        assert!(verify_telemetry_read_role(&non_admin_claims).is_err());
    }

    #[tokio::test]
    async fn test_telemetry_endpoints_require_auth_aud_v101_004() {
        let dir = std::path::PathBuf::from(format!("target/test_srv_auth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (state, jwt_config) = {
            let _guard = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::set_var("N3XA_ENV", "development");
            std::env::set_var(
                "N3XA_JWT_SECRET",
                "n3xa-unit-test-placeholder-jwt-signing-value-2026",
            );
            build_test_shared_state(&dir)
        };
        let app = build_router(state.clone());

        // 1. Public /api/health remains accessible without auth and stays minimal
        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        // 2. /api/stats, /api/alerts, and /api/rules/status MUST reject unauthenticated requests
        for uri in ["/api/stats", "/api/alerts", "/api/rules/status"] {
            let unauth = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                unauth.status(),
                StatusCode::UNAUTHORIZED,
                "{} must require auth",
                uri
            );
        }

        // 3. Valid admin session token grants telemetry read access, wrong role is 403
        let sid_admin = "sess-admin-test".to_string();
        let sid_bad = "sess-bad-test".to_string();
        {
            let s = state.read().unwrap();
            let mut mgr = s.admin_sessions.write().unwrap();
            mgr.start_session_with_generation(sid_admin.clone(), "admin".into(), "admin".into(), 1);
            mgr.start_session_with_generation(sid_bad.clone(), "rogue".into(), "guest".into(), 1);
        }
        let admin_tok = jwt_config
            .encode_token(&sid_admin, "admin", "admin", 1)
            .unwrap();
        let bad_tok = jwt_config
            .encode_token(&sid_bad, "rogue", "guest", 1)
            .unwrap();

        let ok_stats = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {}", admin_tok),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_stats.status(), StatusCode::OK);

        let forbidden_alerts = app
            .oneshot(
                Request::builder()
                    .uri("/api/alerts")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {}", bad_tok),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_alerts.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_login_rate_limiter_per_ip_bounded_and_concurrent_aud_v101_005() {
        let mut lim = LoginRateLimiter::default();
        let t0 = Instant::now();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let legitimate_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25));

        for _ in 0..LOGIN_RATE_LIMIT_MAX_ATTEMPTS {
            assert!(!lim.is_limited(attacker_ip, t0));
            lim.record_failure(attacker_ip, t0);
        }
        assert!(
            lim.is_limited(attacker_ip, t0),
            "Repeated failures must rate-limit source IP"
        );
        assert!(
            !lim.is_limited(legitimate_ip, t0),
            "One attacking IP must NOT exhaust rate limit for other IPs"
        );

        // Expiration: after window passes, attacker_ip bucket expires cleanly
        let after_win = t0 + LOGIN_RATE_LIMIT_WINDOW + Duration::from_secs(1);
        assert!(!lim.is_limited(attacker_ip, after_win));

        // Bounded memory under 5,000 distributed IPs
        for i in 0..5000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC633_0000 + i));
            lim.record_failure(ip, after_win);
        }
        assert!(
            lim.buckets.len() <= LOGIN_RATE_LIMIT_MAX_IPS,
            "Limiter state exceeded max cap: {}",
            lim.buckets.len()
        );

        // Concurrent thread safety smoke test
        let shared = Arc::new(StdMutex::new(LoginRateLimiter::default()));
        let mut handles = Vec::new();
        for tid in 0..8u8 {
            let c = Arc::clone(&shared);
            handles.push(std::thread::spawn(move || {
                let now = Instant::now();
                let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, tid));
                for _ in 0..15 {
                    let mut g = c.lock().unwrap();
                    let _ = g.is_limited(ip, now);
                    g.record_failure(ip, now);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn test_atomic_alert_persistence_sec16() {
        let dir = format!("target/test_alerts_atomic_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();
        let log_path = Path::new(&dir).join("alerts_history.json");

        let alert1 = Alert {
            timestamp: "2026-10-03 12:00:00".into(),
            source_ip: "192.168.1.50".into(),
            dest_ip: "10.0.0.1".into(),
            prediction: "Port Scan".into(),
            confidence: 85.0,
            reason: "Test reason 1".into(),
            flags: AlertFlags {
                burst: true,
                high_bandwidth: false,
                anomaly: false,
                zero_day: false,
                behavioral_error: 0.1,
                stage: "Reconnaissance".into(),
            },
            triggered_rule_ids: vec!["BEH-SCAN-SYN-001".into()],
            detection_method: "declarative_rule".into(),
            classification_state: "MALICIOUS".into(),
            recommended_response: "isolate".into(),
            response_executed: false,
        };

        let alert2 = Alert {
            timestamp: "2026-10-03 12:01:00".into(),
            source_ip: "192.168.1.51".into(),
            dest_ip: "10.0.0.1".into(),
            prediction: "Exploit Attempt".into(),
            confidence: 95.0,
            reason: "Test reason 2".into(),
            flags: AlertFlags {
                burst: false,
                high_bandwidth: true,
                anomaly: true,
                zero_day: false,
                behavioral_error: 0.8,
                stage: "Exploitation".into(),
            },
            triggered_rule_ids: vec!["ML-XGB-CLASS-001".into()],
            detection_method: "hybrid_rule_plus_ml".into(),
            classification_state: "MALICIOUS".into(),
            recommended_response: "isolate".into(),
            response_executed: true,
        };

        assert!(save_alert_to_disk_atomic(&log_path, &alert1).is_ok());
        assert!(save_alert_to_disk_atomic(&log_path, &alert2).is_ok());

        let content = std::fs::read_to_string(&log_path).unwrap();
        let parsed: Vec<Alert> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].source_ip, "192.168.1.51");
        assert_eq!(parsed[1].source_ip, "192.168.1.50");
        assert_eq!(parsed[0].reason, "Test reason 2");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_password_change_invalidates_sessions_immediately_and_persists_aud_v101r_002() {
        let dir = std::path::PathBuf::from(format!("target/test_srv_pwrot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ((state, _jwt), init_pw_opt) = {
            let _guard = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::set_var("N3XA_ENV", "development");
            std::env::set_var(
                "N3XA_JWT_SECRET",
                "n3xa-unit-test-placeholder-jwt-signing-value-2026",
            );
            std::env::remove_var("N3XA_ADMIN_PASSWORD");
            std::env::remove_var("N3XA_ADMIN_PASSWORD_HASH");
            build_test_shared_state_with_pw(&dir, true)
        };
        let init_pw = init_pw_opt.unwrap();
        let app = build_router(state.clone());

        // 1. Login twice to get two concurrent valid sessions under generation 1
        let login_body1 =
            serde_json::json!({ "username": "admin", "password": init_pw }).to_string();
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(login_body1.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let tok1_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp1.into_body(), 10240)
                .await
                .unwrap(),
        )
        .unwrap();
        let tok1 = tok1_json["token"].as_str().unwrap().to_string();

        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(login_body1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let tok2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp2.into_body(), 10240)
                .await
                .unwrap(),
        )
        .unwrap();
        let tok2 = tok2_json["token"].as_str().unwrap().to_string();

        // Both tokens work prior to password rotation
        for t in [&tok1, &tok2] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/stats")
                        .header(axum::http::header::AUTHORIZATION, format!("Bearer {}", t))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        // 2. Concurrent requests + password rotation
        let new_pw = "N3w-Sup3r-Secur3!Pass#2026";
        let rot_body = serde_json::json!({
            "currentPassword": init_pw,
            "newPassword": new_pw
        })
        .to_string();
        let app_clone = app.clone();
        let t2_clone = tok2.clone();
        let probe_handle = tokio::spawn(async move {
            for _ in 0..8 {
                let _ = app_clone
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/api/stats")
                            .header(
                                axum::http::header::AUTHORIZATION,
                                format!("Bearer {}", t2_clone),
                            )
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let rot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/admin/change-password")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {}", tok1),
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(rot_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_resp.status(), StatusCode::OK);
        let _ = probe_handle.await;

        // 3. BOTH pre-change tokens MUST immediately be rejected as Unauthorized
        for old_tok in [&tok1, &tok2] {
            let denied = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/stats")
                        .header(
                            axum::http::header::AUTHORIZATION,
                            format!("Bearer {}", old_tok),
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                denied.status(),
                StatusCode::UNAUTHORIZED,
                "Pre-rotation token must be rejected immediately after password change"
            );
        }

        // 4. Re-login with new password issues generation 2 session and succeeds
        let login_new = serde_json::json!({ "username": "admin", "password": new_pw }).to_string();
        let new_login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(login_new.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new_login_resp.status(), StatusCode::OK);
        let tok3_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(new_login_resp.into_body(), 10240)
                .await
                .unwrap(),
        )
        .unwrap();
        let tok3 = tok3_json["token"].as_str().unwrap().to_string();

        let ok_new = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {}", tok3),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_new.status(), StatusCode::OK);

        // 5. Simulate daemon restart (fresh SharedState pointing to the same persisted auth store)
        let ((restarted_state, restarted_jwt), _) = {
            let _guard = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::set_var("N3XA_ENV", "development");
            std::env::set_var(
                "N3XA_JWT_SECRET",
                "n3xa-unit-test-placeholder-jwt-signing-value-2026",
            );
            build_test_shared_state_with_pw(&dir, false)
        };
        assert_eq!(
            restarted_state
                .read()
                .unwrap()
                .current_auth_generation
                .load(Ordering::SeqCst),
            2
        );
        // Even if an attacker could somehow replay a gen-1 session ID into a restarted daemon, gen mismatch fails
        let old_claims = restarted_jwt.decode_token(&tok1).unwrap();
        {
            let s = restarted_state.read().unwrap();
            let mut mgr = s.admin_sessions.write().unwrap();
            mgr.start_session_with_generation(
                old_claims.session_id.clone(),
                "admin".into(),
                "admin".into(),
                1,
            );
        }
        let restarted_app = build_router(restarted_state);
        let denied_after_restart = restarted_app
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {}", tok1),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied_after_restart.status(), StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn build_test_p256_x509(
        serial_byte: u8,
        issuer_cn: &[u8],
        subject_cn: &[u8],
        subject_pub_raw: &[u8],
        is_ca: bool,
        issuer_signer: &ring::signature::EcdsaKeyPair,
        rng: &ring::rand::SystemRandom,
    ) -> Vec<u8> {
        use ring::signature::KeyPair;
        let _ = issuer_signer.public_key();
        let oid_ecdsa_sha256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let oid_ec_pk: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let oid_p256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let oid_cn: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
        let oid_bc: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
        let oid_san: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
        let oid_ku: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
        let oid_eku: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
        let oid_srv_auth: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

        let sig_alg = der_wrap(0x30, oid_ecdsa_sha256);
        let mk_name = |cn: &[u8]| {
            let cn_val = der_wrap(0x0c, cn);
            let rdn = der_wrap(0x31, &der_wrap(0x30, &[oid_cn, &cn_val].concat()));
            der_wrap(0x30, &rdn)
        };
        let issuer_name = mk_name(issuer_cn);
        let subject_name = mk_name(subject_cn);

        let not_before = der_wrap(0x17, b"250101000000Z");
        let not_after = der_wrap(0x17, b"491231235959Z");
        let validity = der_wrap(0x30, &[not_before, not_after].concat());

        let spki_alg = der_wrap(0x30, &[oid_ec_pk, oid_p256].concat());
        let mut pk_bits = vec![0x00];
        pk_bits.extend_from_slice(subject_pub_raw);
        let spki = der_wrap(0x30, &[spki_alg, der_wrap(0x03, &pk_bits)].concat());

        let exts_seq = if is_ca {
            let bc_val = der_wrap(0x04, &der_wrap(0x30, &[0x01, 0x01, 0xff]));
            let ext_bc = der_wrap(0x30, &[oid_bc, &[0x01, 0x01, 0xff], &bc_val].concat());
            let ku_val = der_wrap(0x04, &der_wrap(0x03, &[0x02, 0x84]));
            let ext_ku = der_wrap(0x30, &[oid_ku, &[0x01, 0x01, 0xff], &ku_val].concat());
            der_wrap(0x30, &[ext_bc, ext_ku].concat())
        } else {
            let bc_val = der_wrap(0x04, &der_wrap(0x30, &[]));
            let ext_bc = der_wrap(0x30, &[oid_bc, &[0x01, 0x01, 0xff], &bc_val].concat());
            let ku_val = der_wrap(0x04, &der_wrap(0x03, &[0x07, 0x80]));
            let ext_ku = der_wrap(0x30, &[oid_ku, &[0x01, 0x01, 0xff], &ku_val].concat());
            let eku_val = der_wrap(0x04, &der_wrap(0x30, oid_srv_auth));
            let ext_eku = der_wrap(0x30, &[oid_eku, &eku_val].concat());
            let san_dns = der_wrap(0x82, b"localhost");
            let san_ip = der_wrap(0x87, &[127, 0, 0, 1]);
            let san_val = der_wrap(0x04, &der_wrap(0x30, &[san_dns, san_ip].concat()));
            let ext_san = der_wrap(0x30, &[oid_san, &san_val].concat());
            der_wrap(0x30, &[ext_bc, ext_ku, ext_eku, ext_san].concat())
        };
        let exts = der_wrap(0xa3, &exts_seq);

        let version = der_wrap(0xa0, &[0x02, 0x01, 0x02]);
        let serial = vec![0x02, 0x01, serial_byte];
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer_name);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject_name);
        tbs_body.extend_from_slice(&spki);
        tbs_body.extend_from_slice(&exts);
        let tbs = der_wrap(0x30, &tbs_body);

        let sig = issuer_signer.sign(rng, &tbs).unwrap();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig.as_ref());
        der_wrap(0x30, &[tbs, sig_alg, der_wrap(0x03, &sig_bits)].concat())
    }

    fn generate_test_self_signed_p256_pem() -> (String, String, CertificateDer<'static>) {
        use base64::Engine;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let rng = ring::rand::SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();
        let ca_der = build_test_p256_x509(
            1,
            b"N3XA Test Root CA",
            b"N3XA Test Root CA",
            ca_kp.public_key().as_ref(),
            true,
            &ca_kp,
            &rng,
        );

        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();
        let leaf_der = build_test_p256_x509(
            2,
            b"N3XA Test Root CA",
            b"localhost",
            leaf_kp.public_key().as_ref(),
            false,
            &ca_kp,
            &rng,
        );

        let b64 = base64::engine::general_purpose::STANDARD;
        let cert_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64.encode(&leaf_der)
        );
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            b64.encode(leaf_pkcs8.as_ref())
        );
        (cert_pem, key_pem, CertificateDer::from(ca_der))
    }

    fn clear_transport_env() {
        for k in [
            "N3XA_ENV",
            "N3XA_HOST",
            "N3XA_PORT",
            "N3XA_BIND_ADDR",
            "N3XA_TLS_CERT",
            "N3XA_TLS_KEY",
            "N3XA_ALLOW_LOOPBACK_HTTP",
            "N3XA_TRUSTED_PROXIES",
        ] {
            std::env::remove_var(k);
        }
    }

    #[test]
    fn test_tls_exposure_policy_and_invalid_certs_fail_closed_aud_v101r_002() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = format!("target/test_srv_tls_cfg_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();
        clear_transport_env();

        // 1. Loopback HTTP allowed explicitly in development mode
        std::env::set_var("N3XA_ENV", "development");
        std::env::set_var("N3XA_HOST", "127.0.0.1");
        std::env::set_var("N3XA_PORT", "5055");
        let dev_loop = resolve_server_transport_config().unwrap();
        assert!(dev_loop.is_loopback);
        assert!(dev_loop.tls.is_none());

        // 2. Non-loopback HTTP MUST fail closed in both development and production
        std::env::set_var("N3XA_HOST", "0.0.0.0");
        assert!(resolve_server_transport_config().is_err());
        std::env::set_var("N3XA_ALLOW_LOOPBACK_HTTP", "true");
        assert!(resolve_server_transport_config().is_err());
        std::env::set_var("N3XA_ENV", "production");
        assert!(resolve_server_transport_config().is_err());
        std::env::remove_var("N3XA_ALLOW_LOOPBACK_HTTP");

        // 3. Production mode on loopback WITHOUT TLS and without opt-in fails closed
        std::env::set_var("N3XA_HOST", "127.0.0.1");
        assert!(resolve_server_transport_config().is_err());

        // 4. Valid cert + 0600 key enables non-loopback HTTPS cleanly
        let (cert_pem, key_pem, _der) = generate_test_self_signed_p256_pem();
        let cert_path = Path::new(&dir).join("server.crt");
        let key_path = Path::new(&dir).join("server.key");
        crate::security_acl::write_restricted_atomic(&cert_path, cert_pem.as_bytes(), false, false)
            .unwrap();
        crate::security_acl::write_restricted_atomic(&key_path, key_pem.as_bytes(), true, false)
            .unwrap();

        std::env::set_var("N3XA_HOST", "0.0.0.0");
        std::env::set_var("N3XA_TLS_CERT", &cert_path);
        std::env::set_var("N3XA_TLS_KEY", &key_path);
        let https_cfg = resolve_server_transport_config().unwrap();
        assert!(!https_cfg.is_loopback);
        assert!(https_cfg.tls.is_some());

        // 5. Invalid cert or permissive key fails closed
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(resolve_server_transport_config().is_err());
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let bad_cert = Path::new(&dir).join("bad.crt");
        crate::security_acl::write_restricted_atomic(&bad_cert, b"not-a-pem-cert", false, false)
            .unwrap();
        std::env::set_var("N3XA_TLS_CERT", &bad_cert);
        assert!(resolve_server_transport_config().is_err());

        clear_transport_env();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_live_tls_handshake_and_proxy_header_anti_spoofing_aud_v101r_002() {
        let dir = format!("target/test_srv_https_live_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let ((state, _jwt), init_pw_opt) = {
            let _guard = crate::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            clear_transport_env();
            std::env::set_var("N3XA_ENV", "development");
            std::env::set_var(
                "N3XA_JWT_SECRET",
                "n3xa-unit-test-placeholder-jwt-signing-value-2026",
            );
            build_test_shared_state_with_pw(Path::new(&dir), true)
        };
        let init_pw = init_pw_opt.unwrap();

        // Unit check: X-Forwarded-For & X-Real-IP anti-spoofing
        let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
        let trusted_proxy = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let mut hdrs = axum::http::HeaderMap::new();
        hdrs.insert("x-forwarded-for", "8.8.8.8, 203.0.113.77".parse().unwrap());
        hdrs.insert("x-real-ip", "1.1.1.1".parse().unwrap());

        // Arbitrary client cannot spoof XFF/X-Real-IP when trusted_proxies is empty or doesn't contain peer
        assert_eq!(
            extract_client_ip(untrusted_peer, &hdrs, &[trusted_proxy]),
            untrusted_peer
        );
        assert_eq!(extract_client_ip(trusted_proxy, &hdrs, &[]), trusted_proxy);
        // Only a trusted proxy uses right-most untrusted XFF hop (defeating spoofed leftmost "8.8.8.8")
        assert_eq!(
            extract_client_ip(trusted_proxy, &hdrs, &[trusted_proxy]),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
        );

        // Live HTTPS handshake + authenticated request via tokio-rustls
        let (cert_pem, key_pem, cert_der) = generate_test_self_signed_p256_pem();
        let cert_path = Path::new(&dir).join("live.crt");
        let key_path = Path::new(&dir).join("live.key");
        crate::security_acl::write_restricted_atomic(&cert_path, cert_pem.as_bytes(), false, false)
            .unwrap();
        crate::security_acl::write_restricted_atomic(&key_path, key_pem.as_bytes(), true, false)
            .unwrap();
        let tls_cfg = load_tls_server_config(&cert_path, &key_path).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(state);
        let (tx, rx) = watch::channel(false);
        let srv_handle = tokio::spawn(async move {
            let _ = serve_tls_until_shutdown(listener, tls_cfg, app, rx).await;
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(tls_ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let login_json =
            serde_json::json!({ "username": "admin", "password": init_pw }).to_string();
        let req_bytes = format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            port,
            login_json.len(),
            login_json
        );
        tls_stream.write_all(req_bytes.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        tls_stream.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "Expected HTTP/1.1 200 OK over TLS, got:\n{}",
            resp_str
        );
        assert!(resp_str.contains("\"token\""));

        let _ = tx.send(true);
        let _ = srv_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
