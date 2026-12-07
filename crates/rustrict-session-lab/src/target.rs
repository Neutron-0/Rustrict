use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use parking_lot::RwLock;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::tls_cert::generate_ephemeral_lab_cert;

pub const SYNTHETIC_TOKEN_PREFIX: &str = "RUSTRICT_LAB_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabProfile {
    Insecure,
    Hardened,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabBindConfig {
    pub bind_ip: IpAddr,
    pub port: u16,
    pub allow_lab_network: bool,
}

impl Default for LabBindConfig {
    fn default() -> Self {
        Self {
            bind_ip: "127.0.0.1".parse().unwrap(),
            port: 0,
            allow_lab_network: false,
        }
    }
}

/// Enforces loopback isolation unless an explicit isolated lab-network bind is configured.
pub fn validate_bind_scope(cfg: &LabBindConfig) -> Result<(), String> {
    if cfg.bind_ip.is_loopback() {
        return Ok(());
    }
    if !cfg.allow_lab_network {
        return Err(format!(
            "Refusing to bind Session Lab to non-loopback address {} without explicit allow_lab_network=true",
            cfg.bind_ip
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct LabTargetConfig {
    pub bind_cfg: LabBindConfig,
    pub session_ttl_ms: u64,
    pub allowed_origin: Option<String>,
}

impl Default for LabTargetConfig {
    fn default() -> Self {
        Self {
            bind_cfg: LabBindConfig::default(),
            session_ttl_ms: 300_000,
            allowed_origin: None,
        }
    }
}

#[derive(Clone)]
struct SessionEntry {
    username: String,
    csrf_token: String,
    family_id: String,
    expires_at_ms: u64,
    active: bool,
}

#[derive(Clone)]
struct TicketEntry {
    session_token: String,
    origin: Option<String>,
    expires_at_ms: u64,
    used: bool,
}

#[derive(Clone)]
struct TargetState {
    profile: LabProfile,
    session_ttl_ms: u64,
    allowed_origin: Option<String>,
    sessions: Arc<RwLock<HashMap<String, SessionEntry>>>,
    /// Maps revoked/rotated token -> family_id so replay triggers reuse detection & family revocation.
    revoked_tokens: Arc<RwLock<HashMap<String, String>>>,
    tickets: Arc<RwLock<HashMap<String, TicketEntry>>>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct SyntheticTargetHandle {
    pub addr: SocketAddr,
    pub profile: LabProfile,
    pub scheme: &'static str,
    cert_der: Option<Vec<u8>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl SyntheticTargetHandle {
    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.addr)
    }

    pub fn effective_scheme(&self) -> &'static str {
        self.scheme
    }

    pub fn cert_der(&self) -> Option<&[u8]> {
        self.cert_der.as_deref()
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for SyntheticTargetHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_synthetic_target(
    profile: LabProfile,
    bind_cfg: LabBindConfig,
) -> Result<SyntheticTargetHandle, String> {
    start_synthetic_target_with_config(
        profile,
        LabTargetConfig {
            bind_cfg,
            ..Default::default()
        },
    )
    .await
}

pub async fn start_synthetic_target_with_config(
    profile: LabProfile,
    cfg: LabTargetConfig,
) -> Result<SyntheticTargetHandle, String> {
    let bind_cfg = cfg.bind_cfg;
    validate_bind_scope(&bind_cfg)?;
    let addr = SocketAddr::new(bind_cfg.bind_ip, bind_cfg.port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind synthetic target: {}", e))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let state = Arc::new(TargetState {
        profile,
        session_ttl_ms: cfg.session_ttl_ms,
        allowed_origin: cfg.allowed_origin,
        sessions: Arc::new(RwLock::new(HashMap::new())),
        revoked_tokens: Arc::new(RwLock::new(HashMap::new())),
        tickets: Arc::new(RwLock::new(HashMap::new())),
    });

    let app = Router::new()
        .route("/auth/login", post(handle_login))
        .route("/auth/me", get(handle_me))
        .route("/auth/rotate", post(handle_rotate))
        .route("/auth/logout", post(handle_logout))
        .route("/auth/revoke", post(handle_revoke))
        .route("/auth/ticket", post(handle_issue_ticket))
        .route("/auth/redeem-ticket", post(handle_redeem_ticket))
        .route("/account/action", post(handle_action))
        .with_state(state);

    let (tx, mut rx) = oneshot::channel::<()>();

    match profile {
        LabProfile::Insecure => {
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            });
            Ok(SyntheticTargetHandle {
                addr: local_addr,
                profile,
                scheme: "http",
                cert_der: None,
                shutdown_tx: Some(tx),
            })
        }
        LabProfile::Hardened => {
            let extra_ip = if bind_cfg.bind_ip.is_loopback() {
                None
            } else {
                Some(bind_cfg.bind_ip)
            };
            let cert = generate_ephemeral_lab_cert(extra_ip)?;
            let cert_der = cert.cert_der.clone();

            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config failed: {}", e))?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.cert_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pkcs8_der)),
                )
                .map_err(|e| format!("Failed to configure TLS server cert: {}", e))?;

            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept_res = listener.accept() => {
                            let Ok((tcp_stream, _peer)) = accept_res else {
                                break;
                            };
                            let acceptor = acceptor.clone();
                            let app = app.clone();
                            tokio::spawn(async move {
                                let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                                    return;
                                };
                                let io = TokioIo::new(tls_stream);
                                let hyper_svc = TowerToHyperService::new(
                                    tower::service_fn(move |req: axum::http::Request<hyper::body::Incoming>| {
                                        let mut app = app.clone();
                                        let req = req.map(axum::body::Body::new);
                                        async move { app.call(req).await }
                                    })
                                );
                                let _ = HyperAutoBuilder::new(TokioExecutor::new())
                                    .serve_connection(io, hyper_svc)
                                    .await;
                            });
                        }
                    }
                }
            });

            Ok(SyntheticTargetHandle {
                addr: local_addr,
                profile,
                scheme: "https",
                cert_der: Some(cert_der),
                shutdown_tx: Some(tx),
            })
        }
    }
}

fn generate_synthetic_token() -> Result<String, String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).map_err(|e| format!("CSPRNG token failure: {}", e))?;
    let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(format!("{}{}", SYNTHETIC_TOKEN_PREFIX, hex))
}

fn extract_session_token(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("lab_session=") {
                return Some(val.to_string());
            }
        }
    }
    if let Some(q) = query_token {
        return Some(q.to_string());
    }
    None
}

async fn handle_login(State(state): State<Arc<TargetState>>) -> impl IntoResponse {
    let Ok(token) = generate_synthetic_token() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "CSPRNG failure" })),
        )
            .into_response();
    };
    let Ok(csrf_token) = generate_synthetic_token() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "CSPRNG failure" })),
        )
            .into_response();
    };

    let Ok(family_id) = generate_synthetic_token() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "CSPRNG failure" })),
        )
            .into_response();
    };

    {
        let mut sessions = state.sessions.write();
        sessions.insert(
            token.clone(),
            SessionEntry {
                username: "lab-user".to_string(),
                csrf_token: csrf_token.clone(),
                family_id,
                expires_at_ms: now_ms().saturating_add(state.session_ttl_ms),
                active: true,
            },
        );
    }

    let mut headers = HeaderMap::new();
    match state.profile {
        LabProfile::Insecure => {
            let cookie = format!(
                "lab_session={}; Path=/; Max-Age=2592000; Domain=localhost",
                token
            );
            headers.insert("Set-Cookie", HeaderValue::from_str(&cookie).unwrap());
            let body = Json(serde_json::json!({
                "ok": true,
                "profile": "Insecure",
                "debug_redirect_url": format!("/auth/me?token={}", token),
                "csrf_token": csrf_token,
            }));
            (StatusCode::OK, headers, body).into_response()
        }
        LabProfile::Hardened => {
            let cookie = format!(
                "lab_session={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300",
                token
            );
            headers.insert("Set-Cookie", HeaderValue::from_str(&cookie).unwrap());
            headers.insert(
                "Strict-Transport-Security",
                HeaderValue::from_static("max-age=31536000; includeSubDomains"),
            );
            let body = Json(serde_json::json!({
                "ok": true,
                "profile": "Hardened",
                "csrf_token": csrf_token,
            }));
            (StatusCode::OK, headers, body).into_response()
        }
    }
}

async fn handle_me(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let query_tok = if state.profile == LabProfile::Insecure {
        params.get("token").map(|s| s.as_str())
    } else {
        None
    };
    let Some(token) = extract_session_token(&headers, query_tok) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "missing session" })),
        );
    };

    if state.profile == LabProfile::Hardened {
        if let Some(family_id) = state.revoked_tokens.read().get(&token).cloned() {
            // Reuse detection: invalidate all active sessions in the compromised family.
            let mut sessions = state.sessions.write();
            for entry in sessions.values_mut() {
                if entry.family_id == family_id {
                    entry.active = false;
                }
            }
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "session revoked",
                    "reuse_detected": true
                })),
            );
        }
    }

    let now = now_ms();
    let sessions = state.sessions.read();
    match sessions.get(&token) {
        Some(entry)
            if (entry.active && now <= entry.expires_at_ms)
                || state.profile == LabProfile::Insecure =>
        {
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "user": entry.username,
                    "profile": format!("{:?}", state.profile),
                })),
            )
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "invalid or expired session" })),
        ),
    }
}

async fn handle_rotate(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(old_token) = extract_session_token(&headers, None) else {
        return (
            StatusCode::UNAUTHORIZED,
            HeaderMap::new(),
            Json(serde_json::json!({ "ok": false, "error": "missing session" })),
        );
    };

    match state.profile {
        LabProfile::Insecure => {
            let mut resp_headers = HeaderMap::new();
            let cookie = format!("lab_session={}; Path=/; Max-Age=2592000", old_token);
            resp_headers.insert("Set-Cookie", HeaderValue::from_str(&cookie).unwrap());
            (
                StatusCode::OK,
                resp_headers,
                Json(serde_json::json!({ "ok": true, "rotated": false })),
            )
        }
        LabProfile::Hardened => {
            let Ok(new_token) = generate_synthetic_token() else {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HeaderMap::new(),
                    Json(serde_json::json!({ "ok": false, "error": "CSPRNG failure" })),
                );
            };
            let mut sessions = state.sessions.write();
            let Some(mut old_entry) = sessions.remove(&old_token) else {
                return (
                    StatusCode::UNAUTHORIZED,
                    HeaderMap::new(),
                    Json(serde_json::json!({ "ok": false, "error": "invalid session" })),
                );
            };
            if !old_entry.active || now_ms() > old_entry.expires_at_ms {
                return (
                    StatusCode::UNAUTHORIZED,
                    HeaderMap::new(),
                    Json(
                        serde_json::json!({ "ok": false, "error": "expired or inactive session" }),
                    ),
                );
            }
            state
                .revoked_tokens
                .write()
                .insert(old_token, old_entry.family_id.clone());
            old_entry.expires_at_ms = now_ms().saturating_add(state.session_ttl_ms);
            sessions.insert(new_token.clone(), old_entry);

            let mut resp_headers = HeaderMap::new();
            let cookie = format!(
                "lab_session={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300",
                new_token
            );
            resp_headers.insert("Set-Cookie", HeaderValue::from_str(&cookie).unwrap());
            (
                StatusCode::OK,
                resp_headers,
                Json(serde_json::json!({ "ok": true, "rotated": true })),
            )
        }
    }
}

async fn handle_logout(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(token) = extract_session_token(&headers, None) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false })),
        );
    };
    match state.profile {
        LabProfile::Insecure => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "invalidated": false })),
        ),
        LabProfile::Hardened => {
            let family = {
                let mut sessions = state.sessions.write();
                if let Some(entry) = sessions.get_mut(&token) {
                    entry.active = false;
                    entry.family_id.clone()
                } else {
                    String::new()
                }
            };
            state.revoked_tokens.write().insert(token, family);
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "invalidated": true })),
            )
        }
    }
}

async fn handle_revoke(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(token) = extract_session_token(&headers, None) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "missing session" })),
        );
    };
    let family = {
        let mut sessions = state.sessions.write();
        if let Some(entry) = sessions.get_mut(&token) {
            entry.active = false;
            entry.family_id.clone()
        } else {
            String::new()
        }
    };
    state.revoked_tokens.write().insert(token, family);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "revoked": true })),
    )
}

async fn handle_issue_ticket(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(token) = extract_session_token(&headers, None) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "missing session" })),
        );
    };
    let now = now_ms();
    let active = state
        .sessions
        .read()
        .get(&token)
        .map(|e| e.active && now <= e.expires_at_ms)
        .unwrap_or(false);
    if !active {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "invalid or expired session" })),
        );
    }
    let Ok(ticket_raw) = generate_synthetic_token() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "CSPRNG failure" })),
        );
    };
    let ticket = format!(
        "{}TKT_{}",
        SYNTHETIC_TOKEN_PREFIX,
        &ticket_raw[SYNTHETIC_TOKEN_PREFIX.len()..]
    );
    let origin = state.allowed_origin.clone().or_else(|| {
        headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    });
    state.tickets.write().insert(
        ticket.clone(),
        TicketEntry {
            session_token: token,
            origin,
            expires_at_ms: now.saturating_add(state.session_ttl_ms),
            used: false,
        },
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "ticket": ticket })),
    )
}

async fn handle_redeem_ticket(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let ticket = body.get("ticket").and_then(|v| v.as_str()).unwrap_or("");
    let req_origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let now = now_ms();

    let mut tickets = state.tickets.write();
    let Some(entry) = tickets.get_mut(ticket) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "unknown ticket" })),
        );
    };
    if entry.used {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "ok": false,
                "error": "ticket already redeemed",
                "reuse_detected": true
            })),
        );
    }
    if now > entry.expires_at_ms {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "ticket expired" })),
        );
    }
    if state.profile == LabProfile::Hardened {
        if let Some(ref expected_origin) = entry.origin {
            if req_origin.as_deref() != Some(expected_origin.as_str()) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "ok": false, "error": "origin mismatch" })),
                );
            }
        }
    }
    let session_valid = state
        .sessions
        .read()
        .get(&entry.session_token)
        .map(|s| s.active && now <= s.expires_at_ms)
        .unwrap_or(false);
    if !session_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "backing session inactive" })),
        );
    }
    entry.used = true;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "redeemed": true })),
    )
}

async fn handle_action(
    State(state): State<Arc<TargetState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(token) = extract_session_token(&headers, None) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "missing session" })),
        );
    };
    let sessions = state.sessions.read();
    let Some(entry) = sessions.get(&token) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "invalid session" })),
        );
    };
    if state.profile == LabProfile::Hardened {
        if !entry.active
            || now_ms() > entry.expires_at_ms
            || state.revoked_tokens.read().contains_key(&token)
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "ok": false, "error": "session inactive" })),
            );
        }
        let csrf = headers
            .get("x-lab-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if csrf != entry.csrf_token {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "ok": false, "error": "missing or invalid CSRF token" })),
            );
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "action": "completed" })),
    )
}
