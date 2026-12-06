use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::oneshot;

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

#[derive(Clone)]
struct SessionEntry {
    username: String,
    csrf_token: String,
    active: bool,
}

#[derive(Clone)]
struct TargetState {
    profile: LabProfile,
    sessions: Arc<RwLock<HashMap<String, SessionEntry>>>,
    revoked_tokens: Arc<RwLock<HashSet<String>>>,
}

pub struct SyntheticTargetHandle {
    pub addr: SocketAddr,
    pub profile: LabProfile,
    pub scheme: &'static str,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl SyntheticTargetHandle {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn effective_scheme(&self) -> &'static str {
        self.scheme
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
    validate_bind_scope(&bind_cfg)?;
    let addr = SocketAddr::new(bind_cfg.bind_ip, bind_cfg.port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind synthetic target: {}", e))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let state = Arc::new(TargetState {
        profile,
        sessions: Arc::new(RwLock::new(HashMap::new())),
        revoked_tokens: Arc::new(RwLock::new(HashSet::new())),
    });

    let app = Router::new()
        .route("/auth/login", post(handle_login))
        .route("/auth/me", get(handle_me))
        .route("/auth/rotate", post(handle_rotate))
        .route("/auth/logout", post(handle_logout))
        .route("/account/action", post(handle_action))
        .with_state(state);

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    Ok(SyntheticTargetHandle {
        addr: local_addr,
        profile,
        // Hardened profile simulates HTTPS-terminated transport semantics in the local test harness.
        scheme: match profile {
            LabProfile::Insecure => "http",
            LabProfile::Hardened => "https",
        },
        shutdown_tx: Some(tx),
    })
}

fn generate_synthetic_token() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::getrandom(&mut buf);
    let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}{}", SYNTHETIC_TOKEN_PREFIX, hex)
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
    let token = generate_synthetic_token();
    let csrf_token = generate_synthetic_token();
    {
        let mut sessions = state.sessions.write();
        sessions.insert(
            token.clone(),
            SessionEntry {
                username: "lab-user".to_string(),
                csrf_token: csrf_token.clone(),
                active: true,
            },
        );
    }

    let mut headers = HeaderMap::new();
    match state.profile {
        LabProfile::Insecure => {
            // Deliberately insecure: no Secure, no HttpOnly, no SameSite, overly broad Domain, 30-day Max-Age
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

    if state.profile == LabProfile::Hardened && state.revoked_tokens.read().contains(&token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "session revoked" })),
        );
    }

    let sessions = state.sessions.read();
    match sessions.get(&token) {
        Some(entry) if entry.active || state.profile == LabProfile::Insecure => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "user": entry.username,
                "profile": format!("{:?}", state.profile),
            })),
        ),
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
            // Weak rotation: keeps old token active and returns the same token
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
            let new_token = generate_synthetic_token();
            let mut sessions = state.sessions.write();
            let Some(old_entry) = sessions.remove(&old_token) else {
                return (
                    StatusCode::UNAUTHORIZED,
                    HeaderMap::new(),
                    Json(serde_json::json!({ "ok": false, "error": "invalid session" })),
                );
            };
            state.revoked_tokens.write().insert(old_token);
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
        LabProfile::Insecure => {
            // Deliberate bug: returns 200 OK without invalidating server-side session
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "invalidated": false })),
            )
        }
        LabProfile::Hardened => {
            if let Some(entry) = state.sessions.write().get_mut(&token) {
                entry.active = false;
            }
            state.revoked_tokens.write().insert(token);
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "invalidated": true })),
            )
        }
    }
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
        if !entry.active || state.revoked_tokens.read().contains(&token) {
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
