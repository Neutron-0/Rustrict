use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
    routing::{delete, get, post},
    Router,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tower_http::cors::CorsLayer;

use crate::gateway::admin::PolicyExecutionEngine;
use crate::monitor::ConfidenceLevel;
use crate::server::correlation::{CorrelationEngine, CorrelationSnapshot};
use crate::server::device_registry::DeviceRegistry;
use crate::server::event_bus::{
    AgentProcessTelemetryPayload, EndpointDnsRecord, EndpointSocketRecord, EngineEvent, EventBus,
    LabSecurityFindingPayload, ObservationStatus, TelemetryEnvelope,
};
use crate::server::ws::ws_handler;
use crate::types::Host;
use rustrict_session_lab::{run_lab_simulation, LabProfile, LabRunReport};

#[derive(Default)]
pub struct LabManager {
    pub active: RwLock<bool>,
    pub runs: RwLock<VecDeque<LabRunReport>>,
}

impl LabManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_run(&self, report: LabRunReport) {
        let mut runs = self.runs.write();
        if runs.len() >= 20 {
            runs.pop_front();
        }
        runs.push_back(report);
        *self.active.write() = true;
    }

    pub fn stop(&self) {
        *self.active.write() = false;
    }
}

#[derive(Clone)]
pub struct AppState {
    pub event_bus: EventBus,
    pub hosts: Arc<parking_lot::RwLock<Vec<Host>>>,
    pub auth_token: Option<String>,
    pub router_engine: Option<Arc<PolicyExecutionEngine>>,
    pub device_registry: Arc<DeviceRegistry>,
    pub correlation: Arc<CorrelationEngine>,
    pub lab_manager: Arc<LabManager>,
    /// Must be explicitly enabled ONLY for isolated local dev/tests without a token.
    pub allow_insecure_dev_mode: bool,
    /// Must be true ONLY in tests/dev; production `run_server*` paths reject ephemeral registries.
    pub allow_ephemeral_registry_for_tests: bool,
    /// Optional additional trusted CORS origins (loopback origins are always permitted).
    pub trusted_origins: Vec<String>,
    /// True only when explicitly running behind a trusted reverse proxy that sets X-Forwarded-For.
    pub trusted_proxy_mode: bool,
    /// Single-use, short-lived, origin-bound WebSocket authentication tickets.
    pub ws_tickets: WsTicketStore,
    auth_rate_windows:
        Arc<parking_lot::Mutex<std::collections::HashMap<String, (std::time::Instant, u32)>>>,
}

const MAX_WS_TICKETS: usize = 1024;
const WS_TICKET_TTL_SECS: u64 = 30;
const MAX_RATE_LIMIT_CLIENTS: usize = 1024;
const AUTH_RATE_LIMIT_PER_MIN: u32 = 120;

#[derive(Clone)]
struct WsTicketEntry {
    expires_at: std::time::Instant,
    origin: Option<String>,
}

/// Thread-safe, bounded store for single-use WebSocket authentication tickets.
/// Tickets are stored as SHA-256 hashes, bound to the issuing Origin, and expire after 30s.
#[derive(Clone, Default)]
pub struct WsTicketStore {
    tickets: Arc<parking_lot::Mutex<std::collections::HashMap<String, WsTicketEntry>>>,
}

impl WsTicketStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_ticket(ticket: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(ticket.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{:02x}", b);
        }
        hex
    }

    pub fn issue(&self, origin: Option<&str>) -> Result<(String, u64), StatusCode> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut ticket = String::with_capacity(raw.len() * 2);
        for b in raw {
            use std::fmt::Write as _;
            let _ = write!(ticket, "{:02x}", b);
        }
        let hash = Self::hash_ticket(&ticket);
        let now = std::time::Instant::now();

        let mut guard = self.tickets.lock();
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= MAX_WS_TICKETS {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        guard.insert(
            hash,
            WsTicketEntry {
                expires_at: now + std::time::Duration::from_secs(WS_TICKET_TTL_SECS),
                origin: origin.map(|s| s.to_string()),
            },
        );
        Ok((ticket, WS_TICKET_TTL_SECS))
    }

    pub fn consume(&self, ticket: &str, request_origin: Option<&str>) -> bool {
        if ticket.trim().is_empty() {
            return false;
        }
        let hash = Self::hash_ticket(ticket);
        let now = std::time::Instant::now();
        let mut guard = self.tickets.lock();
        guard.retain(|_, entry| entry.expires_at > now);
        let Some(entry) = guard.remove(&hash) else {
            return false;
        };
        if entry.expires_at <= now {
            return false;
        }
        match entry.origin.as_deref() {
            Some(expected_origin) => request_origin == Some(expected_origin),
            None => request_origin.is_none(),
        }
    }

    #[doc(hidden)]
    pub fn expire_all_for_test(&self) {
        let mut guard = self.tickets.lock();
        let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
        for entry in guard.values_mut() {
            entry.expires_at = past;
        }
    }
}

impl AppState {
    /// Creates an `AppState` with an ephemeral in-memory `DeviceRegistry` strictly for tests.
    /// Production code must use `AppState::new_with_registry` with `DeviceRegistry::open_strict*`.
    pub fn new_for_testing(
        event_bus: EventBus,
        hosts: Arc<parking_lot::RwLock<Vec<Host>>>,
        auth_token: Option<String>,
        router_engine: Option<Arc<PolicyExecutionEngine>>,
    ) -> Self {
        let mut s = Self::new_with_registry(
            event_bus,
            hosts,
            auth_token,
            router_engine,
            Arc::new(DeviceRegistry::in_memory_for_testing()),
        );
        s.allow_ephemeral_registry_for_tests = true;
        s
    }

    /// Creates a production `AppState` backed by a persistent `DeviceRegistry`.
    pub fn new_with_registry(
        event_bus: EventBus,
        hosts: Arc<parking_lot::RwLock<Vec<Host>>>,
        auth_token: Option<String>,
        router_engine: Option<Arc<PolicyExecutionEngine>>,
        device_registry: Arc<DeviceRegistry>,
    ) -> Self {
        let correlation = Arc::new(CorrelationEngine::new(
            Default::default(),
            Some(event_bus.clone()),
        ));
        Self {
            event_bus,
            hosts,
            auth_token,
            router_engine,
            device_registry,
            correlation,
            lab_manager: Arc::new(LabManager::new()),
            allow_insecure_dev_mode: false,
            allow_ephemeral_registry_for_tests: false,
            trusted_origins: Vec::new(),
            trusted_proxy_mode: false,
            ws_tickets: WsTicketStore::new(),
            auth_rate_windows: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        }
    }

    pub fn check_auth_rate_limit(
        &self,
        headers: &axum::http::HeaderMap,
        peer_ip: Option<std::net::IpAddr>,
    ) -> Result<(), StatusCode> {
        self.check_scoped_auth_rate_limit("operator", headers, peer_ip)
    }

    pub fn check_scoped_auth_rate_limit(
        &self,
        scope: &str,
        headers: &axum::http::HeaderMap,
        peer_ip: Option<std::net::IpAddr>,
    ) -> Result<(), StatusCode> {
        let forwarded_ip =
            if self.trusted_proxy_mode && peer_ip.map(|ip| ip.is_loopback()).unwrap_or(true) {
                headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .map(|s| s.trim())
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            } else {
                None
            };

        let client_ip = forwarded_ip
            .or(peer_ip)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "direct-local".to_string());
        let client_key = format!("{}:{}", scope, client_ip);

        let mut guard = self.auth_rate_windows.lock();
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(60);
        if guard.len() >= MAX_RATE_LIMIT_CLIENTS && !guard.contains_key(&client_key) {
            guard.retain(|_, (started, _)| now.duration_since(*started) < window);
            if guard.len() >= MAX_RATE_LIMIT_CLIENTS {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
        let entry = guard.entry(client_key).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 1);
            return Ok(());
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > AUTH_RATE_LIMIT_PER_MIN {
            Err(StatusCode::TOO_MANY_REQUESTS)
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub host_count: usize,
    pub event_subscribers: usize,
    pub router_attached: bool,
}

/// Validates that an origin header strictly targets localhost or loopback, preventing CSWSH and CORS spoofing.
pub fn is_valid_local_origin(origin_str: &str) -> bool {
    let trimmed = origin_str.trim();
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else {
        return false;
    };

    // Strip the path first, then parse the authority. A bracketed IPv6 literal
    // must be split at ']' rather than the first ':', otherwise
    // "http://[::1]:3001" yields "[" and IPv6 loopback is rejected.
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        match rest.find(']') {
            Some(end) => format!("[{}]", &rest[..end]),
            None => return false,
        }
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };

    matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

/// Extracts the credentials from an `Authorization: Bearer <token>` value.
/// RFC 6750 defines the scheme as case-insensitive.
pub fn extract_bearer_token(header_value: &str) -> Option<&str> {
    let (scheme, rest) = header_value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.trim())
    } else {
        None
    }
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub struct PeerIp(pub Option<std::net::IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for PeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(PeerIp(ip))
    }
}

pub async fn get_status(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Json<StatusResponse> {
    let authed = if headers.contains_key(axum::http::header::AUTHORIZATION) {
        verify_bearer_auth(&state, &headers, peer_ip).is_ok()
    } else {
        state.allow_insecure_dev_mode && state.auth_token.is_none()
    };
    if authed {
        let hosts = state.hosts.read();
        Json(StatusResponse {
            status: "online",
            version: env!("CARGO_PKG_VERSION"),
            host_count: hosts.len(),
            event_subscribers: state.event_bus.subscriber_count(),
            router_attached: state.router_engine.is_some(),
        })
    } else {
        // Unauthenticated health check exposes zero operational details or version info
        Json(StatusResponse {
            status: "online",
            version: "",
            host_count: 0,
            event_subscribers: 0,
            router_attached: false,
        })
    }
}

/// Rejects cross-origin mutations. CORS only stops a page reading the response;
/// it does not stop a simple cross-origin POST from reaching the handler.
pub fn is_origin_allowed(state: &AppState, origin_str: &str) -> bool {
    is_valid_local_origin(origin_str) || state.trusted_origins.iter().any(|t| t == origin_str)
}

fn verify_mutation_origin(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<(), StatusCode> {
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        if !is_origin_allowed(state, origin) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

fn verify_bearer_auth(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    peer_ip: Option<std::net::IpAddr>,
) -> Result<(), StatusCode> {
    state.check_scoped_auth_rate_limit("operator", headers, peer_ip)?;
    if let Some(ref expected) = state.auth_token {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok());
        match auth.and_then(extract_bearer_token) {
            Some(t) if constant_time_eq_str(t, expected) => Ok(()),
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    } else if state.allow_insecure_dev_mode {
        Ok(())
    } else {
        // Fail closed when no auth_token is configured and insecure dev mode is not opted in.
        Err(StatusCode::UNAUTHORIZED)
    }
}

pub async fn post_ws_ticket(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    let (ticket, expires_in_secs) = state.ws_tickets.issue(origin)?;
    Ok(Json(serde_json::json!({
        "ticket": ticket,
        "expires_in_secs": expires_in_secs,
    })))
}

pub async fn get_hosts(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<Host>>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    let list = state.hosts.read().clone();
    Ok(Json(list))
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Clone)]
pub struct AgentTelemetryPayload {
    pub device_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub cpu_usage_pct: f32,
    #[serde(default)]
    pub memory_used_bytes: u64,
    #[serde(default)]
    pub memory_total_bytes: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub device_ips: Vec<String>,
    #[serde(default)]
    pub sockets: Vec<EndpointSocketRecord>,
    #[serde(default)]
    pub dns_events: Vec<EndpointDnsRecord>,
    #[serde(default)]
    pub active_apps: Vec<String>,
    #[serde(default)]
    pub attribution_warnings: Vec<String>,
}

pub async fn post_agent_telemetry(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Json(payload): Json<AgentTelemetryPayload>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    state.check_scoped_auth_rate_limit("agent", &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    if payload.device_id.is_empty()
        || payload.device_id.len() > 128
        || payload.hostname.len() > 128
        || payload.os_version.len() > 64
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if payload.cpu_usage_pct < 0.0 || payload.cpu_usage_pct > 100.0 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(extract_bearer_token);
    let header_device_id = headers
        .get("x-rustrict-device-id")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.trim());

    let authenticated = match (header_device_id, bearer) {
        (Some(dev_id), Some(tok)) => {
            dev_id == payload.device_id && state.device_registry.authenticate(dev_id, tok)
        }
        (None, Some(tok)) => {
            let allow_legacy = std::env::var("RUSTRICT_ALLOW_LEGACY_SHARED_TOKEN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if allow_legacy {
                state
                    .auth_token
                    .as_deref()
                    .map(|expected| constant_time_eq_str(tok, expected))
                    .unwrap_or(false)
            } else {
                state.device_registry.authenticate(&payload.device_id, tok)
            }
        }
        _ => state.allow_insecure_dev_mode && state.auth_token.is_none(),
    };

    if !authenticated {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let val = serde_json::to_value(&payload).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _ = state.event_bus.publish(EngineEvent::AgentHeartbeat(val));

    state
        .correlation
        .ingest_agent_telemetry(AgentProcessTelemetryPayload {
            device_id: payload.device_id,
            hostname: payload.hostname,
            os_version: payload.os_version,
            device_ips: payload.device_ips,
            sockets: payload.sockets,
            dns_events: payload.dns_events,
            active_apps: payload.active_apps,
            attribution_warnings: payload.attribution_warnings,
        });

    Ok(Json(serde_json::json!({
        "status": "acknowledged",
        "timestamp_unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })))
}

#[derive(Deserialize)]
pub struct EnrollDeviceRequest {
    pub device_id: String,
    #[serde(default)]
    pub display_name: String,
}

pub async fn get_enrolled_devices(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "devices": state.device_registry.list(),
    })))
}

pub async fn post_enroll_device(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Json(req): Json<EnrollDeviceRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    match state
        .device_registry
        .enroll(req.device_id, req.display_name)
    {
        Ok((device, token)) => Ok(Json(serde_json::json!({
            "ok": true,
            "device": device,
            "device_token": token,
        }))),
        Err(err) => Ok(Json(serde_json::json!({
            "ok": false,
            "error": err,
        }))),
    }
}

pub async fn post_rotate_device(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    match state.device_registry.rotate(&id) {
        Ok((device, token)) => Ok(Json(serde_json::json!({
            "ok": true,
            "device": device,
            "device_token": token,
        }))),
        Err(err) => Ok(Json(serde_json::json!({
            "ok": false,
            "error": err,
        }))),
    }
}

pub async fn post_revoke_device(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    match state.device_registry.revoke(&id) {
        Ok(device) => Ok(Json(serde_json::json!({
            "ok": true,
            "device": device,
        }))),
        Err(err) => Ok(Json(serde_json::json!({
            "ok": false,
            "error": err,
        }))),
    }
}

pub async fn delete_device(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    match state.device_registry.remove(&id) {
        Ok(()) => Ok(Json(serde_json::json!({ "ok": true }))),
        Err(err) => Ok(Json(serde_json::json!({ "ok": false, "error": err }))),
    }
}

pub async fn get_intelligence_snapshot(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<CorrelationSnapshot>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    Ok(Json(state.correlation.snapshot()))
}

#[derive(Deserialize)]
pub struct LabRunRequest {
    pub profile: LabProfile,
}

pub async fn get_lab_status(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    let active = *state.lab_manager.active.read();
    let runs: Vec<LabRunReport> = state.lab_manager.runs.read().iter().cloned().collect();
    Ok(Json(serde_json::json!({
        "ok": true,
        "active": active,
        "runs": runs,
    })))
}

pub async fn post_lab_run(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
    Json(req): Json<LabRunRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    match run_lab_simulation(req.profile).await {
        Ok(report) => {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            for (idx, f) in report.findings.iter().enumerate() {
                let env = TelemetryEnvelope {
                    event_id: format!("{}-{}", report.run_id, idx),
                    timestamp_ms: now_ms,
                    device_id: "session-lab-loopback".to_string(),
                    source_subsystem: "session_lab".to_string(),
                    event_category: "lab_security_finding".to_string(),
                    connection_id: None,
                    confidence: ConfidenceLevel::High,
                    observation_status: ObservationStatus::Observed,
                    data: LabSecurityFindingPayload {
                        run_id: report.run_id.clone(),
                        profile: format!("{:?}", report.profile),
                        finding_id: f.id.clone(),
                        severity: format!("{:?}", f.severity),
                        title: f.title.clone(),
                        detail: f.detail.clone(),
                        recommendation: f.recommendation.clone(),
                        passed: f.passed,
                    },
                };
                let _ = state
                    .event_bus
                    .publish(EngineEvent::LabSecurityFinding(env));
            }
            state.lab_manager.record_run(report.clone());
            Ok(Json(serde_json::json!({
                "ok": true,
                "report": report,
            })))
        }
        Err(err) => Ok(Json(serde_json::json!({
            "ok": false,
            "error": err,
        }))),
    }
}

pub async fn post_lab_stop(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    state.lab_manager.stop();
    Ok(Json(serde_json::json!({
        "ok": true,
        "active": false,
    })))
}

pub async fn get_router_status(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    if let Some(ref engine) = state.router_engine {
        let inventory = engine.get_inventory();
        let active_provider = inventory
            .iter()
            .find(|i| i.is_active_provider)
            .map(|i| i.provider_id.clone());
        Ok(Json(serde_json::json!({
            "connected": active_provider.is_some(),
            "active_provider": active_provider,
            "inventory": inventory,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "connected": false,
            "active_provider": null,
            "inventory": [],
        })))
    }
}

pub async fn get_router_devices(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    if let Some(ref engine) = state.router_engine {
        match engine.list_devices() {
            Ok(devices) => Ok(Json(serde_json::json!({
                "ok": true,
                "devices": devices,
            }))),
            Err(err) => Ok(Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "devices": [],
            }))),
        }
    } else {
        Ok(Json(serde_json::json!({
            "ok": false,
            "error": "No router engine attached (start rustrict with --server)",
            "devices": [],
        })))
    }
}

pub async fn get_router_policies(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    if let Some(ref engine) = state.router_engine {
        let policies = engine.list_unified_policies();
        Ok(Json(serde_json::json!({
            "ok": true,
            "policies": policies,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "ok": false,
            "policies": [],
        })))
    }
}

pub async fn post_router_snapshot(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers, peer_ip)?;
    verify_mutation_origin(&state, &headers)?;
    if let Some(ref engine) = state.router_engine {
        let report = engine.run_diagnostics();
        Ok(Json(serde_json::json!({
            "ok": true,
            "diagnostics": report,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "ok": false,
            "error": "No router engine attached",
        })))
    }
}

pub fn create_app(state: Arc<AppState>) -> Router {
    let trusted = state.trusted_origins.clone();
    let cors = CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::predicate(
            move |origin: &axum::http::HeaderValue, _| {
                origin
                    .to_str()
                    .map(|s| is_valid_local_origin(s) || trusted.iter().any(|t| t == s))
                    .unwrap_or(false)
            },
        ))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::HeaderName::from_static("x-rustrict-device-id"),
        ]);

    Router::new()
        .route("/api/status", get(get_status))
        .route("/api/hosts", get(get_hosts))
        .route("/api/ws/ticket", post(post_ws_ticket))
        .route("/api/ws", get(ws_handler))
        .route("/api/events", get(ws_handler))
        .route("/api/agent/telemetry", post(post_agent_telemetry))
        .route("/api/devices", get(get_enrolled_devices))
        .route("/api/devices/enroll", post(post_enroll_device))
        .route("/api/devices/{id}/rotate", post(post_rotate_device))
        .route("/api/devices/{id}/revoke", post(post_revoke_device))
        .route("/api/devices/{id}", delete(delete_device))
        .route("/api/intelligence/snapshot", get(get_intelligence_snapshot))
        .route("/api/lab/status", get(get_lab_status))
        .route("/api/lab/run", post(post_lab_run))
        .route("/api/lab/stop", post(post_lab_stop))
        .route("/api/router/status", get(get_router_status))
        .route("/api/router/devices", get(get_router_devices))
        .route("/api/router/policies", get(get_router_policies))
        .route("/api/router/snapshot", post(post_router_snapshot))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(cors)
        .with_state(state)
}
