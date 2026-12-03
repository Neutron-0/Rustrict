use axum::{
    extract::State,
    http::StatusCode,
    response::Json,
    routing::{get, post},
    Router,
};
use serde::Serialize;
use std::sync::Arc;
use tower_http::cors::CorsLayer;

use crate::gateway::admin::PolicyExecutionEngine;
use crate::server::event_bus::EventBus;
use crate::server::ws::ws_handler;
use crate::types::Host;

#[derive(Clone)]
pub struct AppState {
    pub event_bus: EventBus,
    pub hosts: Arc<parking_lot::RwLock<Vec<Host>>>,
    pub auth_token: Option<String>,
    pub router_engine: Option<Arc<PolicyExecutionEngine>>,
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

pub async fn get_status(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Json<StatusResponse> {
    let authed = verify_bearer_auth(&state, &headers).is_ok();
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
fn verify_mutation_origin(headers: &axum::http::HeaderMap) -> Result<(), StatusCode> {
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        if !is_valid_local_origin(origin) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

fn verify_bearer_auth(state: &AppState, headers: &axum::http::HeaderMap) -> Result<(), StatusCode> {
    if let Some(ref expected) = state.auth_token {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok());
        match auth.and_then(extract_bearer_token) {
            Some(t) if constant_time_eq_str(t, expected) => Ok(()),
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    } else {
        Ok(())
    }
}

pub async fn get_hosts(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<Host>>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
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
}

pub async fn post_agent_telemetry(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<AgentTelemetryPayload>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
    verify_mutation_origin(&headers)?;
    if payload.device_id.len() > 64 || payload.hostname.len() > 128 || payload.os_version.len() > 64
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if payload.cpu_usage_pct < 0.0 || payload.cpu_usage_pct > 100.0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let val = serde_json::to_value(&payload).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _ = state
        .event_bus
        .publish(crate::server::event_bus::EngineEvent::AgentHeartbeat(val));
    Ok(Json(serde_json::json!({
        "status": "acknowledged",
        "timestamp_unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })))
}

pub async fn get_router_status(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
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
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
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
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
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
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    verify_bearer_auth(&state, &headers)?;
    verify_mutation_origin(&headers)?;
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
    let cors = CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::predicate(
            |origin: &axum::http::HeaderValue, _| {
                origin.to_str().map(is_valid_local_origin).unwrap_or(false)
            },
        ))
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
        ]);

    Router::new()
        .route("/api/status", get(get_status))
        .route("/api/hosts", get(get_hosts))
        .route("/api/ws", get(ws_handler))
        .route("/api/events", get(ws_handler))
        .route("/api/agent/telemetry", post(post_agent_telemetry))
        .route("/api/router/status", get(get_router_status))
        .route("/api/router/devices", get(get_router_devices))
        .route("/api/router/policies", get(get_router_policies))
        .route("/api/router/snapshot", post(post_router_snapshot))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(cors)
        .with_state(state)
}
