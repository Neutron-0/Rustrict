use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        FromRequestParts, Query, State,
    },
    http::{request::Parts, HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

use crate::server::event_bus::EngineEvent;
use crate::server::routes::AppState;

#[derive(Deserialize, Default)]
pub struct WsAuthQuery {
    pub token: Option<String>,
}

pub async fn ws_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    mut parts: Parts,
) -> Result<axum::response::Response, StatusCode> {
    // 1. Origin check to prevent Cross-Site WebSocket Hijacking (CSWSH)
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        if let Ok(origin_str) = origin.to_str() {
            let stripped = origin_str
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            if !stripped.starts_with("127.0.0.1") && !stripped.starts_with("localhost") {
                return Err(StatusCode::FORBIDDEN);
            }
        }
    }

    // 2. Mandatory authentication check when auth_token is configured
    if let Some(ref expected) = state.auth_token {
        let auth_header = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer ").map(str::trim));
        let token = auth_header.or(query.token.as_deref());
        match token {
            Some(t) if crate::server::routes::constant_time_eq_str(t, expected) => {}
            _ => return Err(StatusCode::UNAUTHORIZED),
        }
    }

    // 3. Perform WebSocket handshake upgrade
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(upgrade) => upgrade,
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };

    Ok(ws
        .on_upgrade(move |socket| handle_socket(socket, state))
        .into_response())
}

async fn handle_socket(mut socket: WebSocket, state: Arc<AppState>) {
    // Subscribe before reading snapshot so no intermediate events are missed.
    let mut rx = state.event_bus.subscribe();

    // Send initial host snapshot on connect.
    let initial_hosts = state.hosts.read().clone();
    for host in initial_hosts {
        if let Ok(json) = serde_json::to_string(&EngineEvent::HostDiscovered(host)) {
            if socket.send(Message::Text(json.into())).await.is_err() {
                return;
            }
        }
    }

    loop {
        tokio::select! {
            event_res = rx.recv() => {
                match event_res {
                    Ok(event) => {
                        if let Ok(json) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_skipped)) => {
                        // Slow consumer skipped older events; stay connected for newer telemetry.
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
