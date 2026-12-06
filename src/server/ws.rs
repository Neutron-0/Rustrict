use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        FromRequestParts, State,
    },
    http::{request::Parts, HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

use crate::server::event_bus::EngineEvent;
use crate::server::routes::{
    constant_time_eq_str, extract_bearer_token, is_origin_allowed, AppState, PeerIp,
};

#[derive(Deserialize)]
struct WsAuthFrame {
    #[serde(rename = "type")]
    msg_type: String,
    ticket: String,
}

pub async fn ws_handler(
    State(state): State<Arc<AppState>>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    mut parts: Parts,
) -> Result<axum::response::Response, StatusCode> {
    // 1. Origin check to prevent Cross-Site WebSocket Hijacking (CSWSH)
    let origin_header = match headers.get(axum::http::header::ORIGIN) {
        Some(origin) => {
            let origin_str = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
            if !is_origin_allowed(&state, origin_str) {
                return Err(StatusCode::FORBIDDEN);
            }
            Some(origin_str.to_string())
        }
        None => None,
    };

    // 2. Per-client rate limit on WebSocket upgrade/auth attempts (shares operator scope with REST)
    state.check_scoped_auth_rate_limit("operator", &headers, peer_ip)?;

    // Reject query-string tokens explicitly to prevent credential leakage in URLs/logs.
    if parts
        .uri
        .query()
        .map(|q| {
            q.split('&')
                .any(|kv| kv.starts_with("token=") || kv.starts_with("ticket="))
        })
        .unwrap_or(false)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // 3. Determine auth mode:
    //    - Header Bearer auth (CLI/non-browser clients): validated immediately before upgrade.
    //    - Browser first-frame ticket auth: upgraded cleanly, MUST present valid single-use
    //      ticket within 5s BEFORE subscribing to EventBus or receiving any snapshot/events.
    let pre_authed = if let Some(ref expected) = state.auth_token {
        if let Some(auth_header) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(extract_bearer_token)
        {
            if constant_time_eq_str(auth_header, expected) {
                true
            } else {
                return Err(StatusCode::UNAUTHORIZED);
            }
        } else {
            false
        }
    } else if state.allow_insecure_dev_mode {
        true
    } else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    // 4. Perform WebSocket handshake upgrade
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(upgrade) => upgrade,
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };

    Ok(ws
        .on_upgrade(move |socket| handle_socket(socket, state, pre_authed, origin_header))
        .into_response())
}

async fn handle_socket(
    mut socket: WebSocket,
    state: Arc<AppState>,
    pre_authed: bool,
    origin_header: Option<String>,
) {
    if !pre_authed {
        // Wait up to 5 seconds for first-frame {"type":"auth","ticket":"..."}
        let auth_result = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg_res) = socket.recv().await {
                match msg_res {
                    Ok(Message::Text(txt)) => {
                        if let Ok(frame) = serde_json::from_str::<WsAuthFrame>(&txt) {
                            if frame.msg_type == "auth"
                                && state
                                    .ws_tickets
                                    .consume(&frame.ticket, origin_header.as_deref())
                            {
                                return true;
                            }
                        }
                        return false;
                    }
                    Ok(Message::Ping(p)) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    _ => return false,
                }
            }
            false
        })
        .await;

        let authed = matches!(auth_result, Ok(true));
        if !authed {
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4001,
                    reason: "Authentication required or ticket invalid/expired".into(),
                })))
                .await;
            return;
        }
    }

    // Subscribe ONLY after authentication succeeds so unauthenticated sockets never observe events.
    let mut rx = state.event_bus.subscribe();

    // Send initial host snapshot on authenticated connect.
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
                    Err(RecvError::Lagged(skipped)) => {
                        let notice = EngineEvent::SystemNotice(format!(
                            "Event stream lagged; skipped {} buffered events",
                            skipped
                        ));
                        if let Ok(json) = serde_json::to_string(&notice) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
