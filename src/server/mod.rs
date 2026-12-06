pub mod correlation;
pub mod device_registry;
pub mod event_bus;
pub mod routes;
pub mod ws;

pub use correlation::{
    ConnectionTupleKey, CorrelatedFlowState, CorrelationConfig, CorrelationEngine,
    CorrelationSnapshot,
};
pub use device_registry::{DeviceRegistry, EnrolledDeviceView};
pub use event_bus::{EngineEvent, EventBus};
pub use routes::{create_app, AppState, LabManager, StatusResponse};

use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ControllerBindConfig {
    pub bind_addr: SocketAddr,
    pub allow_remote: bool,
}

impl ControllerBindConfig {
    pub fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            allow_remote: false,
        }
    }
}

/// Validates that non-loopback controller binds are explicitly opted in and never run without auth.
pub fn validate_controller_bind(
    cfg: &ControllerBindConfig,
    state: &AppState,
) -> Result<(), String> {
    if cfg.bind_addr.ip().is_loopback() {
        return Ok(());
    }
    if !cfg.allow_remote {
        return Err(format!(
            "Refusing non-loopback bind {} without explicit allow_remote=true (RUSTRICT_ALLOW_REMOTE=1)",
            cfg.bind_addr
        ));
    }
    if state.auth_token.is_none() || state.allow_insecure_dev_mode {
        return Err(
            "Refusing non-loopback controller bind without mandatory operator Bearer auth_token (fail-closed)"
                .to_string(),
        );
    }
    Ok(())
}

/// Runs the Axum REST & WebSocket server on loopback by default.
pub async fn run_server(port: u16, state: Arc<AppState>) -> Result<(), std::io::Error> {
    run_server_with_config(ControllerBindConfig::loopback(port), state).await
}

/// Runs the Axum REST & WebSocket server with an explicit bind configuration.
pub async fn run_server_with_config(
    cfg: ControllerBindConfig,
    state: Arc<AppState>,
) -> Result<(), std::io::Error> {
    if let Err(reason) = validate_controller_bind(&cfg, &state) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            reason,
        ));
    }
    let app = create_app(state);
    let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    println!(
        "[SERVER] Rustrict API listening on http://{} (WebSocket /api/events & /api/ws)",
        local_addr
    );
    axum::serve(listener, app).await
}

/// Spawns the Axum server on a background tokio task.
pub fn spawn_server_background(port: u16, state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = run_server(port, state).await {
            eprintln!("[SERVER ERR] Server on port {} halted: {}", port, e);
        }
    })
}
