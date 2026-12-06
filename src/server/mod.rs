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

use std::sync::Arc;

/// Runs the Axum REST & WebSocket server asynchronously until termination.
pub async fn run_server(port: u16, state: Arc<AppState>) -> Result<(), std::io::Error> {
    let app = create_app(state);
    let bind_addr = format!("127.0.0.1:{}", port);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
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
