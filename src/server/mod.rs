pub mod correlation;
pub mod device_registry;
pub mod event_bus;
pub mod routes;
pub mod ws;

pub use correlation::{
    ConnectionTupleKey, CorrelatedFlowState, CorrelationConfig, CorrelationEngine,
    CorrelationSnapshot,
};
pub use device_registry::{
    legacy_localappdata_registry_path, resolve_device_registry_path,
    resolve_device_registry_path_with, restrict_windows_acl, DeviceRegistry, EnrolledDeviceView,
    FileRegistryBackend, PersistError, PersistenceOps, RealFilePersistenceOps, RealRecoveryOps,
    RecoveryOps, RegistryBackend,
};
#[cfg(windows)]
pub use device_registry::{
    restrict_windows_acl_for_sid_str, verify_windows_acl, verify_windows_acl_for_sid_str,
};
pub use event_bus::{EngineEvent, EventBus};
pub use routes::{create_app, AppState, LabManager, StatusResponse, WsTicketStore};

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use tower::Service;

#[derive(Debug, Clone)]
pub struct ControllerTlsConfig {
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ControllerBindConfig {
    pub bind_addr: SocketAddr,
    pub allow_remote: bool,
    pub tls: Option<ControllerTlsConfig>,
    pub trusted_proxy_mode: bool,
}

impl ControllerBindConfig {
    pub fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            allow_remote: false,
            tls: None,
            trusted_proxy_mode: false,
        }
    }

    /// Reads controller bind, TLS, and trusted-proxy settings from environment variables.
    /// Used identically by both `--server` and `--server-only`.
    pub fn from_env(port: u16) -> Result<Self, String> {
        let bind_ip: IpAddr = match std::env::var("RUSTRICT_BIND_ADDR") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse()
                .map_err(|e| format!("Invalid RUSTRICT_BIND_ADDR '{}': {}", raw, e))?,
            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let allow_remote = std::env::var("RUSTRICT_ALLOW_REMOTE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let trusted_proxy_mode = std::env::var("RUSTRICT_TRUSTED_PROXY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let cert_env = std::env::var("RUSTRICT_TLS_CERT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let key_env = std::env::var("RUSTRICT_TLS_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let tls = match (cert_env, key_env) {
            (Some(c), Some(k)) => Some(ControllerTlsConfig {
                cert_pem_path: PathBuf::from(c),
                key_pem_path: PathBuf::from(k),
            }),
            (None, None) => None,
            _ => {
                return Err(
                    "Both RUSTRICT_TLS_CERT and RUSTRICT_TLS_KEY must be set together".into(),
                )
            }
        };

        Ok(Self {
            bind_addr: SocketAddr::new(bind_ip, port),
            allow_remote,
            tls,
            trusted_proxy_mode,
        })
    }
}

/// Validates that non-loopback controller binds never expose plaintext HTTP/WS,
/// require explicit opt-in + operator auth, and that reverse-proxy mode stays loopback-only.
pub fn validate_controller_bind(
    cfg: &ControllerBindConfig,
    state: &AppState,
) -> Result<(), String> {
    if state.device_registry.persistence_path().is_none()
        && !state.allow_ephemeral_registry_for_tests
    {
        return Err(
            "Refusing to start controller with an ephemeral in-memory DeviceRegistry outside explicit test mode"
                .to_string(),
        );
    }

    if cfg.trusted_proxy_mode && !cfg.bind_addr.ip().is_loopback() {
        return Err(format!(
            "Refusing non-loopback bind {} when RUSTRICT_TRUSTED_PROXY=1: reverse-proxy backends must bind exclusively to loopback",
            cfg.bind_addr
        ));
    }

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
    if cfg.tls.is_none() {
        return Err(format!(
            "Refusing plaintext non-loopback bind {}: native TLS (RUSTRICT_TLS_CERT + RUSTRICT_TLS_KEY) is mandatory for remote binds",
            cfg.bind_addr
        ));
    }
    Ok(())
}

/// Loads and validates a PEM certificate chain and private key at startup, failing closed
/// if missing, unreadable, malformed, or mismatched.
pub fn load_tls_acceptor(tls: &ControllerTlsConfig) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert_pem_path)
        .map_err(|e| {
            format!(
                "Failed to open TLS certificate '{}': {}",
                tls.cert_pem_path.display(),
                e
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "Invalid PEM certificate in '{}': {}",
                tls.cert_pem_path.display(),
                e
            )
        })?;

    if certs.is_empty() {
        return Err(format!(
            "TLS certificate file '{}' contains no certificates",
            tls.cert_pem_path.display()
        ));
    }

    let key = PrivateKeyDer::from_pem_file(&tls.key_pem_path).map_err(|e| {
        format!(
            "Failed to load TLS private key '{}': {}",
            tls.key_pem_path.display(),
            e
        )
    })?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key validation failed: {}", e))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Runs the Axum REST & WebSocket server on loopback by default.
pub async fn run_server(port: u16, state: Arc<AppState>) -> Result<(), std::io::Error> {
    run_server_with_config(ControllerBindConfig::loopback(port), state).await
}

/// Runs the Axum REST & WebSocket server with validated bind and TLS configuration.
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

    let acceptor = match cfg.tls {
        Some(ref tls_cfg) => Some(
            load_tls_acceptor(tls_cfg)
                .map_err(|reason| std::io::Error::new(std::io::ErrorKind::InvalidInput, reason))?,
        ),
        None => None,
    };

    let app = create_app(state);
    let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    if let Some(tls_acceptor) = acceptor {
        println!(
            "[SERVER] Rustrict API listening on https://{} (TLS enabled, WebSocket /api/events & /api/ws)",
            local_addr
        );
        loop {
            let (tcp_stream, peer) = listener.accept().await?;
            let tls_acceptor = tls_acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = tls_acceptor.accept(tcp_stream).await else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let hyper_svc = TowerToHyperService::new(tower::service_fn(
                    move |req: axum::http::Request<hyper::body::Incoming>| {
                        let mut app = app.clone();
                        let mut req = req.map(axum::body::Body::new);
                        req.extensions_mut()
                            .insert(axum::extract::ConnectInfo(peer));
                        async move { app.call(req).await }
                    },
                ));
                let _ = HyperAutoBuilder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(io, hyper_svc)
                    .await;
            });
        }
    } else {
        let mode_note = if cfg.trusted_proxy_mode {
            "loopback behind trusted TLS reverse proxy"
        } else {
            "loopback-only local mode"
        };
        println!(
            "[SERVER] Rustrict API listening on http://{} ({}, WebSocket /api/events & /api/ws)",
            local_addr, mode_note
        );
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    }
}

/// Spawns the Axum server on a background tokio task with explicit bind/TLS config.
pub fn spawn_server_background_with_config(
    cfg: ControllerBindConfig,
    state: Arc<AppState>,
) -> tokio::task::JoinHandle<()> {
    let port = cfg.bind_addr.port();
    tokio::spawn(async move {
        if let Err(e) = run_server_with_config(cfg, state).await {
            eprintln!("[SERVER ERR] Server on port {} halted: {}", port, e);
        }
    })
}

/// Spawns the Axum server on a background tokio task (loopback default).
pub fn spawn_server_background(port: u16, state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
    spawn_server_background_with_config(ControllerBindConfig::loopback(port), state)
}
