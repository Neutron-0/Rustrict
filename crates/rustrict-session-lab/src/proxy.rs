use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use parking_lot::RwLock;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::auditor::redact_synthetic_tokens;
use crate::target::{validate_bind_scope, LabBindConfig};
use crate::tls_cert::generate_ephemeral_lab_cert;

#[derive(Debug, Clone)]
pub struct LabInspectionProxyConfig {
    pub bind_cfg: LabBindConfig,
    pub allowed_upstream: SocketAddr,
    pub upstream_cert_der: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabInspectedExchange {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub redacted_request_headers: Vec<(String, String)>,
    pub redacted_response_headers: Vec<(String, String)>,
    pub redacted_body_preview: String,
    pub inspection_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabProxyCapabilities {
    pub loopback_only_default: bool,
    pub os_trust_store_modified: bool,
    pub allowed_upstream: String,
    pub inspected_protocols: Vec<String>,
    pub unsupported_protocols: Vec<String>,
}

struct ProxyState {
    allowed_upstream: SocketAddr,
    upstream_client: reqwest::Client,
    exchanges: RwLock<Vec<LabInspectedExchange>>,
    blocked_non_allowlisted: AtomicU64,
}

pub struct LabInspectionProxyHandle {
    pub addr: SocketAddr,
    cert_der: Vec<u8>,
    allowed_upstream: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LabInspectionProxyHandle {
    pub fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn inspected_exchanges(&self) -> Vec<LabInspectedExchange> {
        self.state.exchanges.read().clone()
    }

    pub fn blocked_non_allowlisted_count(&self) -> u64 {
        self.state.blocked_non_allowlisted.load(Ordering::Relaxed)
    }

    pub fn capabilities(&self) -> LabProxyCapabilities {
        LabProxyCapabilities {
            loopback_only_default: true,
            os_trust_store_modified: false,
            allowed_upstream: self.allowed_upstream.to_string(),
            inspected_protocols: vec!["lab_only_decrypted_https".to_string()],
            unsupported_protocols: vec![
                "non_allowlisted_tls".to_string(),
                "arbitrary_udp_payloads".to_string(),
                "quic_application_payloads".to_string(),
            ],
        }
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LabInspectionProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub fn redact_header_pair(name: &str, val: &str) -> (String, String) {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "cookie" | "set-cookie" | "authorization" | "x-lab-csrf"
    ) {
        (lower, "***redacted_credential***".to_string())
    } else {
        (lower, redact_synthetic_tokens(val))
    }
}

fn collect_redacted_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let val = v.to_str().unwrap_or("<non-utf8>");
            redact_header_pair(k.as_str(), val)
        })
        .collect()
}

pub async fn start_lab_inspection_proxy(
    cfg: LabInspectionProxyConfig,
) -> Result<LabInspectionProxyHandle, String> {
    validate_bind_scope(&cfg.bind_cfg)?;
    let upstream_cert = reqwest::Certificate::from_der(&cfg.upstream_cert_der)
        .map_err(|e| format!("Invalid upstream lab cert DER: {}", e))?;
    let upstream_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(upstream_cert)
        .build()
        .map_err(|e| format!("Failed to build proxy upstream client: {}", e))?;

    let addr = SocketAddr::new(cfg.bind_cfg.bind_ip, cfg.bind_cfg.port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind lab inspection proxy: {}", e))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let extra_ip = if cfg.bind_cfg.bind_ip.is_loopback() {
        None
    } else {
        Some(cfg.bind_cfg.bind_ip)
    };
    let cert = generate_ephemeral_lab_cert(extra_ip)?;
    let cert_der = cert.cert_der.clone();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Proxy TLS config failed: {}", e))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pkcs8_der)),
        )
        .map_err(|e| format!("Proxy cert setup failed: {}", e))?;

    let state = Arc::new(ProxyState {
        allowed_upstream: cfg.allowed_upstream,
        upstream_client,
        exchanges: RwLock::new(Vec::new()),
        blocked_non_allowlisted: AtomicU64::new(0),
    });

    let app = Router::new()
        .fallback(handle_proxy_request)
        .with_state(Arc::clone(&state));
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let (tx, mut rx) = oneshot::channel::<()>();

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
                            tower::service_fn(move |req: Request<hyper::body::Incoming>| {
                                let mut app = app.clone();
                                let req = req.map(Body::new);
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

    Ok(LabInspectionProxyHandle {
        addr: local_addr,
        cert_der,
        allowed_upstream: cfg.allowed_upstream,
        state,
        shutdown_tx: Some(tx),
    })
}

async fn handle_proxy_request(
    State(state): State<Arc<ProxyState>>,
    req: Request<Body>,
) -> Response {
    // Reject any request explicitly targeting a non-allowlisted upstream host/port.
    if let Some(target_hdr) = req
        .headers()
        .get("x-lab-upstream")
        .and_then(|v| v.to_str().ok())
    {
        if target_hdr != state.allowed_upstream.to_string() {
            state
                .blocked_non_allowlisted
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::FORBIDDEN,
                "Lab inspection proxy refused non-allowlisted upstream target",
            )
                .into_response();
        }
    }

    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let req_headers_redacted = collect_redacted_headers(req.headers());
    let req_headers = req.headers().clone();

    let body_bytes = match axum::body::to_bytes(req.into_body(), 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "Failed to read request body").into_response();
        }
    };

    let upstream_url = format!("https://{}{}", state.allowed_upstream, path_and_query);
    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut forward_req = state
        .upstream_client
        .request(req_method, upstream_url)
        .body(body_bytes.to_vec());

    for (k, v) in req_headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "x-lab-upstream"
        ) {
            continue;
        }
        if let Ok(val_str) = v.to_str() {
            forward_req = forward_req.header(k.as_str(), val_str);
        }
    }

    let upstream_resp = match forward_req.send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("Lab upstream request failed: {}", e),
            )
                .into_response();
        }
    };

    let status = upstream_resp.status();
    let resp_headers_raw = upstream_resp.headers().clone();
    let resp_headers_redacted = collect_redacted_headers(&resp_headers_raw);
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();

    let body_preview = redact_synthetic_tokens(&String::from_utf8_lossy(
        &resp_bytes[..resp_bytes.len().min(512)],
    ));

    state.exchanges.write().push(LabInspectedExchange {
        method: method.to_string(),
        path: path_and_query,
        status: status.as_u16(),
        redacted_request_headers: req_headers_redacted,
        redacted_response_headers: resp_headers_redacted,
        redacted_body_preview: body_preview,
        inspection_scope: "lab_only_decrypted".to_string(),
    });

    let mut out_headers = HeaderMap::new();
    for (k, v) in resp_headers_raw.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "content-length"
        ) {
            continue;
        }
        if let Ok(hv) = HeaderValue::from_bytes(v.as_bytes()) {
            out_headers.insert(k.clone(), hv);
        }
    }

    (
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::OK),
        out_headers,
        resp_bytes,
    )
        .into_response()
}
