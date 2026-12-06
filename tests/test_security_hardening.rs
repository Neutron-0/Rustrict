use axum::http::HeaderMap;
use rustls_pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustrict::cli::RustrictCli;
use rustrict::server::{
    create_app, load_tls_acceptor, run_server_with_config, validate_controller_bind, AppState,
    ControllerBindConfig, ControllerTlsConfig, DeviceRegistry, EngineEvent, EventBus,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBvTCCAWOgAwIBAgIUOp+Sh3/BzaRnRVE0KQCtf0Cr9vkwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwNjA4NDIwNFoXDTM2MTIwMzA4
NDIwNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAER4ZxZJybFx4dUZPUWqKxIsnies8KAvxxc3oTMGeEbv9RY0w4inor44ym
dfFq8KOLnKk38P5dwl1c7NkF5qNg7qOBkjCBjzAdBgNVHQ4EFgQUbaKdlLCoQZAE
5n+iDO/0N3FmGHgwHwYDVR0jBBgwFoAUbaKdlLCoQZAE5n+iDO/0N3FmGHgwDAYD
VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
GgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49BAMCA0gAMEUCIATL
udW43i/gFIUP0d6JY7/2+XDcB90KgrsIoqBcbPoZAiEAh7wZdazL6OZouKT6upDf
RDvSkH0qGD/XmfA5pFwxzQA=
-----END CERTIFICATE-----";

const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZ0slJLPk1ThokV+/
JYynU0/nGx85EiHVPI/EgAG85tShRANCAARHhnFknJsXHh1Rk9RaorEiyeJ6zwoC
/HFzehMwZ4Ru/1FjTDiKeivjjKZ18Wrwo4ucqTfw/l3CXVzs2QXmo2Du
-----END PRIVATE KEY-----";

fn write_temp_tls_files(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("rustrict-tls-test-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
    std::fs::write(&key_path, TEST_KEY_PEM).unwrap();
    (dir, cert_path, key_path)
}

fn build_tls_connector() -> tokio_rustls::TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    let cert = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).unwrap();
    roots.add(cert).unwrap();
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Minimal RFC 6455 masked client text frame encoder.
fn encode_ws_text_frame(payload: &str) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let mut frame = Vec::with_capacity(6 + bytes.len());
    frame.push(0x81); // FIN + text
    assert!(bytes.len() < 126);
    frame.push(0x80 | (bytes.len() as u8)); // MASK=1
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    frame.extend_from_slice(&mask);
    for (i, &b) in bytes.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    frame
}

/// Reads a single unmasked server WebSocket frame (opcode, payload).
async fn read_ws_frame<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

#[test]
fn remote_plaintext_and_invalid_tls_are_rejected_and_valid_tls_loads() {
    let bus = EventBus::new(16);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let mut state = AppState::new_for_testing(bus, hosts, Some("admin-secret".into()), None);

    let (dir, cert_path, key_path) = write_temp_tls_files("validate");
    let valid_tls = ControllerTlsConfig {
        cert_pem_path: cert_path.clone(),
        key_pem_path: key_path.clone(),
    };

    // 1. Non-loopback without TLS must fail closed.
    let remote_no_tls = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8443),
        allow_remote: true,
        tls: None,
        trusted_proxy_mode: false,
    };
    assert!(validate_controller_bind(&remote_no_tls, &state).is_err());

    // 2. Non-loopback with trusted_proxy_mode must fail closed.
    let remote_proxy = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8443),
        allow_remote: true,
        tls: Some(valid_tls.clone()),
        trusted_proxy_mode: true,
    };
    assert!(validate_controller_bind(&remote_proxy, &state).is_err());

    // 3. Non-loopback with allow_insecure_dev_mode must fail closed.
    state.allow_insecure_dev_mode = true;
    let remote_with_tls = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8443),
        allow_remote: true,
        tls: Some(valid_tls.clone()),
        trusted_proxy_mode: false,
    };
    assert!(validate_controller_bind(&remote_with_tls, &state).is_err());

    // 4. Valid non-loopback with TLS + token + !allow_insecure_dev_mode passes validation.
    state.allow_insecure_dev_mode = false;
    assert!(validate_controller_bind(&remote_with_tls, &state).is_ok());
    assert!(load_tls_acceptor(&valid_tls).is_ok());

    // 5. Invalid PEM files fail closed.
    let bad_cert = dir.join("bad_cert.pem");
    std::fs::write(&bad_cert, "NOT A PEM").unwrap();
    let bad_tls = ControllerTlsConfig {
        cert_pem_path: bad_cert,
        key_pem_path: key_path,
    };
    assert!(load_tls_acceptor(&bad_tls).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn https_tls_and_wss_first_frame_ticket_auth_end_to_end() {
    let (dir, cert_path, key_path) = write_temp_tls_files("e2e-wss");
    let bus = EventBus::new(32);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus.clone(),
        hosts,
        Some("super-secret-admin-token".into()),
        None,
    ));

    // Bind ephemeral port first, then release and pass to run_server_with_config.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let cfg = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        allow_remote: false,
        tls: Some(ControllerTlsConfig {
            cert_pem_path: cert_path,
            key_pem_path: key_path,
        }),
        trusted_proxy_mode: false,
    };

    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = run_server_with_config(cfg, srv_state).await;
    });

    // Wait briefly for listener to bind.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let connector = build_tls_connector();
    let server_name = ServerName::try_from("localhost").unwrap();

    // 1. HTTPS POST /api/ws/ticket with Bearer auth + Origin
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("TLS port should accept TCP");
    let mut tls = connector
        .connect(server_name.clone(), tcp)
        .await
        .expect("TLS handshake should succeed");
    let req = format!(
        "POST /api/ws/ticket HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer super-secret-admin-token\r\nOrigin: http://localhost:3000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        port
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    tls.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {}", resp);
    let body = resp.split("\r\n\r\n").nth(1).unwrap();
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    let ticket = json["ticket"].as_str().unwrap().to_string();
    assert!(!ticket.is_empty());

    // 2. WSS upgrade with matching Origin, NO query-string token, authenticate via first frame
    let tcp_ws = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut wss = connector
        .connect(server_name.clone(), tcp_ws)
        .await
        .unwrap();
    let upgrade_req = format!(
        "GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: http://localhost:3000\r\n\r\n",
        port
    );
    wss.write_all(upgrade_req.as_bytes()).await.unwrap();
    wss.flush().await.unwrap();
    let mut hdr_buf = vec![0u8; 2048];
    let n = wss.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(hdr_str.contains("101 Switching Protocols"), "{}", hdr_str);

    // Publish an event BEFORE auth frame is sent -> unauthenticated client MUST NOT receive it.
    let _ = bus.publish(EngineEvent::SystemAlert {
        severity: "info".into(),
        title: "pre-auth-test".into(),
        details: "pre-auth-secret".into(),
    });
    let pre_auth = tokio::time::timeout(
        std::time::Duration::from_millis(80),
        read_ws_frame(&mut wss),
    )
    .await;
    assert!(pre_auth.is_err(), "no events may be sent before auth");

    // Send first-frame auth ticket
    let auth_frame = encode_ws_text_frame(&format!(r#"{{"type":"auth","ticket":"{}"}}"#, ticket));
    wss.write_all(&auth_frame).await.unwrap();
    wss.flush().await.unwrap();

    // Give handle_socket a moment to authenticate and subscribe, then publish a post-auth event
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _ = bus.publish(EngineEvent::SystemAlert {
        severity: "info".into(),
        title: "post-auth-ok".into(),
        details: "authenticated".into(),
    });

    // Authenticated client receives the post-auth event
    let (op, payload) =
        tokio::time::timeout(std::time::Duration::from_secs(2), read_ws_frame(&mut wss))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(op, 0x1);
    let ev: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(ev["type"], "SystemAlert");
    assert_eq!(ev["payload"]["title"], "post-auth-ok");

    // 3. Replaying the same single-use ticket MUST fail with close code 4001 and zero events!
    let tcp_replay = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut wss_replay = connector.connect(server_name, tcp_replay).await.unwrap();
    wss_replay.write_all(upgrade_req.as_bytes()).await.unwrap();
    wss_replay.flush().await.unwrap();
    let mut rbuf = vec![0u8; 2048];
    let _ = wss_replay.read(&mut rbuf).await.unwrap();
    wss_replay.write_all(&auth_frame).await.unwrap();
    wss_replay.flush().await.unwrap();
    let (close_op, close_payload) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        read_ws_frame(&mut wss_replay),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close_op, 0x8);
    assert_eq!(
        u16::from_be_bytes([close_payload[0], close_payload[1]]),
        4001
    );

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ws_ticket_origin_binding_and_expiry_and_rate_limiting() {
    let bus = EventBus::new(16);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = AppState::new_for_testing(bus, hosts, Some("admin".into()), None);

    // Ticket bound to http://localhost:3000 cannot be consumed from evil origin or without origin
    let (t, _) = state
        .ws_tickets
        .issue(Some("http://localhost:3000"))
        .unwrap();
    assert!(!state.ws_tickets.consume(&t, Some("https://evil.example")));
    // Note: consume() is single-use and removes the entry on lookup, preventing brute-force!
    assert!(!state.ws_tickets.consume(&t, Some("http://localhost:3000")));

    // Expired ticket cannot be consumed
    let (t2, _) = state
        .ws_tickets
        .issue(Some("http://localhost:3000"))
        .unwrap();
    state.ws_tickets.expire_all_for_test();
    assert!(!state.ws_tickets.consume(&t2, Some("http://localhost:3000")));

    // Per-client rate limiting isolates clients and ignores X-Forwarded-For unless trusted_proxy_mode
    let mut h_a = HeaderMap::new();
    h_a.insert("x-forwarded-for", "203.0.113.10".parse().unwrap());
    let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
    let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
    for _ in 0..120 {
        assert!(state.check_auth_rate_limit(&h_a, Some(ip_a)).is_ok());
    }
    assert!(state.check_auth_rate_limit(&h_a, Some(ip_a)).is_err());
    // Client B is unaffected
    assert!(state.check_auth_rate_limit(&h_a, Some(ip_b)).is_ok());
}

#[test]
fn device_registry_persists_across_restarts_and_fails_closed_on_corruption() {
    let dir = std::env::temp_dir().join(format!("rustrict-devreg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("device_registry.json");

    {
        let reg = DeviceRegistry::open_strict(path.clone()).unwrap();
        let (_view, tok) = reg
            .enroll("win-host-1".to_string(), "Lab Desktop".to_string())
            .unwrap();
        assert!(reg.authenticate("win-host-1", &tok));
    }

    // Re-open after simulated restart
    {
        let reg2 = DeviceRegistry::open_strict(path.clone()).unwrap();
        assert_eq!(reg2.list().len(), 1);
    }

    // Corrupt primary JSON -> open_strict MUST fail closed rather than silently resetting
    std::fs::write(&path, "{not valid json").unwrap();
    assert!(DeviceRegistry::open_strict(path.clone()).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn device_token_cannot_access_admin_endpoints_or_other_device_ids() {
    let bus = EventBus::new(16);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("admin-token".into()),
        None,
    ));
    let (_view, dev_token) = state
        .device_registry
        .enroll("dev-1".to_string(), "Device 1".to_string())
        .unwrap();

    let app = create_app(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{}", addr);

    // Device token rejected on admin routes
    let r1 = client
        .get(format!("{}/api/hosts", base))
        .bearer_auth(&dev_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), reqwest::StatusCode::UNAUTHORIZED);

    let r2 = client
        .post(format!("{}/api/ws/ticket", base))
        .bearer_auth(&dev_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Device token rejected when impersonating another device_id
    let r3 = client
        .post(format!("{}/api/agent/telemetry", base))
        .bearer_auth(&dev_token)
        .header("x-rustrict-device-id", "dev-2")
        .json(&serde_json::json!({
            "device_id": "dev-2",
            "hostname": "spoofed",
            "os_version": "Windows",
            "cpu_usage_pct": 5.0,
            "memory_used_bytes": 1024,
            "memory_total_bytes": 2048,
            "uptime_secs": 10
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Device token succeeds for its own device_id
    let r4 = client
        .post(format!("{}/api/agent/telemetry", base))
        .bearer_auth(&dev_token)
        .header("x-rustrict-device-id", "dev-1")
        .json(&serde_json::json!({
            "device_id": "dev-1",
            "hostname": "dev-1-box",
            "os_version": "Windows",
            "cpu_usage_pct": 5.0,
            "memory_used_bytes": 1024,
            "memory_total_bytes": 2048,
            "uptime_secs": 10
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), reqwest::StatusCode::OK);
}

#[test]
fn cli_inspect6_and_uninspect6_update_dry_run_filter_and_reject_invalid() {
    let mut cli = RustrictCli::new_for_testing();
    cli.set_limiter_dry_run_for_testing(true);

    // Reject loopback, unspecified, multicast, IPv4-mapped
    cli.dispatch_command("inspect6 ::1");
    cli.dispatch_command("inspect6 ::");
    cli.dispatch_command("inspect6 ff02::1");
    cli.dispatch_command("inspect6 ::ffff:192.168.1.50");
    assert!(cli.inspected_v6_ips().is_empty());

    // Valid IPv6 enrolls and updates filter
    let target_v6: Ipv6Addr = "fd00::50".parse().unwrap();
    cli.dispatch_command("inspect6 fd00::50");
    assert_eq!(cli.inspected_v6_ips(), vec![target_v6]);

    // uninspect6 removes it
    cli.dispatch_command("uninspect6 fd00::50");
    assert!(cli.inspected_v6_ips().is_empty());
}

struct ToggleFailBackend {
    fail_next: std::sync::atomic::AtomicBool,
    writes: parking_lot::Mutex<Vec<String>>,
}

impl ToggleFailBackend {
    fn new(fail_next: bool) -> Self {
        Self {
            fail_next: std::sync::atomic::AtomicBool::new(fail_next),
            writes: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail_next
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

impl rustrict::server::RegistryBackend for ToggleFailBackend {
    fn persist_json(&self, json: &str) -> Result<(), rustrict::server::PersistError> {
        if self.fail_next.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(rustrict::server::PersistError::clean(
                "Injected disk/ACL persistence failure",
            ));
        }
        self.writes.lock().push(json.to_string());
        Ok(())
    }

    fn path(&self) -> Option<&std::path::Path> {
        None
    }
}

#[test]
fn device_registry_mutations_are_transactional_and_preserve_old_tokens_on_failure() {
    let backend = Arc::new(ToggleFailBackend::new(false));
    let reg = DeviceRegistry::with_backend(backend.clone());

    // 1. Enrollment success
    let (v1, tok1) = reg.enroll("dev-tx".into(), "TX Device".into()).unwrap();
    assert_eq!(v1.rotation_count, 0);
    assert!(reg.authenticate("dev-tx", &tok1));

    // 2. Enrollment persistence failure leaves no partial in-memory record
    backend.set_fail(true);
    assert!(reg.enroll("dev-fail".into(), "Fail".into()).is_err());
    assert!(reg.list().iter().all(|d| d.device_id != "dev-fail"));

    // 3. Rotation persistence failure preserves old token & rotation_count
    assert!(reg.rotate("dev-tx").is_err());
    assert!(reg.authenticate("dev-tx", &tok1));
    assert_eq!(reg.list()[0].rotation_count, 0);

    // 4. Revocation persistence failure preserves active status
    assert!(reg.revoke("dev-tx").is_err());
    assert!(reg.authenticate("dev-tx", &tok1));
    assert!(!reg.list()[0].revoked);

    // 5. Removal persistence failure preserves record
    assert!(reg.remove("dev-tx").is_err());
    assert_eq!(reg.list().len(), 1);

    // 6. Recovery: rotation succeeds when persistence succeeds; old token invalidated, new works
    backend.set_fail(false);
    let (v2, tok2) = reg.rotate("dev-tx").unwrap();
    assert_eq!(v2.rotation_count, 1);
    assert!(!reg.authenticate("dev-tx", &tok1));
    assert!(reg.authenticate("dev-tx", &tok2));

    // 7. Revocation + removal succeed cleanly
    let v3 = reg.revoke("dev-tx").unwrap();
    assert!(v3.revoked);
    assert!(!reg.authenticate("dev-tx", &tok2));
    reg.remove("dev-tx").unwrap();
    assert!(reg.list().is_empty());
}

#[tokio::test]
async fn live_tls_server_propagates_distinct_peer_ips_and_ignores_spoofed_xff() {
    let (dir, cert_path, key_path) = write_temp_tls_files("rate-limit-peers");
    let bus = EventBus::new(16);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("op-secret".into()),
        None,
    ));

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let cfg = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        allow_remote: false,
        tls: Some(ControllerTlsConfig {
            cert_pem_path: cert_path,
            key_pem_path: key_path,
        }),
        trusted_proxy_mode: false,
    };

    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = run_server_with_config(cfg, srv_state).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let connector = build_tls_connector();
    let server_name = ServerName::try_from("localhost").unwrap();

    // Helper: sends a GET /api/hosts over TLS from a specific local source IP (127.0.0.1 vs 127.0.0.2)
    async fn send_hosts_from(
        source_ip: Ipv4Addr,
        port: u16,
        spoofed_xff: Option<&str>,
        connector: &tokio_rustls::TlsConnector,
        server_name: &ServerName<'static>,
    ) -> u16 {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::new(IpAddr::V4(source_ip), 0))
            .unwrap();
        let tcp = sock
            .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        let xff_hdr = spoofed_xff
            .map(|v| format!("X-Forwarded-For: {}\r\n", v))
            .unwrap_or_default();
        let req = format!(
            "GET /api/hosts HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer op-secret\r\n{}Connection: close\r\n\r\n",
            port, xff_hdr
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).await.unwrap();
        let status_line = resp.lines().next().unwrap_or("");
        status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0)
    }

    // Client A (127.0.0.1) sends 120 requests with varying spoofed X-Forwarded-For headers.
    // Because trusted_proxy_mode == false, all 120 hit 127.0.0.1's bucket; #121 is 429!
    for i in 0..120u32 {
        let spoof = format!("198.51.100.{}", (i % 200) + 1);
        let code = send_hosts_from(
            Ipv4Addr::new(127, 0, 0, 1),
            port,
            Some(&spoof),
            &connector,
            &server_name,
        )
        .await;
        assert_eq!(code, 200, "req {} from client A should succeed", i);
    }
    let blocked = send_hosts_from(
        Ipv4Addr::new(127, 0, 0, 1),
        port,
        Some("198.51.100.250"),
        &connector,
        &server_name,
    )
    .await;
    assert_eq!(blocked, 429, "Client A should be rate-limited at 429");

    // Client B (127.0.0.2) MUST remain unaffected and return 200!
    let client_b = send_hosts_from(
        Ipv4Addr::new(127, 0, 0, 2),
        port,
        None,
        &connector,
        &server_name,
    )
    .await;
    assert_eq!(client_b, 200, "Client B must have an independent bucket");

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn intelligence_snapshot_exposes_real_pipeline_and_forwarding_metrics() {
    let bus = EventBus::new(16);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("metrics-secret".into()),
        None,
    ));

    let limiter = rustrict::limiter::divert::TrafficLimiter::new();
    limiter.attach_correlation_engine(Arc::clone(&state.correlation));
    // Feed a malformed short packet into the real InspectionPipeline
    assert!(limiter.enqueue_inspection(&[0x45, 0x00, 0x01]));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let app = create_app(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{}/api/intelligence/snapshot", addr))
        .bearer_auth("metrics-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["inspection_metrics"]["queue_capacity"], 2048);
    assert!(body["inspection_metrics"]["enqueued"].as_u64().unwrap() >= 1);
    assert!(
        body["inspection_metrics"]["malformed_packets"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(body["forwarding_metrics"]["send_ok"].is_number());
    assert!(body["forwarding_metrics"]["send_errors"].is_number());
}

#[test]
fn windivert_send_checked_accounts_ok_failed_partial_delayed_and_rate_limits_logs() {
    use rustrict::limiter::divert::{send_packet_checked_with, SendCounters};
    use std::sync::atomic::Ordering;

    let c = SendCounters::default();

    // 1. Success
    assert!(send_packet_checked_with(64, false, Some(&c), |sent| {
        *sent = 64;
        (1, 0)
    }));
    assert_eq!(c.send_ok.load(Ordering::Relaxed), 1);
    assert_eq!(c.send_errors.load(Ordering::Relaxed), 0);

    // 2. Failure (res == 0) + rate-limited logging across burst
    for _ in 0..10 {
        assert!(!send_packet_checked_with(64, false, Some(&c), |_| (0, 87)));
    }
    assert_eq!(c.send_errors.load(Ordering::Relaxed), 10);
    assert_eq!(c.last_send_error_code.load(Ordering::Relaxed), 87);
    assert_eq!(c.log_count.load(Ordering::Relaxed), 1);

    // 3. Partial send (res == 1, sent_len < expected)
    assert!(!send_packet_checked_with(128, true, Some(&c), |sent| {
        *sent = 64;
        (1, 0)
    }));
    assert_eq!(c.send_partial.load(Ordering::Relaxed), 1);
    assert_eq!(c.delayed_send_errors.load(Ordering::Relaxed), 1);
}

#[test]
fn windows_per_machine_registry_path_override_and_migration() {
    use rustrict::server::resolve_device_registry_path_with;

    // 1. Explicit override wins
    let p_ovr = resolve_device_registry_path_with(|k| match k {
        "RUSTRICT_DEVICE_REGISTRY_PATH" => Some("D:\\Custom\\reg.json".into()),
        "ProgramData" => Some("C:\\ProgramData".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(p_ovr, PathBuf::from("D:\\Custom\\reg.json"));

    if cfg!(windows) {
        // 2. Per-machine ProgramData is used even when LOCALAPPDATA is set
        let p_pd = resolve_device_registry_path_with(|k| match k {
            "ProgramData" => Some("C:\\ProgramData".into()),
            "LOCALAPPDATA" => Some("C:\\Users\\Alice\\AppData\\Local".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            p_pd,
            PathBuf::from("C:\\ProgramData\\Rustrict\\enrolled_devices.json")
        );

        // 3. Missing ProgramData fails closed (never falls back to LOCALAPPDATA)
        let err = resolve_device_registry_path_with(|k| match k {
            "LOCALAPPDATA" => Some("C:\\Users\\Alice\\AppData\\Local".into()),
            _ => None,
        });
        assert!(err.is_err());
    }

    // 4. Safe migration from legacy per-user file to per-machine path
    let dir = std::env::temp_dir().join(format!("rustrict-migrate-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let legacy_dir = dir.join("legacy");
    let machine_dir = dir.join("machine");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_path = legacy_dir.join("enrolled_devices.json");
    let machine_path = machine_dir.join("enrolled_devices.json");

    // Seed legacy registry
    let legacy_reg = DeviceRegistry::open_strict(legacy_path.clone()).unwrap();
    let (_v, tok) = legacy_reg
        .enroll("migrated-dev".into(), "Migrated".into())
        .unwrap();
    drop(legacy_reg);

    // Open per-machine registry with migration
    let migrated_reg =
        DeviceRegistry::open_strict_with_migration(machine_path.clone(), Some(&legacy_path))
            .unwrap();
    assert!(migrated_reg.authenticate("migrated-dev", &tok));
    assert!(machine_path.exists());

    #[cfg(windows)]
    rustrict::server::verify_windows_acl(&machine_path)
        .expect("Migrated registry must have protected restrictive Windows ACL");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn production_server_rejects_ephemeral_registry_without_test_opt_in() {
    let bus = EventBus::new(8);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let prod_ephemeral = AppState::new_with_registry(
        bus,
        hosts,
        Some("op-token".into()),
        None,
        Arc::new(DeviceRegistry::in_memory_for_testing()),
    );
    let cfg = ControllerBindConfig::loopback(3001);
    assert!(validate_controller_bind(&cfg, &prod_ephemeral).is_err());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailStage {
    None,
    EnsureDir,
    ApplyDirAcl,
    WriteTemp,
    SyncTemp,
    ApplyTempAcl,
    VerifyTempAcl,
    BackupExisting,
    AtomicReplace,
    SyncParentDir,
    VerifyFinalAcl,
    RestoreBackup,
    RemoveFile,
}

struct StageInjectedOps {
    fail_stages: parking_lot::Mutex<Vec<FailStage>>,
    fail_verify_final_once: std::sync::atomic::AtomicBool,
    inner: rustrict::server::RealFilePersistenceOps,
}

impl StageInjectedOps {
    fn new() -> Self {
        Self {
            fail_stages: parking_lot::Mutex::new(Vec::new()),
            fail_verify_final_once: std::sync::atomic::AtomicBool::new(false),
            inner: rustrict::server::RealFilePersistenceOps,
        }
    }

    fn set_fail(&self, s: FailStage) {
        self.fail_verify_final_once
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut g = self.fail_stages.lock();
        g.clear();
        if s != FailStage::None {
            g.push(s);
        }
    }

    fn set_fail_verify_final_once(&self) {
        self.fail_stages.lock().clear();
        self.fail_verify_final_once
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn set_fail_many(&self, stages: &[FailStage]) {
        self.fail_verify_final_once
            .store(false, std::sync::atomic::Ordering::SeqCst);
        *self.fail_stages.lock() = stages.to_vec();
    }

    fn check(&self, s: FailStage) -> Result<(), String> {
        if self.fail_stages.lock().contains(&s) {
            Err(format!("Injected stage failure ({:?})", s as u8))
        } else {
            Ok(())
        }
    }
}

impl rustrict::server::PersistenceOps for StageInjectedOps {
    fn ensure_dir(&self, dir: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::EnsureDir)?;
        self.inner.ensure_dir(dir)
    }

    fn apply_dir_acl(&self, dir: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::ApplyDirAcl)?;
        self.inner.apply_dir_acl(dir)
    }

    fn write_temp(&self, tmp: &std::path::Path, json: &str) -> Result<(), String> {
        self.check(FailStage::WriteTemp)?;
        self.inner.write_temp(tmp, json)
    }

    fn sync_temp(&self, tmp: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::SyncTemp)?;
        self.inner.sync_temp(tmp)
    }

    fn apply_temp_acl(&self, tmp: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::ApplyTempAcl)?;
        self.inner.apply_temp_acl(tmp)
    }

    fn verify_temp_acl(&self, tmp: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::VerifyTempAcl)?;
        self.inner.verify_temp_acl(tmp)
    }

    fn backup_existing(
        &self,
        target: &std::path::Path,
        backup: &std::path::Path,
    ) -> Result<bool, String> {
        self.check(FailStage::BackupExisting)?;
        self.inner.backup_existing(target, backup)
    }

    fn atomic_replace(
        &self,
        tmp: &std::path::Path,
        target: &std::path::Path,
    ) -> Result<(), String> {
        self.check(FailStage::AtomicReplace)?;
        self.inner.atomic_replace(tmp, target)
    }

    fn sync_parent_dir(&self, target: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::SyncParentDir)?;
        self.inner.sync_parent_dir(target)
    }

    fn verify_final_acl(&self, target: &std::path::Path) -> Result<(), String> {
        if self
            .fail_verify_final_once
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err("Injected post-replace ACL verification failure (first check)".into());
        }
        self.check(FailStage::VerifyFinalAcl)?;
        self.inner.verify_final_acl(target)
    }

    fn restore_backup(
        &self,
        backup: &std::path::Path,
        target: &std::path::Path,
    ) -> Result<(), String> {
        self.check(FailStage::RestoreBackup)?;
        self.inner.restore_backup(backup, target)
    }

    fn remove_file(&self, path: &std::path::Path) -> Result<(), String> {
        self.check(FailStage::RemoveFile)?;
        self.inner.remove_file(path)
    }
}

#[test]
fn file_registry_backend_stays_coherent_across_every_persistence_failure_stage() {
    let dir = std::env::temp_dir().join(format!("rustrict-stage-fail-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let reg_path = dir.join("enrolled_devices.json");

    let ops = Arc::new(StageInjectedOps::new());
    let backend = Arc::new(rustrict::server::FileRegistryBackend::with_ops(
        reg_path.clone(),
        ops.clone(),
    ));
    let reg = DeviceRegistry::with_backend(backend);

    // Baseline: enroll dev-1 cleanly
    let (_v, tok1) = reg.enroll("dev-1".into(), "Primary".into()).unwrap();
    assert!(reg.authenticate("dev-1", &tok1));

    #[cfg(windows)]
    rustrict::server::verify_windows_acl(&reg_path).expect("initial file ACL must be valid");

    // Inject failure at EVERY pre-commit stage + BackupExisting + post-replace VerifyFinalAcl (rolled back & verified)
    for stage in [
        FailStage::EnsureDir,
        FailStage::ApplyDirAcl,
        FailStage::WriteTemp,
        FailStage::SyncTemp,
        FailStage::ApplyTempAcl,
        FailStage::VerifyTempAcl,
        FailStage::BackupExisting,
        FailStage::AtomicReplace,
        FailStage::VerifyFinalAcl,
    ] {
        if stage == FailStage::VerifyFinalAcl {
            ops.set_fail_verify_final_once();
        } else {
            ops.set_fail(stage);
        }
        assert!(
            reg.rotate("dev-1").is_err(),
            "rotation must fail when stage fails"
        );
        assert!(
            !reg.is_poisoned(),
            "clean rollback must not poison registry"
        );
        // Old token MUST remain valid in memory, rotation_count MUST remain 0, no leftover .tmp/.bak
        assert!(reg.authenticate("dev-1", &tok1));
        assert_eq!(reg.list()[0].rotation_count, 0);
        assert!(!reg_path.with_extension("json.tmp").exists());
        assert!(!reg_path.with_extension("json.bak").exists());

        // Simulated restart MUST still see dev-1 with rotation_count == 0
        let restarted = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
        assert_eq!(restarted.list().len(), 1);
        assert_eq!(restarted.list()[0].rotation_count, 0);
        assert!(restarted.authenticate("dev-1", &tok1));
    }

    // Clear failure -> rotation succeeds cleanly
    ops.set_fail(FailStage::None);
    let (v2, tok2) = reg.rotate("dev-1").unwrap();
    assert_eq!(v2.rotation_count, 1);
    assert!(!reg.authenticate("dev-1", &tok1));
    assert!(reg.authenticate("dev-1", &tok2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rollback_failure_poisons_live_registry_and_preserves_backup() {
    let dir = std::env::temp_dir().join(format!(
        "rustrict-rollback-poison-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let reg_path = dir.join("enrolled_devices.json");

    let ops = Arc::new(StageInjectedOps::new());
    let backend = Arc::new(rustrict::server::FileRegistryBackend::with_ops(
        reg_path.clone(),
        ops.clone(),
    ));
    let reg = DeviceRegistry::with_backend(backend);

    let (_v, tok1) = reg.enroll("dev-p".into(), "Poison Test".into()).unwrap();
    assert!(reg.authenticate("dev-p", &tok1));

    // Fail both VerifyFinalAcl AND RestoreBackup -> rollback fails, .bak preserved, registry poisoned!
    ops.set_fail_many(&[FailStage::VerifyFinalAcl, FailStage::RestoreBackup]);
    let err = reg.rotate("dev-p").unwrap_err();
    assert!(
        err.contains("Post-replace ACL verification failed")
            && err.contains("backup restoration failed"),
        "unexpected error: {}",
        err
    );
    assert!(reg.is_poisoned(), "registry MUST enter poisoned state");
    assert!(
        !reg.authenticate("dev-p", &tok1),
        "poisoned registry MUST fail closed on authenticate"
    );
    assert!(
        reg.enroll("dev-new".into(), "New".into()).is_err(),
        "poisoned registry MUST reject mutations"
    );
    assert!(
        reg_path.with_extension("json.bak").exists(),
        ".bak MUST be preserved when rollback fails"
    );

    // Also test post-restore VerifyFinalAcl failure -> .bak STILL preserved, registry poisoned!
    let dir_post = dir.join("post-restore-verify-fail");
    let reg_path_post = dir_post.join("enrolled_devices.json");
    let ops_post = Arc::new(StageInjectedOps::new());
    let reg_post = DeviceRegistry::with_backend(Arc::new(
        rustrict::server::FileRegistryBackend::with_ops(reg_path_post.clone(), ops_post.clone()),
    ));
    let (_vp, tok_post) = reg_post
        .enroll("dev-pr".into(), "PostRestore".into())
        .unwrap();
    ops_post.set_fail_many(&[FailStage::VerifyFinalAcl]);
    let err_post = reg_post.rotate("dev-pr").unwrap_err();
    assert!(
        err_post.contains("failed final verification") && err_post.contains("preserving backup"),
        "unexpected post-restore verify error: {}",
        err_post
    );
    assert!(reg_post.is_poisoned());
    assert!(!reg_post.authenticate("dev-pr", &tok_post));
    assert!(
        reg_path_post.with_extension("json.bak").exists(),
        ".bak MUST be preserved when post-restore final verification fails"
    );

    // Post-replace SyncParentDir failure -> uncertain commit, .bak preserved, registry poisoned!
    let dir_sync = dir.join("post-replace-sync-fail");
    let reg_path_sync = dir_sync.join("enrolled_devices.json");
    let ops_sync = Arc::new(StageInjectedOps::new());
    let reg_sync = DeviceRegistry::with_backend(Arc::new(
        rustrict::server::FileRegistryBackend::with_ops(reg_path_sync.clone(), ops_sync.clone()),
    ));
    let (_vs, tok_sync) = reg_sync
        .enroll("dev-sync".into(), "SyncFail".into())
        .unwrap();
    ops_sync.set_fail_many(&[FailStage::SyncParentDir]);
    let err_sync = reg_sync.rotate("dev-sync").unwrap_err();
    assert!(
        err_sync.contains("directory sync failed") && err_sync.contains("preserving backup"),
        "unexpected sync failure error: {}",
        err_sync
    );
    assert!(reg_sync.is_poisoned());
    assert!(!reg_sync.authenticate("dev-sync", &tok_sync));
    assert!(reg_sync.enroll("dev-x".into(), "X".into()).is_err());
    assert!(
        reg_path_sync.with_extension("json.bak").exists(),
        ".bak MUST be preserved when post-replace sync fails"
    );

    // Also test initial creation VerifyFinalAcl + RemoveFile failure -> poisoned!
    let dir2 = dir.join("first-create");
    let reg_path2 = dir2.join("enrolled_devices.json");
    let ops2 = Arc::new(StageInjectedOps::new());
    let reg2 = DeviceRegistry::with_backend(Arc::new(
        rustrict::server::FileRegistryBackend::with_ops(reg_path2.clone(), ops2.clone()),
    ));
    ops2.set_fail_many(&[FailStage::VerifyFinalAcl, FailStage::RemoveFile]);
    assert!(reg2.enroll("dev-first".into(), "First".into()).is_err());
    assert!(reg2.is_poisoned());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn startup_crash_recovery_handles_corrupt_missing_invalid_acl_and_stale_backup() {
    let dir = std::env::temp_dir().join(format!(
        "rustrict-crash-recovery-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let reg_path = dir.join("enrolled_devices.json");
    let bak_path = reg_path.with_extension("json.bak");
    let tmp_path = reg_path.with_extension("json.tmp");

    // Seed valid primary
    let reg = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    let (_v, tok) = reg.enroll("dev-rec".into(), "Recovery Box".into()).unwrap();
    drop(reg);

    // 1. Primary valid + stale backup exists -> primary retained, stale backup retired
    std::fs::write(&bak_path, "[corrupt stale backup").unwrap();
    let r1 = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    assert!(r1.authenticate("dev-rec", &tok));
    assert!(!bak_path.exists());
    drop(r1);

    // 2. Primary corrupt + valid backup -> backup restored atomically and verified
    std::fs::copy(&reg_path, &bak_path).unwrap();
    #[cfg(windows)]
    rustrict::server::restrict_windows_acl(&bak_path).unwrap();
    std::fs::write(&reg_path, "{corrupted primary").unwrap();
    let r2 = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    assert!(r2.authenticate("dev-rec", &tok));
    assert!(!bak_path.exists());
    drop(r2);

    // 3. Primary missing + valid backup -> backup restored
    std::fs::rename(&reg_path, &bak_path).unwrap();
    let r3 = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    assert!(r3.authenticate("dev-rec", &tok));
    assert!(!bak_path.exists());
    drop(r3);

    // 4. Primary fails Windows ACL + valid backup -> backup restored (does not discard backup)
    #[cfg(windows)]
    {
        std::fs::copy(&reg_path, &bak_path).unwrap();
        rustrict::server::restrict_windows_acl(&bak_path).unwrap();
        // Grant Everyone Read on primary to break its ACL
        let status = std::process::Command::new("icacls")
            .arg(&reg_path)
            .arg("/grant")
            .arg("*S-1-1-0:(R)")
            .output()
            .unwrap();
        assert!(status.status.success());
        let r4 = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
        assert!(r4.authenticate("dev-rec", &tok));
        assert!(!bak_path.exists());
        rustrict::server::verify_windows_acl(&reg_path).unwrap();
        drop(r4);
    }

    // 5. Both primary AND backup invalid -> fails closed AND preserves both files
    std::fs::write(&reg_path, "{bad primary").unwrap();
    std::fs::write(&bak_path, "{bad backup").unwrap();
    assert!(DeviceRegistry::open_strict(reg_path.clone()).is_err());
    assert!(reg_path.exists());
    assert!(bak_path.exists());

    // 6. Interrupted first-time creation (.tmp only, no primary, no backup) -> .tmp cleaned, 0 phantom devices
    let first_dir = dir.join("interrupted-first");
    std::fs::create_dir_all(&first_dir).unwrap();
    let first_reg = first_dir.join("enrolled_devices.json");
    let first_tmp = first_reg.with_extension("json.tmp");
    std::fs::write(&first_tmp, r#"[{"device_id":"phantom","display_name":"p","token_hash_hex":"00","enrolled_at_ms":1,"last_seen_ms":null,"revoked":false,"rotation_count":0}]"#).unwrap();
    let r6 = DeviceRegistry::open_strict(first_reg.clone()).unwrap();
    assert!(r6.list().is_empty());
    assert!(!first_tmp.exists());
    assert!(!first_reg.with_extension("json.recover.tmp").exists());
    assert!(!first_reg.with_extension("json.bak").exists());
    assert!(!tmp_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryFailStage {
    None,
    ValidateBackup,
    StageCopy,
    SyncStaged,
    ApplyStagedAcl,
    ValidateStaged,
    AtomicReplace,
    SyncParentDir,
    ValidateRestoredPrimary,
    RemoveBackup,
    RemoveTemp,
}

struct InjectedRecoveryOps {
    fail_stage: parking_lot::Mutex<RecoveryFailStage>,
    inner: rustrict::server::RealRecoveryOps,
}

impl InjectedRecoveryOps {
    fn new(fail_stage: RecoveryFailStage) -> Self {
        Self {
            fail_stage: parking_lot::Mutex::new(fail_stage),
            inner: rustrict::server::RealRecoveryOps,
        }
    }

    fn set_fail(&self, stage: RecoveryFailStage) {
        *self.fail_stage.lock() = stage;
    }

    fn check(&self, stage: RecoveryFailStage) -> Result<(), String> {
        if *self.fail_stage.lock() == stage {
            Err(format!("Injected recovery failure ({:?})", stage as u8))
        } else {
            Ok(())
        }
    }
}

impl rustrict::server::RecoveryOps for InjectedRecoveryOps {
    fn validate_primary(&self, path: &std::path::Path) -> Result<(), String> {
        let stage = *self.fail_stage.lock();
        if matches!(
            stage,
            RecoveryFailStage::SyncParentDir | RecoveryFailStage::ValidateRestoredPrimary
        ) {
            return Err("Primary remains invalid under persistent validation failure".into());
        }
        self.inner.validate_primary(path)
    }

    fn validate_backup(&self, backup: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::ValidateBackup)?;
        self.inner.validate_backup(backup)
    }

    fn stage_copy(&self, backup: &std::path::Path, staged: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::StageCopy)?;
        self.inner.stage_copy(backup, staged)
    }

    fn sync_staged(&self, staged: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::SyncStaged)?;
        self.inner.sync_staged(staged)
    }

    fn apply_staged_acl(&self, staged: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::ApplyStagedAcl)?;
        self.inner.apply_staged_acl(staged)
    }

    fn validate_staged(&self, staged: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::ValidateStaged)?;
        self.inner.validate_staged(staged)
    }

    fn atomic_replace(
        &self,
        staged: &std::path::Path,
        target: &std::path::Path,
    ) -> Result<(), String> {
        self.check(RecoveryFailStage::AtomicReplace)?;
        self.inner.atomic_replace(staged, target)
    }

    fn sync_parent_dir(&self, target: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::SyncParentDir)?;
        self.inner.sync_parent_dir(target)
    }

    fn validate_restored_primary(&self, target: &std::path::Path) -> Result<(), String> {
        self.check(RecoveryFailStage::ValidateRestoredPrimary)?;
        self.inner.validate_restored_primary(target)
    }

    fn remove_file(&self, path: &std::path::Path) -> Result<(), String> {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.ends_with(".bak") {
            self.check(RecoveryFailStage::RemoveBackup)?;
        } else if name.ends_with(".tmp") {
            self.check(RecoveryFailStage::RemoveTemp)?;
        }
        self.inner.remove_file(path)
    }
}

#[test]
fn startup_recovery_failure_injection_preserves_backup_and_recovers_on_clean_restart() {
    let dir = std::env::temp_dir().join(format!(
        "rustrict-startup-rec-inject-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let reg_path = dir.join("enrolled_devices.json");
    let bak_path = reg_path.with_extension("json.bak");
    let recover_tmp = reg_path.with_extension("json.recover.tmp");

    let reg = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    let (_v, tok) = reg.enroll("dev-inj".into(), "Injected".into()).unwrap();
    drop(reg);

    for fail_stage in [
        RecoveryFailStage::ValidateBackup,
        RecoveryFailStage::StageCopy,
        RecoveryFailStage::SyncStaged,
        RecoveryFailStage::ApplyStagedAcl,
        RecoveryFailStage::ValidateStaged,
        RecoveryFailStage::AtomicReplace,
        RecoveryFailStage::SyncParentDir,
        RecoveryFailStage::ValidateRestoredPrimary,
    ] {
        // Seed valid .bak and corrupt primary
        std::fs::copy(&reg_path, &bak_path).unwrap();
        #[cfg(windows)]
        rustrict::server::restrict_windows_acl(&bak_path).unwrap();
        let expected_bak_bytes = std::fs::read(&bak_path).unwrap();
        std::fs::write(&reg_path, "{corrupted primary").unwrap();

        let ops = InjectedRecoveryOps::new(fail_stage);
        let err = DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops)
            .err()
            .expect("recovery failure must fail closed");
        assert!(
            err.contains("preserving backup"),
            "error must report backup preservation: {}",
            err
        );
        assert!(bak_path.exists(), ".bak MUST remain intact on failure");
        assert_eq!(
            std::fs::read(&bak_path).unwrap(),
            expected_bak_bytes,
            ".bak contents must remain intact on failure"
        );
        assert!(
            !recover_tmp.exists(),
            "temporary staging file must not linger after pre-replace failure"
        );

        // Restart with the same failing environment -> still fails closed with .bak retained
        let err2 = DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops)
            .err()
            .expect("repeat restart under failure must still fail closed");
        assert!(err2.contains("preserving backup"));
        assert!(
            bak_path.exists(),
            ".bak MUST remain intact across failed restarts"
        );

        // Restart once recovery ops succeed -> recovers cleanly and removes .bak
        ops.set_fail(RecoveryFailStage::None);
        let recovered =
            DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops).unwrap();
        assert!(recovered.authenticate("dev-inj", &tok));
        assert_eq!(std::fs::read(&reg_path).unwrap(), expected_bak_bytes);
        assert!(
            !bak_path.exists(),
            ".bak must be removed after verified recovery"
        );
        assert!(!recover_tmp.exists());
        #[cfg(windows)]
        rustrict::server::verify_windows_acl(&reg_path).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn startup_recovery_cleanup_failures_preserve_verified_primary_and_surface_remaining_files() {
    let dir = std::env::temp_dir().join(format!(
        "rustrict-startup-cleanup-fail-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let reg_path = dir.join("enrolled_devices.json");
    let bak_path = reg_path.with_extension("json.bak");
    let tmp_path = reg_path.with_extension("json.tmp");

    let reg = DeviceRegistry::open_strict(reg_path.clone()).unwrap();
    let (_v, tok) = reg.enroll("dev-clean".into(), "Cleanup".into()).unwrap();
    drop(reg);
    let valid_bytes = std::fs::read(&reg_path).unwrap();

    // 1. Failed .bak removal after successful recovery -> recovery still succeeds with verified primary,
    //    .bak remains on disk, and next clean restart retires stale .bak.
    std::fs::copy(&reg_path, &bak_path).unwrap();
    #[cfg(windows)]
    rustrict::server::restrict_windows_acl(&bak_path).unwrap();
    std::fs::write(&reg_path, "{corrupted primary").unwrap();

    let ops_rm_bak = InjectedRecoveryOps::new(RecoveryFailStage::RemoveBackup);
    let recovered =
        DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops_rm_bak)
            .expect("recovery should succeed with verified primary even when .bak cleanup fails");
    assert!(recovered.authenticate("dev-clean", &tok));
    assert_eq!(std::fs::read(&reg_path).unwrap(), valid_bytes);
    assert!(
        bak_path.exists(),
        ".bak remains on disk when RemoveBackup fails"
    );
    drop(recovered);

    let ops_clean = InjectedRecoveryOps::new(RecoveryFailStage::None);
    let next_restart =
        DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops_clean).unwrap();
    assert!(next_restart.authenticate("dev-clean", &tok));
    assert!(
        !bak_path.exists(),
        "subsequent clean restart must retire stale .bak"
    );
    drop(next_restart);

    // 2. Failed .tmp cleanup on interrupted initial setup -> .tmp remains on disk (not falsely removed)
    let first_dir = dir.join("interrupted-rm-fail");
    std::fs::create_dir_all(&first_dir).unwrap();
    let first_reg = first_dir.join("enrolled_devices.json");
    let first_tmp = first_reg.with_extension("json.tmp");
    std::fs::write(&first_tmp, r#"[{"device_id":"phantom","display_name":"p","token_hash_hex":"00","enrolled_at_ms":1,"last_seen_ms":null,"revoked":false,"rotation_count":0}]"#).unwrap();
    let ops_rm_tmp = InjectedRecoveryOps::new(RecoveryFailStage::RemoveTemp);
    let r_first =
        DeviceRegistry::open_strict_with_recovery_ops(first_reg.clone(), None, &ops_rm_tmp)
            .unwrap();
    assert!(r_first.list().is_empty());
    assert!(
        first_tmp.exists(),
        ".tmp must remain on disk when RemoveTemp fails"
    );

    // Also verify RemoveTemp during valid primary startup leaves stale .tmp untouched when cleanup fails
    std::fs::write(&tmp_path, "stale-tmp").unwrap();
    let r_valid =
        DeviceRegistry::open_strict_with_recovery_ops(reg_path.clone(), None, &ops_rm_tmp).unwrap();
    assert!(r_valid.authenticate("dev-clean", &tok));
    assert!(tmp_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn windows_acl_verifier_rejects_unexpected_ace_and_unprotected_dacl() {
    fn apply_sddl(path: &std::path::Path, sddl: &str) {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                string_security_descriptor: *const u16,
                string_sd_revision: u32,
                security_descriptor: *mut *mut c_void,
                security_descriptor_size: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorDacl(
                p_security_descriptor: *mut c_void,
                lpb_dacl_present: *mut i32,
                p_dacl: *mut *mut c_void,
                lpb_dacl_defaulted: *mut i32,
            ) -> i32;
            fn SetNamedSecurityInfoW(
                p_object_name: *const u16,
                object_type: u32,
                security_info: u32,
                psid_owner: *mut c_void,
                psid_group: *mut c_void,
                p_dacl: *mut c_void,
                p_sacl: *mut c_void,
            ) -> u32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        }
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd: *mut c_void = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        assert_ne!(
            unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) },
            0
        );
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                1,
                0x0000_0004 | 0x8000_0000,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        unsafe { LocalFree(sd) };
        assert_eq!(rc, 0);
    }

    let dir = std::env::temp_dir().join(format!(
        "rustrict-win-acl-exact-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("acl_check.json");
    std::fs::write(&file_path, "[]").unwrap();

    rustrict::server::restrict_windows_acl(&file_path).unwrap();
    rustrict::server::verify_windows_acl(&file_path).expect("valid protected DACL must pass");

    // 1. Unexpected principal ACE (*S-1-1-0 = Everyone) must be rejected
    let out = std::process::Command::new("icacls")
        .arg(&file_path)
        .arg("/grant")
        .arg("*S-1-1-0:(R)")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(rustrict::server::verify_windows_acl(&file_path).is_err());

    // 2. Unprotected DACL (inheritance enabled) must be rejected
    rustrict::server::restrict_windows_acl(&file_path).unwrap();
    let out2 = std::process::Command::new("icacls")
        .arg(&file_path)
        .arg("/inheritance:e")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(rustrict::server::verify_windows_acl(&file_path).is_err());

    // 3. On a directory, restrict_windows_acl must apply OICI (0x03) and pass;
    //    missing OICI or adding NP (NO_PROPAGATE_INHERIT_ACE) must be rejected.
    let sub_dir = dir.join("acl_dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    rustrict::server::restrict_windows_acl(&sub_dir).unwrap();
    rustrict::server::verify_windows_acl(&sub_dir)
        .expect("valid protected directory DACL with OICI must pass");

    apply_sddl(&sub_dir, "D:P(A;;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)");
    assert!(rustrict::server::verify_windows_acl_for_sid_str(&sub_dir, "S-1-5-18").is_err());

    // 4. Tampered inheritance flags (unexpected NP flag) on directory must be rejected
    apply_sddl(
        &sub_dir,
        "D:P(A;OICINP;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)",
    );
    assert!(rustrict::server::verify_windows_acl_for_sid_str(&sub_dir, "S-1-5-18").is_err());

    // 5. Tampered ACE count (only 2 ACEs) must be rejected for current user (expects 3 ACEs)
    apply_sddl(&file_path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    assert!(rustrict::server::verify_windows_acl(&file_path).is_err());

    // 6. Tampered access mask (GR instead of GA) must be rejected
    apply_sddl(
        &file_path,
        "D:P(A;OICI;GR;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)",
    );
    assert!(rustrict::server::verify_windows_acl_for_sid_str(&file_path, "S-1-5-18").is_err());

    // 7. Duplicate-SID LocalSystem case via the ACTUAL ACL-writing path
    //    (`restrict_windows_acl_for_sid_str`) on both a file and a directory:
    //    Windows deduplicates [SY, BA, SY] to [SY, BA], which must PASS for user=S-1-5-18.
    rustrict::server::restrict_windows_acl_for_sid_str(&file_path, "S-1-5-18").unwrap();
    rustrict::server::verify_windows_acl_for_sid_str(&file_path, "S-1-5-18")
        .expect("Actual ACL writer for LocalSystem on file must pass verification");

    rustrict::server::restrict_windows_acl_for_sid_str(&sub_dir, "S-1-5-18").unwrap();
    rustrict::server::verify_windows_acl_for_sid_str(&sub_dir, "S-1-5-18")
        .expect("Actual ACL writer for LocalSystem on directory must pass verification");

    apply_sddl(&file_path, "D:P(A;OICI;FA;;;SY)");
    assert!(
        rustrict::server::verify_windows_acl_for_sid_str(&file_path, "S-1-5-18").is_err(),
        "Missing BA principal must be rejected even when user is SY"
    );

    apply_sddl(&file_path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;LS)");
    assert!(
        rustrict::server::verify_windows_acl_for_sid_str(&file_path, "S-1-5-18").is_err(),
        "Substituting LocalService for BA must be rejected when user is SY"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
