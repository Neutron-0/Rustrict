use rustrict::server::{create_app, AppState, EventBus};
use rustrict::types::{Host, MacAddress};
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::net::TcpListener;

fn sample_host() -> Host {
    Host::new(
        1,
        Ipv4Addr::new(192, 168, 1, 50),
        MacAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        "TestHost".into(),
        "TestVendor".into(),
    )
}

#[tokio::test]
async fn test_rest_status_endpoint_public() {
    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![sample_host()]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("secret123".into()),
        None,
    ));

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}/api/status", addr);
    let client = reqwest::Client::new();
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn test_rest_hosts_endpoint_requires_auth() {
    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![sample_host()]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("secret123".into()),
        None,
    ));

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}/api/hosts", addr);
    let client = reqwest::Client::new();

    // 1. Missing auth header -> 401 Unauthorized
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 401);

    // 2. Correct bearer token -> 200 OK
    let resp = client
        .get(&url)
        .bearer_auth("secret123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn test_agent_telemetry_post_endpoint() {
    let bus = EventBus::new(10);
    let mut rx = bus.subscribe();
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let mut app_state = AppState::new_for_testing(bus, hosts, None, None);
    app_state.allow_insecure_dev_mode = true;
    let state = Arc::new(app_state);

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}/api/agent/telemetry", addr);
    let client = reqwest::Client::new();

    let telemetry_payload = serde_json::json!({
        "device_id": "agent-test-1",
        "hostname": "workstation-node",
        "os_version": "windows",
        "cpu_usage_pct": 15.2,
        "memory_used_bytes": 4294967296u64,
        "memory_total_bytes": 17179869184u64,
        "uptime_secs": 1800
    });

    let resp = client
        .post(&url)
        .json(&telemetry_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Verify event bus received AgentHeartbeat
    let event = rx.recv().await.unwrap();
    match event {
        rustrict::server::EngineEvent::AgentHeartbeat(val) => {
            assert_eq!(val["device_id"], "agent-test-1");
        }
        other => panic!("Expected AgentHeartbeat event, got {:?}", other),
    }
}

#[tokio::test]
async fn test_agent_telemetry_requires_auth_when_configured() {
    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("agent-secret".into()),
        None,
    ));

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let base = format!("http://{}", addr);
    let url = format!("{}/api/agent/telemetry", base);
    let client = reqwest::Client::new();
    let payload = serde_json::json!({"device_id": "node-1"});

    let unauth = client.post(&url).json(&payload).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    // Shared server auth_token must NOT be silently trusted for agent telemetry without enrollment
    let shared_rejected = client
        .post(&url)
        .bearer_auth("agent-secret")
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(shared_rejected.status(), 401);

    // Enroll per-device credential via operator endpoint
    let enroll_resp: serde_json::Value = client
        .post(format!("{}/api/devices/enroll", base))
        .bearer_auth("agent-secret")
        .json(&serde_json::json!({"device_id": "node-1", "display_name": "Lab Laptop"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(enroll_resp["ok"], true);
    let device_token = enroll_resp["device_token"].as_str().unwrap().to_string();

    let auth = client
        .post(&url)
        .header("X-Rustrict-Device-Id", "node-1")
        .bearer_auth(&device_token)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), 200);
}

#[tokio::test]
async fn test_router_rest_endpoints_return_real_engine_state() {
    use rustrict::gateway::admin::{PolicyExecutionEngine, RouterRegistry};
    use std::net::Ipv4Addr;

    let registry = Arc::new(RouterRegistry::new(Ipv4Addr::new(192, 168, 1, 1)));
    let engine = Arc::new(PolicyExecutionEngine::new(registry));

    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let mut app_state = AppState::new_for_testing(bus, hosts, None, Some(engine));
    app_state.allow_insecure_dev_mode = true;
    let state = Arc::new(app_state);

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let status_json: serde_json::Value = client
        .get(format!("http://{}/api/router/status", addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(status_json["inventory"].is_array());

    let snap_json: serde_json::Value = client
        .post(format!("http://{}/api/router/snapshot", addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_json["ok"], true);
}

#[tokio::test]
async fn test_api_body_limit_enforced() {
    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let mut app_state = AppState::new_for_testing(bus, hosts, None, None);
    app_state.allow_insecure_dev_mode = true;
    let state = Arc::new(app_state);

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}/api/agent/telemetry", addr);
    let client = reqwest::Client::new();
    let large_body = vec![b'A'; 70 * 1024]; // 70 KiB > 64 KiB limit

    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .body(large_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 413);
}

#[tokio::test]
async fn test_ws_origin_and_auth_validation() {
    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("ws-secret-key".into()),
        None,
    ));

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://{}/api/ws", addr);
    let client = reqwest::Client::new();

    // 1. Hostile cross-site origin -> 403 Forbidden
    let resp = client
        .get(&url)
        .header("Origin", "http://evil-attacker-site.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // 1b. Suffix-spoofed origin (localhost.attacker.com) -> 403 Forbidden
    let resp = client
        .get(&url)
        .header("Origin", "http://localhost.attacker.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // 2. Valid local origin without Bearer header and without WS upgrade headers -> 400 Bad Request
    // (Browser WS clients upgrade first and authenticate via first-frame single-use ticket.)
    let resp = client
        .get(&url)
        .header("Origin", "http://127.0.0.1:3000")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // 3. Query string token is strictly REJECTED (Finding 4 remediation) -> 401 Unauthorized
    let query_token_url = format!("http://{}/api/ws?token=ws-secret-key", addr);
    let resp = client
        .get(&query_token_url)
        .header("Origin", "http://127.0.0.1:3000")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "Query string tokens must be rejected");

    // 4. Valid local origin with Bearer token header -> Accepted (not 401/403)
    let resp = client
        .get(&url)
        .header("Origin", "http://127.0.0.1:3000")
        .header("Authorization", "Bearer ws-secret-key")
        .send()
        .await
        .unwrap();
    // HTTP client without WS handshake upgrade headers gets 400 Bad Request or 426 Upgrade Required from Axum, NOT 401 or 403!
    assert!(resp.status() != 401 && resp.status() != 403);
}

#[tokio::test]
async fn test_fail_closed_when_auth_token_missing_and_remote_bind_guard() {
    use rustrict::server::{validate_controller_bind, ControllerBindConfig};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let bus = EventBus::new(10);
    let hosts = Arc::new(parking_lot::RwLock::new(vec![]));
    let state = Arc::new(AppState::new_for_testing(bus, hosts, None, None));

    let remote_cfg = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 3001),
        allow_remote: false,
        tls: None,
        trusted_proxy_mode: false,
    };
    assert!(validate_controller_bind(&remote_cfg, &state).is_err());

    let remote_no_auth = ControllerBindConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 3001),
        allow_remote: true,
        tls: None,
        trusted_proxy_mode: false,
    };
    assert!(validate_controller_bind(&remote_no_auth, &state).is_err());

    let app = create_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let hosts_resp = client
        .get(format!("http://{}/api/hosts", addr))
        .send()
        .await
        .unwrap();
    assert_eq!(hosts_resp.status(), 401);

    let telem_resp = client
        .post(format!("http://{}/api/agent/telemetry", addr))
        .json(&serde_json::json!({"device_id": "node-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(telem_resp.status(), 401);
}
