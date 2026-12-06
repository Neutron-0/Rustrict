use rustrict_agent::telemetry::{AgentConfig, AgentTelemetry, TelemetryCollector};

#[test]
fn test_agent_telemetry_collection_and_heartbeat() {
    let config = AgentConfig {
        controller_url: "https://192.168.1.1:8443/api/agent/heartbeat".into(),
        enrollment_token: "test-enrollment-token-xyz".into(),
        heartbeat_interval_secs: 15,
        collect_app_activity: true,
        explicit_device_id: None,
    };

    let collector = TelemetryCollector::new(config);
    let telemetry = collector.collect_metrics();

    assert!(!telemetry.device_id.is_empty());
    assert!(!telemetry.hostname.is_empty());
    assert!(telemetry.memory_total_bytes > 0);
    assert!(telemetry.memory_used_bytes > 0);
    assert!(telemetry.memory_used_bytes <= telemetry.memory_total_bytes);
    assert!(telemetry.uptime_secs > 0);

    // Format heartbeat payload for controller submission
    let payload_json = collector
        .format_heartbeat_payload(&telemetry)
        .expect("Serialization failed");
    assert!(payload_json.contains("device_id"));
    assert!(payload_json.contains("hostname"));
    assert!(payload_json.contains("memory_total_bytes"));

    // Assert no enrollment token substring leaks in device_id or payload
    assert!(!telemetry.device_id.contains("test-enr"));
    assert!(!payload_json.contains("test-enrollment-token-xyz"));

    // Verify deserialization matches
    let parsed: AgentTelemetry =
        serde_json::from_str(&payload_json).expect("Deserialization failed");
    assert_eq!(parsed.device_id, telemetry.device_id);
    assert_eq!(parsed.hostname, telemetry.hostname);
}

#[tokio::test]
async fn test_agent_send_heartbeat() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let config = AgentConfig {
        controller_url: format!("http://{}/api/agent/telemetry", addr),
        enrollment_token: "test-token".into(),
        heartbeat_interval_secs: 15,
        collect_app_activity: true,
        explicit_device_id: None,
    };
    let collector = TelemetryCollector::new(config);
    let client = reqwest::Client::new();
    let res = collector.send_heartbeat(&client).await;
    assert!(res.is_ok(), "Heartbeat failed: {:?}", res);
}

#[test]
fn test_windows_socket_attribution_etw_parser_and_dpapi_credentials() {
    use rustrict_agent::dns_etw::{parse_dns_etw_user_data, DnsEtwMonitor};
    use rustrict_agent::enrollment::{load_credentials, save_credentials, DeviceCredentials};
    use rustrict_agent::process_sockets::collect_socket_snapshot;

    let snap = collect_socket_snapshot();
    // On Windows this enumerates live local IPs/sockets; should never panic.
    let _ = snap.warnings.len();

    // Parse synthetic Event ID 3008 UTF-16LE DNS QueryName + u32 QueryType (28 = AAAA)
    let mut user_data: Vec<u8> = "api.openai.com\0"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    user_data.extend_from_slice(&28u32.to_le_bytes());
    let obs = parse_dns_etw_user_data(3008, 4321, &user_data).expect("Should parse DNS ETW");
    assert_eq!(obs.qname, "api.openai.com");
    assert_eq!(obs.query_type, 28);
    assert_eq!(obs.process_id, Some(4321));

    // Event ID 3010 carries QueryName + DnsServerIpAddress (no QueryType field)
    let mut data_3010: Vec<u8> = "youtube.com\0"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    data_3010.extend_from_slice(
        &"1.1.1.1\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect::<Vec<u8>>(),
    );
    let obs_3010 = parse_dns_etw_user_data(3010, 100, &data_3010).expect("Should parse 3010");
    assert_eq!(obs_3010.qname, "youtube.com");
    assert_eq!(obs_3010.query_type, 0);

    // Malformed / unsupported event ID rejected cleanly
    assert!(parse_dns_etw_user_data(9999, 100, &user_data).is_none());
    assert!(parse_dns_etw_user_data(3008, 100, &[0, 0]).is_none());

    // Repeated start + immediate stop cycles must never deadlock
    for _ in 0..2 {
        let mon = DnsEtwMonitor::start();
        let _ = mon.status();
        mon.stop();
    }

    // DPAPI credential round-trip
    let tmp_path = std::env::temp_dir().join("rustrict_agent_test_creds.bin");
    let creds = DeviceCredentials {
        device_id: "test-node-dpapi".into(),
        device_token: "rst_dev_secret_12345".into(),
    };
    save_credentials(&tmp_path, &creds).unwrap();
    let loaded = load_credentials(&tmp_path).unwrap();
    assert_eq!(loaded.device_id, "test-node-dpapi");
    assert_eq!(loaded.device_token, "rst_dev_secret_12345");
    let _ = std::fs::remove_file(&tmp_path);
}
