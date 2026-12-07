use rustrict_session_lab::auditor::redact_synthetic_tokens;
use rustrict_session_lab::replay::validate_synthetic_token;
use rustrict_session_lab::{
    run_lab_simulation, start_lab_inspection_proxy, start_synthetic_target_with_config,
    validate_bind_scope, LabBindConfig, LabInspectionProxyConfig, LabProfile, LabTargetConfig,
};

#[test]
fn test_loopback_isolation_and_synthetic_token_guard() {
    let loopback = LabBindConfig::default();
    assert!(validate_bind_scope(&loopback).is_ok());

    let non_loopback_blocked = LabBindConfig {
        bind_ip: "192.168.1.50".parse().unwrap(),
        port: 8080,
        allow_lab_network: false,
    };
    assert!(validate_bind_scope(&non_loopback_blocked).is_err());

    let non_loopback_explicit = LabBindConfig {
        bind_ip: "192.168.1.50".parse().unwrap(),
        port: 8080,
        allow_lab_network: true,
    };
    assert!(validate_bind_scope(&non_loopback_explicit).is_ok());

    assert!(validate_synthetic_token("RUSTRICT_LAB_deadbeef01").is_ok());
    assert!(validate_synthetic_token("sessionid=real_prod_cookie").is_err());

    let redacted = redact_synthetic_tokens("token=RUSTRICT_LAB_abcdef1234567890&ok=1");
    assert!(!redacted.contains("abcdef1234567890"));
    assert!(redacted.contains("RUSTRICT_LAB_***redacted***"));
}

#[tokio::test]
async fn test_insecure_vs_hardened_lab_profiles() {
    let insecure = run_lab_simulation(LabProfile::Insecure).await.unwrap();
    assert_eq!(insecure.profile, LabProfile::Insecure);
    assert_eq!(insecure.transport_scheme, "http");
    assert!(!insecure.tls_handshake_verified);
    assert!(!insecure.hsts_header_present);
    assert!(!insecure.replay_blocked_after_rotation);
    assert!(!insecure.replay_blocked_after_logout);
    assert!(!insecure.csrf_blocked_without_token);
    assert!(insecure.passed_checks < insecure.total_checks);

    let hardened = run_lab_simulation(LabProfile::Hardened).await.unwrap();
    assert_eq!(hardened.profile, LabProfile::Hardened);
    assert_eq!(hardened.transport_scheme, "https");
    assert!(hardened.target_url.starts_with("https://"));
    assert!(hardened.tls_handshake_verified);
    assert!(hardened.hsts_header_present);
    assert!(hardened.replay_blocked_after_rotation);
    assert!(hardened.replay_blocked_after_logout);
    assert!(hardened.csrf_blocked_without_token);
    assert_eq!(hardened.passed_checks, hardened.total_checks);
}

#[tokio::test]
async fn test_controlled_tls_inspection_proxy_and_session_security_defenses() {
    let target = start_synthetic_target_with_config(
        LabProfile::Hardened,
        LabTargetConfig {
            bind_cfg: LabBindConfig::default(),
            session_ttl_ms: 5_000,
            allowed_origin: Some("https://lab.local".to_string()),
        },
    )
    .await
    .unwrap();

    let proxy = start_lab_inspection_proxy(LabInspectionProxyConfig {
        bind_cfg: LabBindConfig::default(),
        allowed_upstream: target.addr,
        upstream_cert_der: target.cert_der().unwrap().to_vec(),
    })
    .await
    .unwrap();

    let caps = proxy.capabilities();
    assert!(caps.loopback_only_default);
    assert!(!caps.os_trust_store_modified);
    assert!(caps
        .unsupported_protocols
        .contains(&"quic_application_payloads".to_string()));

    // Dedicated test client trusts ONLY the in-memory lab proxy certificate
    let proxy_cert = reqwest::Certificate::from_der(proxy.cert_der()).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(proxy_cert)
        .build()
        .unwrap();
    let proxy_url = proxy.base_url();

    // Non-allowlisted upstream request must be rejected fail-closed (403)
    let blocked = client
        .get(format!("{}/auth/me", proxy_url))
        .header("X-Lab-Upstream", "192.0.2.99:443")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(proxy.blocked_non_allowlisted_count(), 1);

    // 1. Login over real HTTPS through controlled lab proxy
    let login_resp = client
        .post(format!("{}/auth/login", proxy_url))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let tok1 = set_cookie
        .split(';')
        .next()
        .unwrap()
        .trim()
        .strip_prefix("lab_session=")
        .unwrap()
        .to_string();
    assert!(validate_synthetic_token(&tok1).is_ok());

    // 2. Single-use ticket + Origin binding
    let tkt_resp = client
        .post(format!("{}/auth/ticket", proxy_url))
        .header("Cookie", format!("lab_session={}", tok1))
        .header("Origin", "https://lab.local")
        .send()
        .await
        .unwrap();
    assert_eq!(tkt_resp.status(), reqwest::StatusCode::OK);
    let tkt_json: serde_json::Value = tkt_resp.json().await.unwrap();
    let ticket = tkt_json["ticket"].as_str().unwrap().to_string();

    // Origin mismatch rejected (403)
    let bad_origin = client
        .post(format!("{}/auth/redeem-ticket", proxy_url))
        .header("Origin", "https://evil.example")
        .json(&serde_json::json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // First valid redemption succeeds
    let redeem_ok = client
        .post(format!("{}/auth/redeem-ticket", proxy_url))
        .header("Origin", "https://lab.local")
        .json(&serde_json::json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(redeem_ok.status(), reqwest::StatusCode::OK);

    // Second redemption (single-use / reuse detection) rejected
    let redeem_reuse = client
        .post(format!("{}/auth/redeem-ticket", proxy_url))
        .header("Origin", "https://lab.local")
        .json(&serde_json::json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(redeem_reuse.status(), reqwest::StatusCode::UNAUTHORIZED);
    let reuse_body: serde_json::Value = redeem_reuse.json().await.unwrap();
    assert_eq!(reuse_body["reuse_detected"], true);

    // 3. Rotation + replay of old token triggers reuse detection & invalidates family!
    let rot_resp = client
        .post(format!("{}/auth/rotate", proxy_url))
        .header("Cookie", format!("lab_session={}", tok1))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), reqwest::StatusCode::OK);
    let tok2 = rot_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .strip_prefix("lab_session=")
        .unwrap()
        .to_string();
    assert_ne!(tok1, tok2);

    // Replay old tok1 -> rejected with reuse_detected=true AND revokes tok2 family!
    let replay_old = client
        .get(format!("{}/auth/me", proxy_url))
        .header("Cookie", format!("lab_session={}", tok1))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_old.status(), reqwest::StatusCode::UNAUTHORIZED);
    let tok2_after_reuse = client
        .get(format!("{}/auth/me", proxy_url))
        .header("Cookie", format!("lab_session={}", tok2))
        .send()
        .await
        .unwrap();
    assert_eq!(tok2_after_reuse.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 4. Explicit revocation
    let login2 = client
        .post(format!("{}/auth/login", proxy_url))
        .send()
        .await
        .unwrap();
    let tok3 = login2
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .strip_prefix("lab_session=")
        .unwrap()
        .to_string();
    let rev = client
        .post(format!("{}/auth/revoke", proxy_url))
        .header("Cookie", format!("lab_session={}", tok3))
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), reqwest::StatusCode::OK);
    let me_after_rev = client
        .get(format!("{}/auth/me", proxy_url))
        .header("Cookie", format!("lab_session={}", tok3))
        .send()
        .await
        .unwrap();
    assert_eq!(me_after_rev.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 5. Verify inspected proxy exchanges are lab_only_decrypted and NEVER contain raw tokens!
    let exchanges = proxy.inspected_exchanges();
    assert!(!exchanges.is_empty());
    let serialized = serde_json::to_string(&exchanges).unwrap();
    assert!(!serialized.contains(&tok1));
    assert!(!serialized.contains(&tok2));
    assert!(!serialized.contains(&tok3));
    assert!(!serialized.contains(&ticket));
    assert!(exchanges
        .iter()
        .all(|e| e.inspection_scope == "lab_only_decrypted"));

    proxy.stop();
    target.stop();

    // 6. Token expiration test (short TTL)
    let short_target = start_synthetic_target_with_config(
        LabProfile::Hardened,
        LabTargetConfig {
            bind_cfg: LabBindConfig::default(),
            session_ttl_ms: 40,
            allowed_origin: None,
        },
    )
    .await
    .unwrap();
    let short_cert = reqwest::Certificate::from_der(short_target.cert_der().unwrap()).unwrap();
    let short_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(short_cert)
        .build()
        .unwrap();
    let short_login = short_client
        .post(format!("{}/auth/login", short_target.base_url()))
        .send()
        .await
        .unwrap();
    let short_tok = short_login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .strip_prefix("lab_session=")
        .unwrap()
        .to_string();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let expired_resp = short_client
        .get(format!("{}/auth/me", short_target.base_url()))
        .header("Cookie", format!("lab_session={}", short_tok))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    short_target.stop();
}
