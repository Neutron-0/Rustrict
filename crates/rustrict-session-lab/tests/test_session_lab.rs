use rustrict_session_lab::auditor::redact_synthetic_tokens;
use rustrict_session_lab::replay::validate_synthetic_token;
use rustrict_session_lab::{run_lab_simulation, validate_bind_scope, LabBindConfig, LabProfile};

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
