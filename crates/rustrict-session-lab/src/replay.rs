use crate::auditor::{audit_lab_interaction, redact_synthetic_tokens, LabAuditInput, LabFinding};
use crate::target::{start_synthetic_target, LabBindConfig, LabProfile, SYNTHETIC_TOKEN_PREFIX};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabLifecycleEvent {
    pub step: String,
    pub detail: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabRunReport {
    pub run_id: String,
    pub profile: LabProfile,
    pub target_url: String,
    pub transport_scheme: String,
    pub tls_handshake_verified: bool,
    pub hsts_header_present: bool,
    pub lifecycle: Vec<LabLifecycleEvent>,
    pub findings: Vec<LabFinding>,
    pub replay_blocked_after_rotation: bool,
    pub replay_blocked_after_logout: bool,
    pub csrf_blocked_without_token: bool,
    pub passed_checks: usize,
    pub total_checks: usize,
}

/// Validates that any replay input strictly belongs to the synthetic lab namespace
/// and never accepts arbitrary third-party cookies or production credentials.
pub fn validate_synthetic_token(token: &str) -> Result<(), String> {
    if !token.starts_with(SYNTHETIC_TOKEN_PREFIX) {
        return Err(format!(
            "Refusing non-synthetic token: replay engine only accepts '{}' tokens",
            SYNTHETIC_TOKEN_PREFIX
        ));
    }
    Ok(())
}

/// Runs a complete, isolated synthetic session security simulation against a local
/// loopback synthetic target application and shuts it down cleanly before returning.
pub async fn run_lab_simulation(profile: LabProfile) -> Result<LabRunReport, String> {
    let target = start_synthetic_target(profile, LabBindConfig::default()).await?;
    let base_url = target.base_url();
    let transport_scheme = target.effective_scheme().to_string();
    let tls_handshake_verified = transport_scheme == "https";

    let mut builder = reqwest::Client::builder().no_proxy();
    if let Some(cert_der) = target.cert_der() {
        let cert = reqwest::Certificate::from_der(cert_der)
            .map_err(|e| format!("Failed to parse lab root cert: {}", e))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder.build().map_err(|e| e.to_string())?;

    let mut lifecycle = Vec::new();

    // 1. Login -> obtain synthetic cookie (over verified HTTPS for Hardened)
    let login_resp = client
        .post(format!("{}/auth/login", base_url))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let hsts_header_present = login_resp
        .headers()
        .contains_key("strict-transport-security");
    let set_cookie = login_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let login_body = login_resp.text().await.unwrap_or_default();

    let raw_token = set_cookie
        .as_deref()
        .and_then(|c| c.split(';').next())
        .and_then(|kv| kv.trim().strip_prefix("lab_session="))
        .ok_or_else(|| "Synthetic target did not emit lab_session cookie".to_string())?
        .to_string();
    validate_synthetic_token(&raw_token)?;

    lifecycle.push(LabLifecycleEvent {
        step: "1. Issue Synthetic Session".into(),
        detail: redact_synthetic_tokens(&format!("Issued synthetic cookie: {}", raw_token)),
        outcome: "OK".into(),
    });

    // 2. Verify initial session works
    let me_ok = client
        .get(format!("{}/auth/me", base_url))
        .header("Cookie", format!("lab_session={}", raw_token))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .status()
        .is_success();
    lifecycle.push(LabLifecycleEvent {
        step: "2. Baseline Authenticated Request".into(),
        detail: "Verified synthetic session access to /auth/me".into(),
        outcome: if me_ok { "ACCEPTED" } else { "REJECTED" }.into(),
    });

    // 3. Test CSRF without X-Lab-Csrf header
    let csrf_status = client
        .post(format!("{}/account/action", base_url))
        .header("Cookie", format!("lab_session={}", raw_token))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .status();
    let csrf_blocked = !csrf_status.is_success();
    lifecycle.push(LabLifecycleEvent {
        step: "3. Missing-CSRF Action Attempt".into(),
        detail: "POST /account/action with cookie only (no CSRF token)".into(),
        outcome: format!(
            "HTTP {} ({})",
            csrf_status.as_u16(),
            if csrf_blocked { "BLOCKED" } else { "ALLOWED" }
        ),
    });

    // 4. Rotate session and attempt replay of old token
    let rotate_resp = client
        .post(format!("{}/auth/rotate", base_url))
        .header("Cookie", format!("lab_session={}", raw_token))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let rotated_token = rotate_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .and_then(|kv| kv.trim().strip_prefix("lab_session="))
        .unwrap_or(&raw_token)
        .to_string();

    let replay_old_status = client
        .get(format!("{}/auth/me", base_url))
        .header("Cookie", format!("lab_session={}", raw_token))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .status();
    let replay_blocked_after_rotation = !replay_old_status.is_success();
    lifecycle.push(LabLifecycleEvent {
        step: "4. Controlled Replay After Rotation".into(),
        detail: "Replayed pre-rotation synthetic token against /auth/me".into(),
        outcome: if replay_blocked_after_rotation {
            "REPLAY_BLOCKED".into()
        } else {
            "REPLAY_SUCCEEDED (VULNERABLE)".into()
        },
    });

    // 5. Logout current token and attempt replay
    let _ = client
        .post(format!("{}/auth/logout", base_url))
        .header("Cookie", format!("lab_session={}", rotated_token))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let replay_logout_status = client
        .get(format!("{}/auth/me", base_url))
        .header("Cookie", format!("lab_session={}", rotated_token))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .status();
    let replay_blocked_after_logout = !replay_logout_status.is_success();
    lifecycle.push(LabLifecycleEvent {
        step: "5. Controlled Replay After Logout".into(),
        detail: "Replayed logged-out synthetic token against /auth/me".into(),
        outcome: if replay_blocked_after_logout {
            "REPLAY_BLOCKED".into()
        } else {
            "REPLAY_SUCCEEDED (VULNERABLE)".into()
        },
    });

    target.stop();

    let findings = audit_lab_interaction(&LabAuditInput {
        transport_scheme: transport_scheme.clone(),
        tls_handshake_verified,
        hsts_header_present,
        set_cookie_header: set_cookie,
        response_body: login_body,
        rotation_invalidated_old: replay_blocked_after_rotation,
        logout_invalidated_session: replay_blocked_after_logout,
        csrf_enforced: csrf_blocked,
    });

    let passed_checks = findings.iter().filter(|f| f.passed).count();
    let total_checks = findings.len();
    let run_id = format!(
        "lab-{}-{}",
        match profile {
            LabProfile::Insecure => "insecure",
            LabProfile::Hardened => "hardened",
        },
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );

    Ok(LabRunReport {
        run_id,
        profile,
        target_url: base_url,
        transport_scheme,
        tls_handshake_verified,
        hsts_header_present,
        lifecycle,
        findings,
        replay_blocked_after_rotation,
        replay_blocked_after_logout,
        csrf_blocked_without_token: csrf_blocked,
        passed_checks,
        total_checks,
    })
}
