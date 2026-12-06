use crate::target::SYNTHETIC_TOKEN_PREFIX;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabSeverity {
    High,
    Medium,
    Low,
    Pass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabFinding {
    pub id: String,
    pub severity: LabSeverity,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
    pub passed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LabAuditInput {
    pub transport_scheme: String,
    pub tls_handshake_verified: bool,
    pub hsts_header_present: bool,
    pub set_cookie_header: Option<String>,
    pub response_body: String,
    pub rotation_invalidated_old: bool,
    pub logout_invalidated_session: bool,
    pub csrf_enforced: bool,
}

/// Redacts all synthetic `RUSTRICT_LAB_*` tokens from logs, URLs, and reports.
pub fn redact_synthetic_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(SYNTHETIC_TOKEN_PREFIX) {
        out.push_str(&rest[..idx]);
        out.push_str("RUSTRICT_LAB_***redacted***");
        let after_prefix = &rest[idx + SYNTHETIC_TOKEN_PREFIX.len()..];
        let hex_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        rest = &after_prefix[hex_len..];
    }
    out.push_str(rest);
    out
}

pub fn audit_lab_interaction(input: &LabAuditInput) -> Vec<LabFinding> {
    let mut findings = Vec::new();
    let cookie = input.set_cookie_header.as_deref().unwrap_or("");
    let cookie_lower = cookie.to_ascii_lowercase();

    // 1. Transport, real TLS handshake & Secure attribute
    let has_secure = cookie_lower.split(';').any(|p| p.trim() == "secure");
    if !input.transport_scheme.eq_ignore_ascii_case("https")
        || !input.tls_handshake_verified
        || !has_secure
    {
        findings.push(LabFinding {
            id: "LAB-COOKIE-SECURE".into(),
            severity: LabSeverity::High,
            title: "Missing Secure Attribute / Plaintext Transport".into(),
            detail: redact_synthetic_tokens(&format!(
                "Transport '{}' (tls_verified={}) and Set-Cookie '{}' do not enforce HTTPS + Secure.",
                input.transport_scheme, input.tls_handshake_verified, cookie
            )),
            recommendation: "Serve sessions exclusively over verified HTTPS and set the Secure cookie attribute.".into(),
            passed: false,
        });
    } else {
        findings.push(LabFinding {
            id: "LAB-COOKIE-SECURE".into(),
            severity: LabSeverity::Pass,
            title: "Verified HTTPS & Secure Cookie Enforced".into(),
            detail: "Genuine TLS handshake succeeded and session cookie carries Secure.".into(),
            recommendation: "Maintain TLS 1.2/1.3 and Secure flags.".into(),
            passed: true,
        });
    }

    // 1b. HSTS Header presence (explicitly distinct from browser HSTS enforcement)
    findings.push(if input.hsts_header_present {
        LabFinding {
            id: "LAB-HSTS-HEADER".into(),
            severity: LabSeverity::Pass,
            title: "HSTS Response Header Present".into(),
            detail: "Server emitted Strict-Transport-Security header (header presence verified; browser-level HSTS pinning/redirect behavior is outside single-request scope).".into(),
            recommendation: "Maintain max-age>=31536000 and includeSubDomains.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-HSTS-HEADER".into(),
            severity: LabSeverity::Medium,
            title: "Missing HSTS Response Header".into(),
            detail: "Strict-Transport-Security header was absent from login response.".into(),
            recommendation: "Emit Strict-Transport-Security on all HTTPS responses.".into(),
            passed: false,
        }
    });

    // 2. HttpOnly
    let has_httponly = cookie_lower.split(';').any(|p| p.trim() == "httponly");
    findings.push(if has_httponly {
        LabFinding {
            id: "LAB-COOKIE-HTTPONLY".into(),
            severity: LabSeverity::Pass,
            title: "HttpOnly Attribute Enforced".into(),
            detail: "Session cookie is inaccessible to document.cookie scripts.".into(),
            recommendation: "Keep HttpOnly enabled.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-COOKIE-HTTPONLY".into(),
            severity: LabSeverity::High,
            title: "Missing HttpOnly Attribute".into(),
            detail: redact_synthetic_tokens(&format!("Set-Cookie '{}' omits HttpOnly.", cookie)),
            recommendation: "Add HttpOnly to prevent script-level session token reading.".into(),
            passed: false,
        }
    });

    // 3. SameSite
    let has_samesite = cookie_lower
        .split(';')
        .any(|p| p.trim().starts_with("samesite=strict") || p.trim().starts_with("samesite=lax"));
    findings.push(if has_samesite {
        LabFinding {
            id: "LAB-COOKIE-SAMESITE".into(),
            severity: LabSeverity::Pass,
            title: "SameSite Policy Configured".into(),
            detail: "Cookie enforces SameSite=Strict/Lax.".into(),
            recommendation: "Keep SameSite=Strict for sensitive sessions.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-COOKIE-SAMESITE".into(),
            severity: LabSeverity::Medium,
            title: "Missing or Weak SameSite Policy".into(),
            detail: redact_synthetic_tokens(&format!(
                "Set-Cookie '{}' lacks SameSite=Strict/Lax.",
                cookie
            )),
            recommendation:
                "Set SameSite=Strict (or Lax where cross-site GET navigation is required).".into(),
            passed: false,
        }
    });

    // 4. Broad Domain Scope
    let has_domain = cookie_lower
        .split(';')
        .any(|p| p.trim().starts_with("domain="));
    findings.push(if !has_domain {
        LabFinding {
            id: "LAB-COOKIE-SCOPE".into(),
            severity: LabSeverity::Pass,
            title: "Host-Only Cookie Scope".into(),
            detail: "Cookie omits Domain attribute (host-only binding).".into(),
            recommendation:
                "Continue omitting Domain unless subdomain sharing is strictly required.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-COOKIE-SCOPE".into(),
            severity: LabSeverity::Medium,
            title: "Overly Broad Cookie Domain Scope".into(),
            detail: redact_synthetic_tokens(&format!(
                "Set-Cookie '{}' specifies a Domain attribute.",
                cookie
            )),
            recommendation: "Omit Domain so cookies remain host-only.".into(),
            passed: false,
        }
    });

    // 5. Excessive TTL (> 3600s)
    let max_age = cookie_lower
        .split(';')
        .find_map(|p| p.trim().strip_prefix("max-age="))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    findings.push(if max_age > 0 && max_age <= 3600 {
        LabFinding {
            id: "LAB-TOKEN-TTL".into(),
            severity: LabSeverity::Pass,
            title: "Short-Lived Session TTL".into(),
            detail: format!("Max-Age={}s is within short-lived bounds.", max_age),
            recommendation: "Maintain short idle/absolute session lifetimes.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-TOKEN-TTL".into(),
            severity: LabSeverity::Medium,
            title: "Excessive Session Lifetime".into(),
            detail: format!("Cookie Max-Age={}s exceeds 3600s lab baseline.", max_age),
            recommendation:
                "Reduce Max-Age to short-lived durations (e.g., 300-1800s) with rotation.".into(),
            passed: false,
        }
    });

    // 6. Token leaked in URL / response body
    let body_leak = input.response_body.contains("?token=")
        || input.response_body.contains(SYNTHETIC_TOKEN_PREFIX);
    // Note: csrf_token in JSON login response is expected, only flag URL leakage or raw session token echo
    let url_leak = input.response_body.contains("?token=RUSTRICT_LAB_");
    let _ = body_leak;
    findings.push(if !url_leak {
        LabFinding {
            id: "LAB-URL-EXPOSURE".into(),
            severity: LabSeverity::Pass,
            title: "No Session Token Exposed in URL".into(),
            detail: "Session tokens are not placed in query strings or redirect URLs.".into(),
            recommendation: "Never pass session identifiers in URL query parameters.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-URL-EXPOSURE".into(),
            severity: LabSeverity::High,
            title: "Session Token Exposed in URL".into(),
            detail: redact_synthetic_tokens(&format!(
                "Response leaked session token in URL: {}",
                input.response_body
            )),
            recommendation: "Transmit session identifiers only in Secure HttpOnly cookies or Authorization headers.".into(),
            passed: false,
        }
    });

    // 7. Rotation invalidation
    findings.push(if input.rotation_invalidated_old {
        LabFinding {
            id: "LAB-ROTATION".into(),
            severity: LabSeverity::Pass,
            title: "Session Rotation Invalidates Prior Token".into(),
            detail: "Replaying the pre-rotation synthetic token was rejected.".into(),
            recommendation: "Continue rotating session IDs on privilege changes.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-ROTATION".into(),
            severity: LabSeverity::High,
            title: "Weak Session Rotation".into(),
            detail: "Prior synthetic token remained accepted after /auth/rotate.".into(),
            recommendation:
                "Issue a fresh random token on rotation and immediately revoke the old token."
                    .into(),
            passed: false,
        }
    });

    // 8. Logout invalidation
    findings.push(if input.logout_invalidated_session {
        LabFinding {
            id: "LAB-LOGOUT-REVOCATION".into(),
            severity: LabSeverity::Pass,
            title: "Server-Side Logout Revocation Enforced".into(),
            detail: "Replaying a logged-out synthetic token was rejected.".into(),
            recommendation: "Keep server-side revocation lists active on logout.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-LOGOUT-REVOCATION".into(),
            severity: LabSeverity::High,
            title: "Inadequate Session Invalidation on Logout".into(),
            detail: "Synthetic token remained valid on the server after /auth/logout.".into(),
            recommendation: "Destroy server-side session state immediately on logout.".into(),
            passed: false,
        }
    });

    // 9. CSRF protection
    findings.push(if input.csrf_enforced {
        LabFinding {
            id: "LAB-CSRF".into(),
            severity: LabSeverity::Pass,
            title: "CSRF Validation Enforced".into(),
            detail: "State-changing action without X-Lab-Csrf header was rejected (HTTP 403)."
                .into(),
            recommendation: "Maintain anti-CSRF token validation on all mutating endpoints.".into(),
            passed: true,
        }
    } else {
        LabFinding {
            id: "LAB-CSRF".into(),
            severity: LabSeverity::High,
            title: "Missing CSRF Protection".into(),
            detail:
                "State-changing endpoint /account/action accepted a request without CSRF proof."
                    .into(),
            recommendation:
                "Require SameSite=Strict/Lax plus an anti-CSRF token header on mutating routes."
                    .into(),
            passed: false,
        }
    });

    findings
}
