# Known Gaps & Defect Register (Audit Remediation Tracking)

This document tracks all findings identified during the 2026-11-27 independent code review and records their remediation and verification status.

| Finding ID | Severity | Area | Description | Status | Remediation Summary |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **S0-1** | S0 | Packet Path | Limiter drops all IPv6 and short (<20 bytes) forwarded packets | **Remediated** | IPv6 (`version != 4`) and short packets (< 20 bytes) forwarded unchanged via `send_fn`. |
| **S0-2** | S0 | Honesty | `lab-sim` fabricates blue-team detection | **Remediated** | Deleted fabricated `lab_simulation.rs` and CLI commands. Zero synthetic detection claims. |
| **S1-1** | S1 | API | Server binds to `0.0.0.0` with no auth and permissive CORS | **Remediated** | Bound strictly to loopback (`127.0.0.1`), CORS restricted to loopback origins, mandatory bearer auth. |
| **S1-2** | S1 | API | Unauthenticated telemetry endpoint accepts arbitrary JSON without size limits | **Remediated** | Typed `AgentTelemetryPayload` with `DefaultBodyLimit::max(64 * 1024)` and bearer auth. |
| **S1-3** | S1 | API | REST/WS hosts list not wired to CLI engine | **Remediated** | Attached shared `hosts_state` and `EventBus` bridge between interactive REPL and API server. |
| **S1-4** | S1 | Agent | Agent leaks token prefix as device_id and hardcodes metrics | **Remediated** | Device ID generated from 16-byte CSPRNG random hex string; telemetry schema uses real metrics; HTTPS enforced outside localhost. |
| **S1-5** | S1 | Agent | Default dev token in agent; server ignores bearer auth | **Remediated** | Removed default dev token; required `RUSTRICT_ENROLLMENT_TOKEN`; server validates bearer header. |
| **S1-6** | S1 | Honesty | `resilience on` prints unverified success | **Remediated** | Removed dispatch-only unverified claims from CLI commands. |
| **S1-7** | S1 | Honesty | `tunnel` claims full tunnel with static key and no TUN adapter | **Remediated** | Removed fabricated `tunnel` command and deleted `--tunnel-relay` CLI flag in accordance with ADR D1; full tunnel server deferred. |
| **S1-8** | S1 | Honesty | `alerts` shows synthetic status row | **Remediated** | Removed hardcoded sensory alert rows. |
| **S1-9** | S1 | Honesty | `flows` shows synthetic flows | **Remediated** | Removed synthetic flows, displays genuine `FlowTracker` active state. |
| **S1-10** | S1 | Honesty | `attack-graph` displays hardcoded self->gateway edge | **Remediated** | Requires real scanned device inventory, no synthetic fake edges. |
| **S1-11** | S1 | State | Block list loaded from unverified JSON with CWD fallback | **Remediated** | Removed CWD fallback; strictly uses system `%ProgramData%\Rustrict` (%APPDATA% fallback) with HMAC-SHA256 signature envelope. |
| **S1-12** | S1 | State | Save failures ignored while reporting persistent | **Remediated** | `save()` errors propagated; `h.persistent_block` rolled back on failure with diagnostic output. |
| **S1-13** | S1 | Recovery | Slow PowerShell in console handler; forwarding remains enabled on crash | **Remediated** | Durable forwarding journal in ProgramData with `sync_all` before NetIPInterface mutation; startup reconciliation. |
| **S1-14** | S1 | Supply Chain | Branch-head installer without independent checksum verification | **Remediated** | Pinned release tag (`2.0.2`), removed raw branch-head URLs, enforced mandatory SHA-256 verification. |
| **S1-15** | S1 | Reporting | Export tools hard-code old version string | **Remediated** | Updated `export_json` and `export_sarif` to use `env!("CARGO_PKG_VERSION")`; escaped Markdown table cells. |
| **S1-16** | S1 | Redaction | Evidence bundle redaction fails open on invalid JSON | **Remediated** | `build_evidence_bundle` fails closed with `Err(SecurityViolation)` on serialization/sanitization failure. |
| **S1-17** | S1 | Injection | curl config files escape only `"` allowing directive injection via newlines/backslashes | **Remediated** | Implemented `escape_curl_config_value` rejecting control chars and newlines; bodies passed via `AutoCleanFile`. |
| **S1-18** | S1 | Transport | Inconsistent transport security across router providers | **Remediated** | Central `validate_endpoint_security` requiring HTTPS across all router providers. |
| **S1-19** | S1 | Lockout | Network-wide router policies bypass central lockout check | **Partial** | Central policy engine checks `management_plane_safe` for network-wide scope; hardware providers structure rules to preserve router IP/management ports. |
| **S1-20** | S1 | Identity | Persistent blocks re-armed without re-resolving MAC | **Remediated** | Wired `probe_ip` prior to restoring persistent blocks; skips stale IP/MAC mismatches. |
| **S2-1** | S2 | Crypto | Snapshot fingerprint uses `DefaultHasher` instead of SHA-256 | **Remediated** | Replaced `DefaultHasher` with authentic SHA-256 (`sha2` crate). |
| **S2-2** | S2 | Shaping | Delay simulation caps sleep at 50 ms and reorders packets | **Remediated** | Delay worker sleeps until `pkt.send_at` without 50ms early-exit cutoff. |
| **S2-3** | S2 | Shaping | Token bucket negative calculation & burst floor | **Remediated** | Debit-on-schedule debiting with 1500-byte MTU + 38-byte framing floor (12,304 bits) ensuring low-rate flows pace without packet loss. |
| **S2-4** | S2 | Availability | Dropped packets on WinDivert loop termination | **Remediated** | Graceful handle shutdown and draining/re-injection of queued packets on loop termination. |
| **S2-10** | S2 | Legal | WinDivert binaries committed without third-party notices | **Remediated** | Added `THIRD_PARTY_NOTICES.md` with LGPL-3.0 attribution, source code link, and relinking instructions. |
| **S2-13** | S2 | State Model | PolicyLifecycleState default is Active instead of Unknown | **Remediated** | Handled ambiguous router operations as `Unknown` before verification. |
| **S2-14** | S2 | Probes | TLS audit false positives/negatives | **Remediated** | Added SNI, supported versions (TLS 1.3/1.2), groups and signatures to ClientHello; full record read loop. |
| **S2-16** | S2 | Probes | Port scan budget unbounded, port 0 accepted | **Remediated** | Rejected port 0, capped scan budget at 4096 ports, multi-read CRLF banner loop, added cancellation. |
| **S2-17** | S2 | Release | Workflow actions unpinned, unsigned releases | **Remediated** | Pinned GitHub actions to immutable commit SHAs in `windows.yml` and `release.yml`. |
| **S2-20** | S2 | Lifecycle | No adapter change / sleep / power broadcast watcher | **Remediated** | Implemented `AdapterConnectivityMonitor` and change watcher hooks in `platform/windows.rs`. |
| **S3-13** | S3 | Teardown | Panic skips spoofer stop and leaves IP forwarding enabled | **Remediated** | Added `InteractiveExitGuard` RAII and panic hook calling `platform::cleanup_forwarding()`. |
