# Rustrict Audit Defects Remediation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remediate all 23 findings from `docs/RUSTRICT_DEFECTS_REVIEW.md`, ensuring all functionality is genuine, robust, panic-safe, properly secured, zero clippy warnings, fully covered by tests, and committed in partitioned topic commits.

**Architecture:** 
1. **Synchronous & Scoped Limiter:** Make WinDivert handle acquisition synchronous, construct target-scoped filter expressions, handle IPv6 gracefully, and remove the 50ms rate ceiling.
2. **Hardened Persistence & Platform Security:** Use CSPRNG for all keys, atomic file replacement with `fs2` cross-process locking, strict DLL loading paths (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`), verified DACLs, and DPAPI credential integration.
3. **Paced Spoofing & Genuine Probes:** Pace ARP poisoning with worker joins, real multi-read SMB/TLS probes with SNI and per-version handshakes, real packet dissector wiring, and genuine bidirectional flow and bandwidth counters.
4. **Honest Documentation & Claims:** Align `README.md`, `Cargo.toml`, and docs to exact reality (397+ tests, real MSRV 1.88.0, emulator-validated hardware status).

**Tech Stack:** Rust 2021 (MSRV 1.88.0), WinDivert 1.4/2.2 FFI, Npcap/wpcap FFI, Windows CryptoAPI/DPAPI, Axum 0.8, Tokio, `fs2`, `sha2`, `hmac`.

**Spec:** `docs/RUSTRICT_DEFECTS_REVIEW.md`

## Global Constraints
- Target platform: Windows 10/11 x64 elevated administrator.
- Zero compiler warnings: `cargo clippy --all-targets -- -D warnings` must exit 0.
- Zero formatting errors: `cargo fmt --check` must exit 0.
- All workspace tests must pass: `cargo test --all-targets` and `cargo test --all` must exit 0.
- Do not commit until all tasks are complete and verified; commit in multiple logical topic commits.

---

### Task 1: Enforcement Synchronous Filter & Scoped Rules (Defects 1 & 2)
**Files:**
- Modify: `src/limiter/divert.rs`
- Modify: `src/cli/prompt.rs`
- Test: `tests/test_divert_flow_integration.rs`

- [ ] Step 1: Write test for synchronous WinDivert open and target-scoped filter construction.
- [ ] Step 2: Implement synchronous handle creation/verification in `TrafficLimiter::limit()` and `::block()`.
- [ ] Step 3: Implement dynamic target-scoped WinDivert filter string (`ip.SrcAddr == ... or ip.DstAddr == ...`) instead of `"true"`.
- [ ] Step 4: Increase delay channel capacity and track queue drops.
- [ ] Step 5: Verify tests pass with `cargo test --test test_divert_flow_integration`.

### Task 2: Rate Limiting Algorithm & Low-Rate Support (Defect 9)
**Files:**
- Modify: `src/limiter/token_bucket.rs`
- Modify: `src/limiter/divert.rs`
- Test: `tests/unit_tests.rs`

- [ ] Step 1: Write test for 50kbit, 100kbit, 200kbit limits with 1500-byte frames.
- [ ] Step 2: Update `TokenBucket::consume_or_wait` to calculate absolute send delay without dropping >50ms waits.
- [ ] Step 3: Debit tokens properly on paced/delayed packets.
- [ ] Step 4: Verify tests pass with `cargo test --test unit_tests`.

### Task 3: IPv6 Handling & Honesty Boundaries (Defect 3)
**Files:**
- Modify: `src/limiter/divert.rs`
- Modify: `src/cli/prompt.rs`
- Modify: `README.md`
- Test: `tests/test_divert_flow_integration.rs`

- [ ] Step 1: Inspect IPv6 header in divert loop: parse IPv6 addresses, drop IPv6 packets if target is blocked under MITM block, or log explicit boundary warning.
- [ ] Step 2: Update CLI feedback to explicitly state IPv4/IPv6 boundary status on limit/block.
- [ ] Step 3: Update README to accurately state dual-stack behavior.

### Task 4: API Server Authentication & Origin Hardening (Defect 4)
**Files:**
- Modify: `src/server/routes.rs`
- Modify: `src/server/ws.rs`
- Modify: `src/main.rs`
- Test: `tests/test_api_server.rs`

- [ ] Step 1: Generate high-entropy CSPRNG bearer token (32 bytes hex) in `src/main.rs` when `--server` or `--server-only` is used.
- [ ] Step 2: Require token authentication on all endpoints including `/api/status`.
- [ ] Step 3: Use constant-time token comparison.
- [ ] Step 4: Remove `?token=` query param from WebSocket, requiring `Authorization: Bearer` header.
- [ ] Step 5: Enforce Origin checks on both HTTP and WebSocket endpoints.
- [ ] Step 6: Verify with `cargo test --test test_api_server`.

### Task 5: State Persistence Integrity, Atomic Replacement & Locking (Defects 5 & 10)
**Files:**
- Modify: `src/state.rs`
- Modify: `Cargo.toml`
- Test: `tests/test_fixes.rs`

- [ ] Step 1: Generate HMAC key via OS CSPRNG (`getrandom`).
- [ ] Step 2: Remove unauthenticated legacy fallback re-saving; fail closed and quarantine invalid states.
- [ ] Step 3: Implement atomic replacement (`tempfile` + `sync_all` + rename) with `fs2` file locking for `rustrict_state.json`.
- [ ] Step 4: Propagate HMAC key write errors and never overwrite key if state exists.
- [ ] Step 5: Verify with `cargo test --test test_fixes`.

### Task 6: Secure DLL Loading & Preloading Prevention (Defect 6)
**Files:**
- Modify: `src/spoofer/raw_l2.rs`
- Modify: `src/limiter/divert.rs`
- Modify: `src/monitor/sniffer.rs`
- Modify: `src/core/environment.rs`
- Modify: `build.rs`

- [ ] Step 1: Resolve Npcap (`wpcap.dll`, `Packet.dll`) and WinDivert DLLs using absolute paths from System32 or executable directory with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`.
- [ ] Step 2: Remove unsafe copy paths from Anaconda and CWD in `build.rs`.
- [ ] Step 3: Verify build and tests pass.

### Task 7: Spoofer Pacing, Worker Join & Restoration Verification (Defects 7 & 8)
**Files:**
- Modify: `src/spoofer/engine.rs`
- Modify: `src/cli/prompt.rs`
- Modify: `README.md`
- Test: `tests/test_verification.rs`

- [ ] Step 1: Adjust ARP poisoning cycle to 1.0-1.5 Hz with jitter.
- [ ] Step 2: Join worker thread before sending restoration frames in `stop()` and `remove()`.
- [ ] Step 3: Send ARP probe to verify restoration before reporting success.
- [ ] Step 4: Clarify blackhole mode documentation regarding unknown unicast L2 flooding.

### Task 8: ACL Hardening & Error Propagation (Defect 11)
**Files:**
- Modify: `src/platform/windows.rs`
- Modify: `src/state.rs`

- [ ] Step 1: Check `icacls` exit status and propagate errors.
- [ ] Step 2: Restrict ACLs to `SYSTEM` and `Administrators`.
- [ ] Step 3: Propagate `ensure_secure_dacl` results to all callers.

### Task 9: Router Lockout-Prevention Gate & Credential Storage (Defects 12, 14, 21)
**Files:**
- Modify: `src/gateway/admin/engine.rs`
- Modify: `src/gateway/admin/unifi.rs`
- Modify: `src/gateway/admin/credentials.rs`
- Modify: `src/cli/prompt.rs`
- Test: `tests/test_provider_contracts.rs`
- Test: `tests/test_unifi_admin.rs`

- [ ] Step 1: Compute `management_plane_safe` dynamically by verifying management IP/port is explicitly excluded from rules.
- [ ] Step 2: Sanitize all UniFi curl parameters (URL, cookie, headers) with `escape_curl_config_value` and reject newlines.
- [ ] Step 3: Wire `save_protected_credentials` / `load_protected_credentials` into CLI `router connect`.
- [ ] Step 4: Verify with `cargo test --test test_provider_contracts` and `cargo test --test test_unifi_admin`.

### Task 10: Confirmation for Destructive Local Commands & ARP-Guard Cleanup (Defects 13 & 15)
**Files:**
- Modify: `src/cli/prompt.rs`
- Modify: `src/resilience/arp_guard.rs`
- Modify: `src/main.rs`
- Test: `tests/test_arp_guard.rs`

- [ ] Step 1: Add confirmation prompt for `block all`, multi-target `block`, and `simulate ... drop 100` (support `-y` / `--yes`).
- [ ] Step 2: Journal static ARP-guard neighbor pin in `%ProgramData%\Rustrict\arp_guard.journal`.
- [ ] Step 3: Add panic hook and startup reconciliation for ARP-guard neighbor pins.
- [ ] Step 4: Verify with `cargo test --test test_arp_guard`.

### Task 11: Probes Hardening: Real Multi-Probe TLS & Multi-Read SMB (Defects 17 & 18)
**Files:**
- Modify: `src/probes/tls_audit.rs`
- Modify: `src/probes/smb_audit.rs`
- Modify: `src/cli/export.rs`
- Test: `tests/test_verification.rs`

- [ ] Step 1: Include SNI in all TLS ClientHello probes; send separate probes for SSL 3.0, TLS 1.0, 1.1, 1.2, 1.3.
- [ ] Step 2: Randomize ClientHello random bytes using CSPRNG.
- [ ] Step 3: Multi-read SMB negotiation loop until full NetBIOS length is read; report inconclusive probes.
- [ ] Step 4: Add `physicalLocation` with synthetic URI in SARIF export.

### Task 12: Real Monitoring & Packet Inspection Wiring (Defects 19, 20, 22)
**Files:**
- Modify: `src/limiter/divert.rs`
- Modify: `src/monitor/flow_tracker.rs`
- Modify: `src/monitor/counter.rs`
- Modify: `src/cli/prompt.rs`
- Modify: `src/platform/windows.rs`
- Test: `tests/test_dissectors.rs`

- [ ] Step 1: Register hosts with `BandwidthMeter` upon discovery.
- [ ] Step 2: Determine true packet direction (Inbound vs Outbound) in divert loop and record accurately in `FlowTracker` (fixing permanently 0 Rx).
- [ ] Step 3: Remove synthetic alert publishing from `alerts test`; wire live packet flow to `DnsAnomalyEngine` and detectors.
- [ ] Step 4: Wire `AdapterConnectivityMonitor` into CLI background loop.

### Task 13: Documentation & Claims Alignment (Defect 16 & 23)
**Files:**
- Modify: `Cargo.toml`
- Modify: `README.md`
- Modify: `docs/KNOWN_GAPS.md`
- Modify: `docs/DECISIONS.md`

- [ ] Step 1: Validate `BitRate` non-zero parsing; stabilize agent device UUID in config file.
- [ ] Step 2: Update `README.md` test counts (397+ tests), MSRV (1.88.0), dual-stack caveats, emulator matrix.
- [ ] Step 3: Update `docs/KNOWN_GAPS.md` and `docs/DECISIONS.md`.

### Task 14: Final Verification & Partitioned Commits
- [ ] Step 1: Run `cargo fmt --check`.
- [ ] Step 2: Run `cargo clippy --all-targets -- -D warnings`.
- [ ] Step 3: Run `cargo test --all-targets` and `cargo test --all`.
- [ ] Step 4: Execute partitioned logical git commits.
