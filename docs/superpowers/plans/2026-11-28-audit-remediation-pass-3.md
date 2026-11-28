# Audit Remediation (Third Pass) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remediate all 22 verified findings from the third-pass independent audit review in `docs/RUSTRICT_DEFECTS_REVIEW.md`, eliminating inert code, fixing security bypasses, eliminating races, and aligning documentation and tests.

**Architecture:**
- **WinDivert Scoping & Dynamic Reload:** Wire rule insertion prior to handle start; support dynamic filter refresh when targets change; provide an open function seam so unit/integration tests verify filter strings for sequential targets.
- **Router & Admin Safety:** Dynamically compute `management_plane_safe`; wire DPAPI protected credentials with `atomic_write_file` and secure DACLs; escape AVM TR-064 curl configurations and protect OpenWrt RPC from CRLF injection.
- **Security & Persistence:** Never destroy or delete state on DPAPI or verification failure; preserve lock file in `atomic_write_file`; resolve process owner SID in DACL hardening; enforce strict parsed URL origin checks in CORS and WebSocket; reject query string tokens.
- **CLI & Diagnostics:** Attach CLI's active router engine to `--server` app state; print real package version and target arch; parse standalone flags strictly; remove non-existent `--tunnel-relay`; use 128-bit CSPRNG for agent device IDs; retain multiple static neighbor entries in journal; test low-rate default capacity.

**Tech Stack:** Rust 1.88.0, WinDivert, Windows DPAPI, Axum, Tokio, subtle (ConstantTimeEq), getrandom, icacls.

**Spec:** `docs/RUSTRICT_DEFECTS_REVIEW.md`

## Global Constraints
- Target Rust MSRV: 1.88.0.
- All code must pass `cargo clippy --all-targets -- -D warnings` with zero warnings.
- All code must pass `cargo fmt --check`.
- 100% of unit and integration tests must pass green (`cargo test --all-targets` and `cargo test --all`).
- Commits must NOT be made until all tasks are complete and verified, and must be created as multiple partitioned commits.

---

## Tasks

### Task 1: WinDivert Dynamic Filter Scoping, Startup Order & Driver Preconditions (Findings 1, 16)
- [ ] Insert rules into `self.rules` *before* `ensure_started()` so the initial kernel filter includes the target IP.
- [ ] Implement dynamic handle/filter reload in `TrafficLimiter` when additional rules or faults are added or removed while running.
- [ ] Add `WinDivertOpen` test seam so tests can inject a mock open callback to assert filter strings.
- [ ] Add integration test verifying that activating Target A and then Target B compiles a filter containing both IP addresses.
- [ ] Make `set_fault` check `ensure_started()` and return `Result<(), String>`, propagating driver failure in `handle_simulate`.

### Task 2: Security & Persistence Integrity (Findings 4, 5, 7, 8, 9)
- [ ] **State Preservation on Integrity Error:** Update `PersistentState::load` to never delete the state file on DPAPI failure (wrong user context) or HMAC error; copy to `.bad.<timestamp>.json`, verify backup, and return an explicit error instead of silent overwrite.
- [ ] **Lock File Preservation:** In `src/resilience/persistence.rs`, remove `fs::remove_file(&lock_path)` so concurrent processes share the persistent lock inode.
- [ ] **DACL Hardening:** Query process token SID via Windows API; return `Err` if DACL application fails rather than silently returning `Ok(())`.
- [ ] **WebSocket & CORS Origin Hardening:** Parse `Origin` as a URL; require exact host matching (`127.0.0.1`, `localhost`, `[::1]`) and reject suffix spoofing; reject missing `Origin` on browser WebSockets.
- [ ] **Eliminate Query Tokens:** Remove `WsAuthQuery` from `src/server/ws.rs`; accept Bearer tokens exclusively in the `Authorization` header.

### Task 3: Router & Admin Hardening (Findings 2, 3, 10, 11)
- [ ] **Dynamic `management_plane_safe`:** Compute `management_plane_safe` per operation; enforce safety checks against router management IPs/VLANs and return `false` when safety cannot be proven; add test for `LockoutPrevented`.
- [ ] **DPAPI Router Credential Store:** Wire `save_protected_credentials` and `load_protected_credentials` into `router connect` with atomic write, secure DACL, and roundtrip unit tests.
- [ ] **Curl Config Escaping:** Route all AVM TR-064 curl config interpolations through `escape_curl_config_value`; prevent CRLF injection in OpenWrt HTTP RPC.
- [ ] **Attach Router Engine to Server:** Pass `Some(app.policy_engine().clone())` to `AppState` in `main.rs` so the Web API reflects the CLI's router connection and policies.

### Task 4: CLI, Probes & Sensors (Findings 6, 12, 13, 14, 15, 17, 18, 19)
- [ ] **Live DNS Anomaly & ARP Spoofing Integration:** Retain a single persistent `DnsAnomalyEngine` in limiter; record alerts to an alert queue and broadcast on `EventBus`; wire `ArpSpoofDetector` into packet processing and surface alerts in `alerts` command.
- [ ] **Strict CLI Flag Parsing & Version Output:** Output real `env!("CARGO_PKG_VERSION")`, target arch, and OS; parse flags before reconciliation; reject unknown flags; remove `--tunnel-relay` from help.
- [ ] **Agent CSPRNG Device ID:** Replace `SystemTime::as_nanos()` in `crates/rustrict-agent/src/telemetry.rs` with 128-bit CSPRNG hex.
- [ ] **Multi-Target Neighbor Journal:** Update `record_neighbor_pin_journal` to read existing entries, deduplicate, and upsert; add `remove_neighbor_pin_journal`.
- [ ] **Token Bucket Default Capacity:** Update `TokenBucket` default burst capacity to fit full MTU + framing (12,304 bits); test `TokenBucket::new(rate, None)` in `tests/unit_tests.rs`.
- [ ] **Minimal Unauthenticated `/api/status`:** Return only `{"status":"online"}` without leaking version or topology.

### Task 5: Documentation, Register & CI Alignment (Findings 20, 21, 22)
- [ ] Update `README.md` and `docs/INSTALL.md` to reflect Rust 1.88.0, 398 tests, and package version 2.0.2.
- [ ] Correct false claims in `docs/KNOWN_GAPS.md` (S2-3, S2-4, S1-7, S1-11, S1-19, S1-4).
- [ ] Add `cargo audit` / `cargo deny` check in `.github/workflows/windows.yml`.

### Task 6: Verification & Partitioned Commits
- [ ] Run `cargo fmt --check`.
- [ ] Run `cargo clippy --all-targets -- -D warnings`.
- [ ] Run `cargo test --all-targets` and `cargo test --all`.
- [ ] Create logical partitioned git commits.
