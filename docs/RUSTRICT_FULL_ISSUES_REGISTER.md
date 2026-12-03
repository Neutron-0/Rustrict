# Rustrict — Complete Issues Register (Sixth Pass)

**Subject:** `Neutron-0/Rustrict` v2.0.2 — Windows ARP/MITM traffic-control and LAN assessment tool
**Tree audited:** `D:\Vault\Rustrict`, HEAD `96df444`, working tree clean apart from this document
**Supersedes:** `docs/RUSTRICT_CURRENT_ISSUES.md` (fifth pass) and `docs/RUSTRICT_DEFECTS_REVIEW.md` (fourth pass). Both are kept for history; this file is the single list that contains **every issue still present** in the tree.
**Status legend:** `OPEN` = defect present in this tree. `PARTIAL` = a fix exists but is unreachable, incomplete, or its result is discarded. `DOC` = documentation/reality mismatch. `INFO` = advisory, no action strictly required.
**Origin marker:** `carried` = already in the fifth-pass register and re-verified as still open at this HEAD. `new` = found in this pass.

---

## 0. Verification log (run at HEAD `96df444`, tree unchanged since the fifth pass)

| Check | Result |
| :--- | :--- |
| `cargo test --all-targets` | **all targets, exit 0**, 0 failed. The same-HEAD count is **50 test-result targets / 403 tests / 48 `tests/*.rs` files** (the tree is byte-identical to the pass that counted it) |
| `cargo clippy --all-targets -- -D warnings` | clean, exit 0 (fifth pass, unchanged tree) |
| `cargo fmt --check` | clean, exit 0 (fifth pass, unchanged tree) |
| `cargo audit` | 0 vulnerabilities; **1 allowed warning** `rustix 1.1.4` RUSTSEC-2026-0486 (unsound, non-Windows `xattr` path) |
| `cargo run --quiet -- --version` | `rustrict 2.0.2 (x86_64-windows)` |
| `git log` | HEAD is still `96df444`; no commits since the fifth pass, so every item below is unchanged unless marked otherwise |

**Not executable on this host:** WinDivert kernel interception and filter behaviour, Npcap raw-frame injection, ARP poisoning/restoration against real peers, live 802.11 capture, router mutations against real UniFi/AVM/MikroTik/OpenWrt hardware, the installer and driver signing, and DPAPI behaviour under a non-owner account. Anything depending on those paths is a source-level conclusion and is labelled as such.

---

## 0.1 Remediation status after the fix pass (working tree, uncommitted)

This section records what was changed in the tree after the audit below. The per-issue sections describe the state at the audit snapshot; where they disagree with this section, this section is current.

**Fixed (27):** 1 (ARP probe now sends the gateway MAC), 2 (`WinDivertShutdown` is resolved and signalled; the worker owns the close), 3 (`ensure_started` requires an open handle), 5 (saved strict/permissive mode is preserved; CLI flags only override when passed), 6 (every `ensure_secure_dacl` call site now propagates failure and aborts the write), 9 (test detection no longer uses a path substring), 12 (LLMNR random TxID, source, TxID and question binding), 13 (256 KiB SOAP cap), 14 (unrepresentable filter fails closed), 15 (meter only records registered hosts; no auto-insertion), 16 (per-host sample clock), 18 (ARP baseline from replies only, cooldown, long-absence rebind), 20 (HTTP header block is read and searched), 24 and 43 (`TunnelRelayServer` deleted and `KNOWN_GAPS` S1-7 corrected), 25 (CBC suites reported weak), 26 (`identical` derived from the fingerprint), 29 (`CacheHealth::{Healthy,Poisoned,Unknown}`), 33 (`POLICY_DROP_COUNT` added), 34 (LRU eviction above the flow cap), 35 (dropped remembered blocks are counted in the warning), 36 (DER long-form lengths), 39 (atomic, DACL-hardened report write), 41 (README test-target count), 42 (`KNOWN_GAPS` S1-19 corrected), 4 (`management_plane_safe` is derived per plan from the provider's rule shape and the target set, and the engine rejects unsafe network-wide and per-device scopes; four tests added), 8 (mock router provider gated to test/lab environments via `RUSTRICT_ALLOW_MOCK_PROVIDER=1` or a test binary; closed gate means unregistered, unlisted and unconnectable; management-plane derivation also tightened to fail closed on non-forward-path enforcement and on an unknown router management IP; 3 tests added).

**Partially fixed (7):** 10 (lock poisoning removed; getters still re-read the file per call), 11 (records capped at 5 000; the whole-file rewrite remains), 17 (identity table capped; alerts are still not drained after display), 19 (message 4 and the secure bit fixed; the EAPOL substring scan and KDE parsing remain), 22 (Origin IPv6 parsing and Bearer case fixed; the same IPv6 parse in `curl_util::validate_endpoint_security` remains), 23 (mutating routes now reject cross-origin requests; `auth_token` is still optional), 28 (random `create_new` temp file with checked DACL; the `PATH` fallback remains).

**Still open (10):** 7 (DPAPI store still unwired), 21 (Npcap substring adapter matching), 27 (agent identity unbound), 30 (spoofer bypasses scope exclusions), 31 (offensive 802.11 builders still public), 32 (`MockSshExecutor` still ships), 37 (permissive admission), 38 (absent-Origin WebSocket), 40 (quadratic sanitizer), 44 (allowed `rustix` warning).

**Checks run after the fixes:** `cargo fmt` (clean), `cargo clippy --all-targets -- -D warnings` (clean, exit 0), `cargo test --all-targets` (all targets passed, 0 failed, exit 0).

### 0.2 Additional pass (2026-12-01, working tree)

Changed after this register was written:

- `src/spoofer/engine.rs` — poisoning `send_frame` errors are aggregated per refresh sweep and reported (one warning per outage, one on recovery) instead of discarded, so a dead Npcap/adapter no longer leaves devices listed as Blocked with no traffic control.
- `src/limiter/divert.rs` — `TrafficLimiter::stop()` joins the WinDivert worker (bounded at 2 s, then detached with a warning); `start_worker()` clears a stale reload flag and reaps a leftover worker the same way before spawning.
- `src/cli/prompt.rs` — the fifteen silent `let _ = self.persistent_state.save();` scope/block saves now use `persist_state()`, which warns that the change is session-only when the write fails.
- `src/gateway/admin/plan.rs` — `management_plane_safe_for` now fails closed unless enforcement is `ForwardPathOnly` (both scopes), and per-device scope also requires a known (non-unspecified) router management IP; `IncludesManagementPath` can no longer report safety for any scope.
- `src/gateway/admin/registry.rs` — mock router provider gated to test/lab environments: registered only when `mock_provider_allowed()` (test binary or `RUSTRICT_ALLOW_MOCK_PROVIDER=1`); `RouterRegistry::new` delegates to `with_mock_policy(ip, allow_mock)`; closed gate leaves `mock` unregistered, unlisted and unconnectable; `mock_provider_gate`/`mock_provider_allowed`/`MOCK_PROVIDER_OPT_IN_ENV` exported from `gateway::admin`.
- `src/gateway/admin/engine.rs` — extracted `pub(crate) fn running_under_cargo_test()` (a `deps` parent directory plus Cargo's 16-hex-digit artifact hash) reused by both `is_test_environment()` and the mock gate.
- `src/state.rs`, `src/cli/prompt.rs` — `backup_bad_file` reports where a rejected state file was quarantined, and `state status` lists quarantined files.
- `src/gateway/admin/registry.rs` — `validate_scope_safety` also rejects per-device targets that match the connected router's verified management address.
- `src/gateway/admin/plan.rs` — new `EnforcementScope` + `management_plane_safe_for()`: the safety flag is derived from the rule shape the provider applies and the target set instead of hardcoded `true` (issue 4).
- `src/gateway/admin/{openwrt,mikrotik,unifi,avm,mock}.rs` — each provider now passes its real rule shape (`forward path only`) and its management IP to that helper; the engine rejects any scope whose plan cannot prove safety.
- `tests/test_unified_admin.rs` — three tests added: the registry verified-address cross-check, the derivation branches, and the per-device refusal.

**Checks run for 0.2:** `cargo check --all-targets` (exit 0), `cargo clippy --all-targets` (0 warnings), `cargo fmt --check` (clean), `cargo test` (406 passed / 0 failed, 51 result lines — 403 before the three tests added for issue 4).

### 0.3 Additional pass (2026-12-01, working tree)

Fixed after reviewing `D:\Vault\Rustrict\audit\` and remaining open/partial register items:

- **Issue 7 (`src/cli/prompt.rs`)** — Wired `save_protected_credentials` and `load_protected_credentials` with `router_credentials_path` into all four password-based `router connect` flows (`mikrotik-rest`, `avm-tr064`, `unifi-rest`, `openwrt-http`).
- **Issue 10 (`src/gateway/admin/persistence.rs`)** — Added `last_disk_mtime` caching in `PolicyStore::sync_from_disk_if_present()` so read getters (`records()`, `historical_policies()`) skip re-reading and re-parsing the JSON file when the file modification timestamp is unchanged.
- **Issue 17 (`src/resolver/passive.rs`, `src/limiter/divert.rs`, `src/cli/prompt.rs`)** — Added `drain_arp_alerts()` and `drain_dns_alerts()` and switched `alerts` display to drain displayed sensor alerts instead of reprinting stale alerts on every invocation.
- **Issue 19 (`src/wireless/handshake.rs`)** — Added EAPOL version/descriptor-type validation and proper Key Data Length / RSN KDE TLV parsing for PMKID extraction (replacing raw `windows(4)` scanning), with unit tests for Message 4 and PMKID KDEs.
- **Issue 21 (`src/spoofer/raw_l2.rs`)** — Eliminated reverse substring matching (`clean_iface.contains(...)`), required unambiguous single substring match when no exact match exists, and fixed `pcap_freealldevs` ordering so `open_fn` runs before freeing the device list.
- **Issue 22 (`src/gateway/admin/curl_util.rs`)** — Fixed bracketed IPv6 loopback parsing (`http://[::1]:8080/ubus`) in `validate_endpoint_security` with unit tests.
- **Issue 28 (`src/gateway/admin/ssh.rs`)** — Skipped empty and relative `PATH` directories in `find_ssh_client()` to prevent CWD hijacking.
- **Issue 30 (`src/spoofer/engine.rs`, `src/cli/prompt.rs`)** — Added `set_exclusions` to `ArpSpoofer` and enforced `ScopeManager` IP/MAC exclusions inside `ArpSpoofer::add`, with a unit test.
- **Issue 40 (`src/gateway/admin/engine.rs`)** — Eliminated O(n²) per-iteration `Vec<u8>` allocations in `sanitize_auth_headers_in_place` and `sanitize_key_values_in_place` using zero-allocation `eq_ignore_ascii_case`.

---

## 1. Issue index

| # | Sev | Area | Issue | Status | Origin |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **High** | Spoofer teardown | `restore_all`'s final "probe" re-poisons the victim (gateway IP → our MAC) | OPEN | carried |
| 2 | **High** | Limiter lifecycle | `reload_filter`/`stop` close a WinDivert handle while a thread is blocked in `recv` | OPEN | carried |
| 3 | **High** | Limiter startup | `ensure_started` can return `Ok` with no kernel handle | OPEN | carried |
| 4 | **High** | Router lockout | `management_plane_safe` was a literal `true` in every provider, so the network-wide guard could not fire | FIXED | carried |
| 5 | **High** | Scope enforcement | Persisted `strict on` is silently reset to permissive on **every** launch | OPEN | new |
| 6 | **High** | On-disk protection | `ensure_secure_dacl`'s `Result` is discarded at all nine call sites | PARTIAL | new |
| 7 | **High** | Credential storage | DPAPI credential store has no caller in `src/` | PARTIAL | carried |
| 8 | Medium | Router provider | Mock provider is connectable in production and writes real "Active" records | FIXED | new |
| 9 | Medium | Policy engine | Persistence is disabled by an executable-path substring heuristic (`deps`, `test_*`) | OPEN | new |
| 10 | Medium | Policy store | `std::sync::RwLock` + `.unwrap()` → permanent panic after poisoning; full-file re-read per getter | OPEN | new |
| 11 | Medium | Policy store | Audit log grows without bound and the whole file is rewritten on every append | OPEN | new |
| 12 | Medium | Name resolution | LLMNR accepts an answer from **any** host, with no transaction-ID check | OPEN | new |
| 13 | Medium | Gateway SOAP | Response is buffered without any size cap | OPEN | new |
| 14 | Medium | Limiter filter | `CString` failure on the filter falls back to match-all `"true"` | OPEN | carried |
| 15 | Medium | Metrics | `BandwidthMeter::record_packet` permanently registers every unmanaged IP | OPEN | carried |
| 16 | Medium | Metrics | `sample_rates` resets one global clock; concurrent readers see near-zero rates | OPEN | carried |
| 17 | Medium | Passive resolver | Identity table unbounded and fed by unauthenticated DHCP/ARP; pcap read is offset-fragile | OPEN | carried |
| 18 | Medium | ARP detector | Alerts on every MAC change (no opcode, dedupe, or expiry) | OPEN | carried |
| 19 | Medium | 802.11 parser | WPA message 4 classified as message 2; EAPOL/PMKID detection is substring-based | OPEN | carried |
| 20 | Medium | Port scanner | HTTP banner grab returns only the status line, so `Server:` is never seen | OPEN | carried |
| 21 | Medium | Raw L2 | Npcap adapter fallback matches substrings both ways and can bind the wrong NIC | OPEN | carried |
| 22 | Medium | HTTP server | Origin validator rejects IPv6 loopback; `Bearer` scheme is case-sensitive | OPEN | carried |
| 23 | Medium | HTTP server | Auth disabled entirely when `auth_token` is `None`; POST routes lack an Origin check | OPEN | carried |
| 24 | Medium | Tunnel | `TunnelRelayServer` is public, binds `0.0.0.0`, never relays, and shares one replay window | OPEN | new |
| 25 | Medium | TLS audit | CBC suites are offered by the probe but never reported as weak | OPEN | new |
| 26 | Medium | Config backup | `compute_diff` reports `identical: true` for a reordered configuration | OPEN | new |
| 27 | Low | Agent API | `device_id` unbound and unrate-limited under one shared token | PARTIAL | carried |
| 28 | Low | SSH transport | Pinned known-hosts temp file is predictable and not DACL-hardened; `ssh.exe` PATH fallback | OPEN | carried |
| 29 | Low | ARP guard | `is_cache_healthy` reports healthy when the gateway entry is absent | OPEN | carried |
| 30 | Low | Spoofer input | `ArpSpoofer::add` never consults `ScopeManager` exclusions | OPEN | carried |
| 31 | Low | Wireless surface | Offensive 802.11 frame builders remain public and compiled | OPEN | carried |
| 32 | Low | Test code | `MockSshExecutor` ships in the production binary | OPEN | carried |
| 33 | Low | Metrics | Policy/limit drops are not counted anywhere | OPEN | carried |
| 34 | Low | Flow tracking | Flow table is unbounded once the reaper finds nothing idle | OPEN | new |
| 35 | Low | State | Remembered blocked hosts are silently dropped when the DPAPI key fails | OPEN | new |
| 36 | Low | Name resolution | `extract_x509_cn` uses a single-byte DER length and no stream reassembly | OPEN | new |
| 37 | Low | Admission | Permissive mode admits any RFC1918/CGNAT target, contradicting the "boundary" claim | OPEN | new |
| 38 | Low | WebSocket | Origin check is skipped entirely when the header is absent | OPEN | new |
| 39 | Low | Reporting | `save_report` writes non-atomically with no DACL | OPEN | new |
| 40 | Low | Sanitizer | `sanitize_text` is quadratic in the worst case | OPEN | new |
| 41 | DOC | README | Claims "31 test binaries"; the tree has 48 suites / 50 targets / 403 tests | DOC | carried |
| 42 | DOC | KNOWN_GAPS | S1-19 omitted that the lockout flag was a constant `true` | FIXED | carried |
| 43 | DOC | KNOWN_GAPS | S1-7 says `--tunnel-relay` was deleted, but `TunnelRelayServer` still ships | DOC | new |
| 44 | INFO | Dependencies | `rustix 1.1.4` unsound warning is allowed rather than resolved | INFO | carried |

### Verified and closed in this tree — do **not** re-report

Empty-target WinDivert filter now compiles to `"false"` (`limiter/divert.rs:53-55`, and `stop()` stores `"false"` at `291`); AVM `fetch_description` escapes through `escape_curl_config_value`; live DNS alerts are produced (`divert.rs:379-386`) and displayed by `alerts` (`cli/prompt.rs:2973-2987`); ARP alerts are produced (`resolver/passive.rs:184`) and displayed (`prompt.rs:3010`); `--version` prints the real version; `--tunnel-relay` is gone from `--help`; unknown flags exit `2`; strict CLI flag parsing works.

---

## 2. Enforcement and data-protection defects

### 1. `restore_all` re-poisons the victim with its own "verification" probe — High, OPEN

**Evidence:** `src/spoofer/engine.rs:264-272`

```rust
// Probe target hosts to verify restoration
for host in targets {
    let probe = craft_directed_arp_request(
        host.mac,          // eth dst
        self.local_mac,    // eth src
        self.gateway_ip,   // ARP sender IP
        self.local_mac,    // ARP sender MAC  <-- our MAC, not the gateway's
        host.ip,
    );
```

`craft_directed_arp_request(dst, src, sender_ip, sender_mac, target_ip)` (`src/spoofer/raw_l2.rs:361-390`) writes `sender_ip`/`sender_mac` into the ARP body. The probe therefore announces **"gateway IP is at my MAC"** — the exact poison that the restore frames just removed — as the *last* frame of the teardown.

**Impact:** After `unblock`, `remove`, `stop`, or process exit the victim's neighbor cache is re-armed to route the gateway through this host. If forwarding has already been torn down (panic hook, exit guard), the victim loses gateway connectivity until its cache expires. Removing a block can leave the target *more* broken than blocking it did.

**Fix:** send the probe with `sender_mac = self.gateway_mac`, or with `sender_ip = 0.0.0.0` (RFC 5227 ARP probe), or delete the probe loop. Add a unit test asserting the final frame's ARP sender MAC equals the gateway MAC.

---

### 2. Handle is closed while another thread is blocked in `WinDivertRecv` — High, OPEN

**Evidence:** `src/limiter/divert.rs:146-155` (`reload_filter`), `281-292` (`stop`), worker recv at `583-590`

`reload_filter` removes the handle from `active_handle` and calls `close_fn(h.0)` immediately, while the worker thread is concurrently inside `recv_fn(handle, ...)` on the same handle. `stop` does the same. WinDivert's supported interruption is `WinDivertShutdown(handle, WINDIVERT_SHUTDOWN_BOTH)`, after which a blocked `WinDivertRecv` returns and the close is safe. `WinDivertShutdown` is never imported.

**Impact:** Undefined-behaviour window at every rule change and every shutdown — a dropped or duplicated packet at best, an access violation at worst, and it lands exactly when blocking or cleanup matters most. The `limit`/`block` rollback path can also run while the loop still touches filter state.

**Fix:** add a `WinDivertShutdownFn` to the dynamically resolved function set; signal shutdown, wait for the worker's `recv` to return, then close from a single owner.

---

### 3. `ensure_started` can report success with no kernel handle — High, OPEN

**Evidence:** `src/limiter/divert.rs:129-146`

```rust
for _ in 0..15 {
    if self.active_handle.lock().is_some() { return Ok(()); }
    if !self.running.load(Ordering::SeqCst) { return Err(...); }
    std::thread::sleep(Duration::from_millis(15));
}
if self.running.load(Ordering::SeqCst) {
    Ok(())          // <-- handle may still be None
} else {
    Err("WinDivert kernel filter initialization timed out".into())
}
```

The worker sets `running = true` *before* attempting `WinDivertOpen`, so the 225 ms timeout expiring while the driver is slow (first load, antivirus, signature check) returns `Ok(())` with `active_handle == None`. `limit`/`block`/`set_fault` then commit their rules and tell the operator enforcement is active.

**Impact:** Silent no-op enforcement during slow driver initialisation: rules sit in the maps while every packet passes.

**Fix:** require `active_handle.is_some()` at the end of the wait and treat timeout as `Err`, rolling the rule back exactly as the existing failure path does.

---

### 4. `management_plane_safe` was a constant — High, FIXED (2026-12-01)

**Fixed:** the flag is derived, not asserted. `plan::management_plane_safe_for(enforcement, scope, router_management_ip)` returns:

- network-wide: `true` only when the provider declares `EnforcementScope::ForwardPathOnly`, i.e. its rules live in the forward path (LAN→WAN transit) and cannot match traffic addressed to the router itself. A provider that declares `IncludesManagementPath` makes the plan unsafe and the policy is refused.
- per-device: `true` only when no target is the router's management address and no target is `0.0.0.0`.

Every provider now passes its real rule shape — OpenWrt (`src: lan, dest: wan`), MikroTik (`chain: forward`), UniFi (`traffic: INTERNET`), AVM (`DisallowWANAccessByIP`) — plus its own `target_ip`. The mock keeps a settable override so the unsafe case remains testable. `PolicyExecutionEngine::apply_policy` enforces the flag for **both** scopes instead of only network-wide, and `RouterRegistry::validate_scope_safety` (`registry.rs:231`) additionally rejects targets matching the connected router's verified management address (`conn.identity.ip`, skipped when unspecified).

**Tests:** `test_management_plane_safety_is_derived_from_rule_shape_and_targets` (`tests/test_unified_admin.rs`) covers each derivation branch; `test_lockout_prevention_when_management_plane_not_safe` covers the network-wide refusal; `test_lockout_prevention_for_per_device_scope_when_plane_not_proven` covers the per-device refusal; `test_registry_lockout_prevention_for_verified_router_address` covers the registry cross-check.

**Residual:** the derivation trusts each provider's declared enforcement scope, which mirrors the rule that provider actually builds — it is not parsed back from live router state. A provider whose real rule path diverged from that declaration would not be detected.

No provider derives the flag from discovered management interfaces, VLANs, the firewall base chain, or the controller's own address. `RouterRegistry::validate_scope_safety` (`registry.rs:231-265`) also does nothing for `PolicyScope::NetworkWide` — its only branch is a comment.

**Original impact (pre-fix):** network-wide policies were accepted unconditionally and the `LockoutPrevented` branch was unreachable, because every provider returned the literal `true`.

**Remaining work:** parse the applied rule back from the router (or verify it post-apply) so the declared enforcement scope is checked against reality rather than trusted.

---

### 5. Persisted strict mode is silently reset to permissive on every launch — High, OPEN (new)

**Evidence:**

- `src/cli/prompt.rs:97-106` — `new()` loads the saved scope and then unconditionally downgrades it:

```rust
let persistent_state = crate::state::PersistentState::load();
let mut scope = if let Some(mut saved_scope) = persistent_state.scope.clone() {
    saved_scope.sanitize();
    saved_scope
} else {
    ScopeManager::default()
};
// Default to permissive LAN operations
scope.set_strict(false);          // <-- discards the saved value
```

- `src/main.rs:455-468` — even after construction, the same downgrade is re-applied:

```rust
if args.iter().any(|a| a == "--strict") {
    app.set_strict_mode(true);
} else if args.iter().any(|a| a == "--permissive") {
    app.set_strict_mode(false);
} else {
    app.set_strict_mode(false);   // explicit default, not "keep saved value"
}
```

- `src/cli/prompt.rs` — `strict on` **does** persist the choice (`self.persistent_state.scope = Some(self.scope.clone()); self.persist_state();`; since 2026-12-01 the write result is reported instead of discarded, see 0.2).

**Impact:** The operator enables strict mode, it is written to the DPAPI-signed state file, and the very next start throws it away. Every enforcement afterwards runs permissive: `TargetAdmissionValidator` (`core/admission.rs:99-124`) then admits **any** RFC1918/CGNAT/link-local address outside the authorized CIDRs. The UI says "Strict mode ENABLED" until the process restarts, so the setting appears to work. This is a silent security downgrade in a tool whose entire premise is bounded blast radius.

**Fix:** in `new()` keep the loaded `strict_mode`; in `main.rs` only call `set_strict_mode` when `--strict` or `--permissive` was actually passed. Add a test that saves `strict_mode = true`, reloads through `new()`, and asserts it is still `true`.

---

### 6. `ensure_secure_dacl`'s result is discarded at every call site — High honesty / Partial protection (new)

**Evidence:** `src/platform/windows.rs:912-947` implements the hardening and **does** return `Err` when `icacls.exe` is missing or fails. Every consumer throws that result away:

```rust
// src/state.rs:71,76,218,244
let _ = crate::platform::ensure_secure_dacl(parent);
let _ = crate::platform::ensure_secure_dacl(&key_path);
// src/resilience/persistence.rs:11,31
let _ = crate::platform::ensure_secure_dacl(parent);
let _ = crate::platform::ensure_secure_dacl(path);
// src/gateway/admin/credentials.rs:342
let _ = crate::platform::ensure_secure_dacl(path);
// src/gateway/admin/curl_util.rs:142
let _ = crate::platform::ensure_secure_dacl(&path);
```

**Impact:** The protected files are the DPAPI-wrapped HMAC key `rustrict_state.key`, the signed state file, the router credential store (`*.dpapi`) and curl config files. If hardening fails — `icacls` blocked by policy, a non-NTFS or removable target, a corrupted ACL, a redirected `%ProgramData%` — the files keep their inherited ACLs and the process reports success. On a multi-user machine that means other local users can read the encrypted blobs (and, for DPAPI machine-scope or a shared profile, decrypt them). The fourth-pass review credits "F11 fixed: returns Err on icacls failure"; the function does, but nothing consumes it, so the effective guarantee is unchanged.

**Fix:** propagate the `Result` from every call site and abort the write (or at minimum `eprintln!` a hard security warning and refuse to store credentials) when hardening fails. A test can stub `icacls` off `PATH` and assert the write is refused.

---

### 7. DPAPI router credential store is dead code — High (honesty), PARTIAL

**Evidence:** `src/gateway/admin/credentials.rs:320` (`save_protected_credentials`), `348` (`load_protected_credentials`). A grep across `src/` returns only the definitions and the re-export at `gateway/admin/mod.rs:27-28`. There is no call site in `router connect`, the REPL, or any provider.

**Impact:** Router credentials stay in process memory for the session and are never written through the DPAPI path. Any document claiming "credentials are protected at rest" describes infrastructure the product never invokes. The store itself is implemented and tested (`tests/test_router_credentials.rs`), so the defect is purely the missing wiring.

**Fix:** call `save_protected_credentials(router_credentials_path(provider, host), &creds)` in `router connect`, and load it at startup when no password is supplied. Add an integration test that saves, drops the in-memory credentials, reloads, and connects.

---

## 3. Router administration pipeline

### 8. Mock provider is connectable in production and persists fake "Active" policies — Medium, FIXED (2026-12-01)

**Evidence:**

- `src/cli/prompt.rs:4336-4368` — `router connect mock` is accepted whenever `!self.is_router_lab`; only router-lab mode refuses it.
- `src/cli/prompt.rs:3186` — the normal (non-lab) help advertises `router connect mock   Connect to in-memory Mock Router Provider`.
- `src/gateway/admin/registry.rs` — `register_builtin_providers()` registers the `mock` descriptor unconditionally, so `RouterRegistry::connect("mock", …)` succeeds in a release build.
- `src/gateway/admin/engine.rs:452-460` — `PolicyExecutionEngine::new` uses the **persistent** `PolicyStore::new()` whenever `is_test_environment()` is false.

**Impact:** An operator (or a script driving the REPL) can connect the mock and then run `router pause`, which returns success and writes `PolicyExecutionStatus`/`PolicyExecutionRecord` entries marked `Active` into `%APPDATA%\Rustrict\router_policies.json`. Those records are indistinguishable from real ones in `router history`, `router policies` and `router export-evidence`, and they gate later mutations (`check_duplicate_policy`, `conflicts_with`, unresolved-state blocking). A simulated run can therefore block real follow-up policies and produce an evidence bundle that attests to enforcement that never happened.

**Fix (2026-12-01):** the mock descriptor is now registered only when `mock_provider_allowed()` is true, i.e. a test binary (`cfg!(test)` or a binary under `target/<profile>/deps/`) or `RUSTRICT_ALLOW_MOCK_PROVIDER=1` (values `1`/`true`/`yes`, trimmed, case-insensitive). `RouterRegistry::new` delegates to the testable seam `RouterRegistry::with_mock_policy(ip, allow_mock)`; a closed gate leaves `mock` unregistered, unlisted and unconnectable (connect returns `UnsupportedOperation` naming the env var). The mock help line in `src/cli/prompt.rs` now states the test/lab-only requirement. Runtime opt-in was chosen over a cargo feature because integration tests link the lib without `cfg(test)` and ~30 test targets call `connect("mock", …)`.

**Residual (deliberately not done):** no `simulated: true` provenance field was added — production can no longer produce mock records, and views already show the provider name. The providers' declared rule shape (`ForwardPathOnly` vs `IncludesManagementPath`) is still trusted rather than parsed from the applied rule. The management-plane derivation was also tightened: `management_plane_safe_for` now fails closed unless enforcement is `ForwardPathOnly` for both scopes, and per-device scope additionally requires a known (non-unspecified) router management IP; an unspecified target is still treated as "any". Tests added: `test_management_plane_safety_is_derived_from_rule_shape_and_targets` (2 new assertions), plus 3 in `registry::mock_gate_tests`.

---

### 9. Persistence is disabled by an executable-path substring heuristic — Medium, OPEN (new)

**Evidence:** `src/gateway/admin/engine.rs:431-447`

```rust
fn is_test_environment() -> bool {
    if cfg!(test) { return true; }
    if let Ok(exe) = std::env::current_exe() {
        let path_str = exe.to_string_lossy();
        if path_str.contains("deps")
            || exe.file_name().and_then(|f| f.to_str())
                .is_some_and(|name| name.starts_with("test_"))
        { return true; }
    }
    false
}
```

**Impact:** The check is a substring test on the full path. Any deployment whose directory contains `deps` — a vendored `…\vendor\deps\rustrict.exe`, an internal `\\share\deps$\` drop, a portable extract of a Cargo `target\deps` folder — silently switches to `PolicyStore::in_memory()`. Policy history, execution records and reconciliation state then vanish at exit with no warning, and `router history` shows nothing after a restart. Conversely, a debug binary renamed to `test_*` in production disables persistence too. Behaviour depends on the installer path, not on build profile.

**Fix:** decide this at compile time (`cfg!(debug_assertions)` plus a cargo feature) or via an explicit `RUSTRICT_EPHEMERAL_STORE` environment variable, never from the executable path.

---

### 10. Policy store uses `std::sync::RwLock` with `.unwrap()` — Medium, OPEN (new)

**Evidence:** `src/gateway/admin/persistence.rs:452,574,593,619,664,689,695,700,706` — every access is `self.state.write().unwrap()` / `self.state.read().unwrap()` on a `std::sync::RwLock<PersistentPolicyState>`.

**Impact:** Two problems. (a) *Poisoning:* a panic anywhere while the lock is held — a `serde` panic, an allocation failure, an index panic in the merge loops — poisons the lock permanently; every later `append_record`, `update_policy_status`, `records()` or `historical_policies()` then panics, so the whole router-administration subsystem is dead for the rest of the session and the panic surfaces as an unrelated crash in the REPL. The rest of the codebase uses `parking_lot` precisely to avoid this. (b) *Read amplification:* `records()` and `historical_policies()` call `sync_from_disk_if_present()` first (`persistence.rs:686-696`), which re-reads and re-parses the entire JSON file on **every** call — including every dashboard poll and every `router status`/`router policies` refresh.

**Fix:** switch to `parking_lot::RwLock`, and make the getters read the in-memory snapshot (refreshing from disk on an interval or on mutation, not per read).

---

### 11. Policy audit log grows without bound and is rewritten in full on every append — Medium, OPEN (new)

**Evidence:** `PersistentPolicyState.records: Vec<PolicyExecutionRecord>` (`persistence.rs`) is never trimmed, and `persist_internal` (`persistence.rs:458-500`) serialises the **entire** state with `serde_json::to_string_pretty` and rewrites it through temp-file + rename on every `append_record`/`update_policy_status`.

**Impact:** Write cost is O(history) per event and total I/O is O(n²) over a session. A long-running deployment (or an automated `router refresh` loop) produces an ever-growing `%APPDATA%\Rustrict\router_policies.json`, each append re-serialising all prior records; the UI read path then parses that file on every call (see issue 10). There is no rotation, no cap, and no compaction, and `clear_history` is the only way to shrink it.

**Fix:** cap the retained records (e.g. last 5 000 with an append-only JSONL sidecar), and append instead of rewriting; or switch the store to a small embedded database.

---

### 12. LLMNR resolver accepts an answer from any host with no transaction-ID check — Medium, OPEN (new)

**Evidence:** `src/resolver/llmnr.rs:37-40`

```rust
let mut buf = [0u8; 1024];
if let Ok((len, _)) = socket.recv_from(&mut buf) {
    if len > 12 {
        return parse_llmnr_response(&buf[..len]);
    }
}
```

The source address is discarded (compare `netbios.rs:44-47`, which requires `src == target`; `mdns.rs:35`, which requires `from.ip() == ip`; `dns.rs:47-50`, which requires the gateway plus a matching TxID). LLMNR also sends a fixed transaction ID (`0x12,0x34` at `llmnr.rs:16`) and never verifies the reply's ID.

**Impact:** Any host on the LAN can answer first with an arbitrary PTR record and the result is written straight into the host inventory as the device name. That is a trivial, unauthenticated device-renaming/spoofing primitive against the operator's own console — precisely the "who is this device?" question the tool exists to answer.

**Fix:** bind the reply to the target address, randomise the TxID per query and verify it, and validate the question section echoes the PTR name that was asked for.

---

### 13. Gateway SOAP response is buffered without any size cap — Medium, OPEN (new)

**Evidence:** `src/gateway/soap.rs:159-167`

```rust
let mut buf = Vec::new();
let mut temp = [0u8; 4096];
loop {
    match stream.read(&mut temp) {
        Ok(0) => break,
        Ok(n) => buf.extend_from_slice(&temp[..n]),
        Err(_) => break,
    }
}
```

There is no length limit and no check of `Content-Length`. `gateway/ssdp.rs:145-155` caps the same pattern at 64 KiB; this path does not.

**Impact:** A host answering on the gateway address can stream until the process exhausts memory. Because the read timeout restarts on every successful read, a fast sender never triggers the 750 ms timeout. This tool deliberately ARP-spoofs the gateway, so a hostile or merely buggy HTTP server on port 49000/80 is a realistic condition, and the failure mode is an OOM abort mid-scan.

**Fix:** cap the body (e.g. 256 KiB), honour `Content-Length` when present, and stop reading once the SOAP envelope's closing tag is seen.

---

### 24. `TunnelRelayServer` is public, binds `0.0.0.0`, and does not relay — Medium, OPEN (new)

**Evidence:** `src/resilience/tunnel.rs:549-580`, re-exported at `src/resilience/mod.rs:10`

```rust
/// Authenticated UDP Tunnel Relay peer server (`rustrict --tunnel-relay <PORT>`).
pub struct TunnelRelayServer;
impl TunnelRelayServer {
    pub fn run_blocking(port: u16, psk: [u8; 32]) -> io::Result<()> {
        let socket = std::net::UdpSocket::bind(("0.0.0.0", port))?;
        let mut window = ReplayWindow::new();
        ...
        } else if pkt.len() >= 48 && &pkt[..8] == DATA_MAGIC {
            let _ = decrypt_and_verify_ip_packet(pkt, &psk, &mut window);
        }
```

- The doc comment still advertises `rustrict --tunnel-relay <PORT>`, a flag that no longer exists (see issue 43).
- Data frames are decrypted and **discarded**; nothing is forwarded to any peer. It is not a relay, it is a packet sink.
- One `ReplayWindow` is shared across all sources, so a second client's sequence numbers are rejected as replays.
- Any `recv_from` error is propagated with `?`, terminating the server.
- It is `pub` and reachable from any future caller, and it binds every interface, unlike the HTTP server which is loopback-only.

**Impact:** No live exploit path today (nothing calls it), but it is a shipped attack surface with an honest-looking security story: the "relay" neither relays nor isolates peers, and the API invites a caller to expose an unauthenticated-until-PSK UDP listener on all interfaces.

**Fix:** delete it, or make it `pub(crate)` + `#[cfg(test)]`, forward through a real peer table with per-peer replay windows, and correct the doc comment.

---

### 26. `compute_diff` set-based line summary is an approximation — Medium, PARTIAL

**Evidence:** `src/gateway/admin/config_backup.rs` (`compute_diff`) now computes `identical: a.sha256 == b.sha256 && a.raw_content == b.raw_content`, so reordered configurations are no longer misreported as `identical: true`. The `added_lines` / `removed_lines` summary remains set-based rather than LCS sequence-based.

Comparison is set membership, not sequence. Two snapshots with the **same lines in a different order** (routine on firewall rule lists) produce empty `added`/`removed` and therefore `identical: true`, even though `a.raw_content != b.raw_content` was already detected at line 54. Duplicate lines are collapsed the same way.

**Impact:** The change-tracking feature silently certifies a modified router configuration as unchanged — the exact case an operator uses a config diff for (rule reordering, precedence changes). `identical` is also the field any UI or evidence bundle keys off.

**Fix:** compute a real diff (LCS or an external line diff) and define `identical` as `a.sha256 == b.sha256`; only report the set-based summary as an approximation, labelled as such.

---

### 27. Agent telemetry identity is unbound — Low, PARTIAL

**Evidence:** `src/server/routes.rs:143-160`. `device_id` is any string ≤64 chars under the single shared bearer; no per-device credential, no server-side binding, no rate limit.

**Impact:** Any holder of the shared token can impersonate or overwrite another agent's heartbeat, and an agent can flood the event bus with 64 KiB bodies at line rate.

**Fix:** issue per-device tokens at enrollment, bind `device_id` to the presented credential, and add a per-device rate limit.

---

## 4. Limiter and metrics

### 14. Match-all fallback if the filter string cannot be converted — Medium, OPEN

**Evidence:** `src/limiter/divert.rs:563`

```rust
let filter = CString::new(filter_str.as_str())
    .unwrap_or_else(|_| CString::new("true").unwrap());
```

`filter_str` is built from `Ipv4Addr` formatting today, so a NUL cannot appear — but the fallback for the one failure mode is "capture the entire host's traffic", reintroducing exactly the failure the empty-target fix removed.

**Fix:** fall back to `"false"` and abort the loop with an error; a filter you cannot express must never become a wider filter.

---

### 15. Bandwidth meter grows without bound on unmanaged traffic — Medium, OPEN

**Evidence:** `src/monitor/counter.rs:48-73`. The fast path only updates when **both** `src_ip` and `dst_ip` are already registered; otherwise it falls through to `stats.write()` and creates entries for *both* addresses.

**Impact:** Every diverted packet involving an unregistered address permanently inserts that address. Sources include internet hosts replying to a managed target, scans, and — because the DNS/ARP observers reuse the meter — arbitrary LAN traffic. `unregister_host` is only called for managed hosts, so the map only grows. On a busy link that is a slow leak plus an ever-longer rate/UI list.

**Fix:** record only when at least one endpoint is a registered managed host; add idle expiry (LRU or last-seen watermark).

---

### 16. `sample_rates` resets a single global clock — Medium, OPEN

**Evidence:** `src/monitor/counter.rs:76-86`: `last_sample.write()` is replaced for every caller, then `elapsed` is measured from that shared timestamp.

**Impact:** With two consumers in the same second (REPL status line and a dashboard poll), the second measures a few milliseconds of traffic and reports near-zero rates while the first reports an inflated one. Rate readings are non-deterministic under concurrent reads.

**Fix:** compute per-host deltas with per-host `last_sampled` values, or an atomic "sample generation" only the owner resets.

---

### 33. Policy drops are invisible in metrics — Low, OPEN

**Evidence:** `src/limiter/divert.rs:724` (`if drop_packet { continue; }`) drops silently; only `QUEUE_DROP_COUNT` (pacing-queue overflow, `760-767`) is exported.

**Impact:** An operator shaping a link cannot separate policy drops (intended) from queue drops (buffer pressure), and the dashboard shows zero drops for a fully blocked host.

**Fix:** add `POLICY_DROP_COUNT` split by block-vs-rate, exported alongside the queue counter.

---

### 34. Flow table is unbounded once the reaper finds nothing idle — Low, OPEN (new)

**Evidence:** `src/monitor/flow_tracker.rs:77-81`

```rust
/// Automatically reaps idle flows when table exceeds 4096 entries to bound memory.
pub fn record_packet(&mut self, key: &FlowKey, bytes: u64, direction: FlowDirection, now: u64) {
    if self.table.len() >= 4096 {
        self.reap_idle_flows(now);
    }
```

**Impact:** The reaper only removes flows idle beyond `idle_timeout_secs`. During sustained traffic across more than 4 096 distinct 5-tuples (a port scan, a busy NAT, or an attacker deliberately cycling source ports) nothing is idle and the map grows without limit — 5-tuple + stats per entry, so a scan of 65 535 ports on a handful of hosts is hundreds of thousands of entries. The comment claims a bound the code does not enforce.

**Fix:** when the reaper cannot get below the cap, evict the oldest `last_seen` entries (bounded LRU) rather than accepting growth.

---

## 5. Monitoring, sensors and parsing

### 17. Passive identity table: unbounded, unauthenticated, offset-fragile — Medium, OPEN

**Evidence:** `src/resolver/passive.rs:172-205`, ingest at `176`.

- `entries` is a plain `HashMap` with no capacity, no expiry and no validation: any observed DHCP packet (including a rogue OFFER/ACK with an arbitrary Option 12) or ARP sender inserts a mapping. A malicious host can inflate the map or spoof device names shown in the host table.
- `let caplen = unsafe { *(header_ptr.offset(8) as *const u32) }` assumes the pcap `timeval` is two 32-bit fields. That holds for Npcap's Windows ABI today; on any build where `time_t` is 64-bit the read takes padding and `from_raw_parts` gets a wrong length — an out-of-bounds read risk inside `unsafe`.
- `arp_alerts` grows to 100 and stays there; it is never cleared after being read, so the same alert is reprinted by every `alerts` invocation.

**Fix:** cap and TTL the identity map; parse `pcap_pkthdr` through a `#[repr(C)]` struct; drain or timestamp-and-acknowledge alerts when displayed.

---

### 18. ARP spoof detector: any change is an alert, flapping re-triggers — Medium, OPEN

**Evidence:** `src/defense/arp_detector.rs:41-70`; ingest from `parse_arp_packet` at `resolver/passive.rs:293`.

- Keys on IP and alerts on *any* new MAC. Legitimate changes (DHCP reassignment, VM MAC change, Wi-Fi/Ethernet roaming, HA failover) are reported as poisoning.
- Then overwrites the binding with the observed MAC, so an attacker alternating two MACs alerts on every frame and evicts real history from the 100-entry buffer.
- `parse_arp_packet` never checks the ARP opcode, so a *request* also seeds/overwrites a binding — trivially forged, one request per IP poisons the baseline.
- No timestamps, dedupe, or gateway/known-good allowlist.

**Fix:** compare against a confirmed baseline (gateway MAC from discovery), require a repeat within a window, include opcode and timestamp, dedupe by `(ip, mac)`, and never let a request overwrite a reply-derived baseline.

---

### 19. 802.11 handshake parser misclassifies message 4 and over-matches EAPOL — Medium, OPEN

**Evidence:** `src/wireless/handshake.rs:13-15`, `45-52`.

- Message 4 has `pairwise=1, ack=0, mic=1, install=0`, matching the message-2 branch (`is_pairwise && !is_ack && is_mic && !is_install`, line 47) first, so **msg4 is reported as msg2** and the msg4 branch at 51 is unreachable for a compliant frame. The secure bit (`key_info & (1<<9)`) disambiguates and is not read.
- `is_eapol_frame` returns true if `88 8e` appears *anywhere* in the payload.
- The PMKID search scans the whole EAPOL body for `00 0f ac 04` rather than parsing the key-data KDE list.
- Offsets are used without checking EAPOL version or descriptor type.

**Fix:** add the secure-bit test for msg4, parse the key-data KDE sequence, anchor on LLC/SNAP or radiotap rather than a substring scan, and add fixture tests for all four messages.

---

### 20. HTTP banner grab can never see `Server:` — Medium, OPEN

**Evidence:** `src/probes/ports.rs:179-185`. `read_banner_loop` returns `text.lines().find(|l| !l.trim().is_empty())` — a single line (the status line). The caller then iterates `resp.lines()` looking for a line beginning `server:`.

**Impact:** For HTTP on 80/8080/8000/5000 the banner is always `None`; the `Server` header on line 2+ is never examined, so the audit reports "open, unknown service" for every web port.

**Fix:** return the bounded header block (say 2 KiB) and search that, or parse the headers.

---

### 21. Npcap adapter fallback can bind the wrong interface — Medium, OPEN

**Evidence:** `src/spoofer/raw_l2.rs:180-200`

```rust
if !clean_iface.is_empty() && (dev_s.contains(&clean_iface) || clean_iface.contains(dev_s)) { ... }
if !matches && !desc_ptr.is_null() && (desc_s.contains(&clean_iface) || clean_iface.contains(&desc_s)) { ... }
```

Bidirectional substring matching means `-i "Ethernet"` can match `\Device\NPF_{...}` for "Ethernet 2" or "vEthernet (Default Switch)" depending on enumeration order. The exact-address attempt runs first but is built by blindly prefixing `\Device\NPF_` to the alias, which essentially never matches, so the substring path is the one that executes.

**Impact:** ARP injection can be emitted on a different adapter than the one the gateway and targets were discovered on: the block silently fails, or frames are injected onto a hypervisor/VPN interface.

**Fix:** resolve the CLI interface name through the platform NIC table to its exact `\Device\NPF_{GUID}` (already available in `monitor/nic.rs`), require exact alias/description equality on the enumeration path, and otherwise return an error listing candidates.

---

### 25. TLS audit offers CBC suites but never reports them — Medium, OPEN (new)

**Evidence:** `src/probes/tls_audit.rs:126-134`

```rust
pub fn is_weak_cipher(cipher: u16) -> bool {
    matches!(
        cipher,
        0x0004 | 0x0005                      // RC4
        | 0x000A | 0x0013 | 0x0016           // 3DES
        | 0x0001 | 0x0002                    // NULL
        | 0x0003 | 0x0006 | 0x0007           // DES / Export
    )
}
```

The ClientHello built by `craft_tls_client_hello` deliberately advertises `0xC013`, `0xC014`, `0x002F` and `0x0035` — all CBC-mode suites — and the finding text for a weak selection tells the operator to "Disable RC4, 3DES (Sweet32), and CBC-mode ciphers". A server that selects `0xC013` (ECDHE-RSA-AES128-SHA, Lucky13/BEAST-class) is scored clean: `is_weak_cipher` returns `false`, no `SEC-TLS-WEAK-CIPHER` finding is raised, and the `SEC-TLS-MODERN` finding is still emitted as `Info`.

**Impact:** The tool's own remediation advice and its detection disagree, so the only CBC detection a user gets is none. Because the probe *offers* CBC first-class, a legacy server is likely to pick one, and the report reads as a pass.

**Fix:** add the CBC/static-RSA suites the probe actually offers to `is_weak_cipher` (or classify by suite properties rather than a fixed list), and reconcile the recommendation text.

---

### 36. `extract_x509_cn` uses a single-byte DER length and no stream reassembly — Low, OPEN (new)

**Evidence:** `src/resolver/tls.rs:104-140`. After locating `55 04 03`, the code reads `let len = rem[1] as usize;` and rejects `len > 64`.

**Impact:** DER long-form lengths (first length byte ≥ `0x80`) are misread, so a CN longer than 127 bytes — or any attribute encoded with an explicit long form — is either skipped or sliced at the wrong offset. Separately, `probe_tls_certificate` does a single `stream.read` with a 50 ms timeout on a 4096-byte buffer, so a Certificate record split across TCP segments (routine for a real chain) yields no CN at all. Both failures are silent and look like "device has no certificate".

**Fix:** parse the DER TLV properly (support the `0x81`/`0x82` length forms), and reassemble TLS records with `read_full_tls_record` (already present in `probes/tls_audit.rs`).

---

## 6. HTTP server and CLI

### 22. Origin validation breaks IPv6 loopback; `Bearer` scheme is case-sensitive — Medium, OPEN

**Evidence:** `src/server/routes.rs:35-50`

```rust
let host = without_scheme.split(':').next().unwrap_or("")...;
host == "127.0.0.1" || host == "localhost" || host == "[::1]"
```

Splitting on `:` truncates a bracketed literal: `http://[::1]:3001` yields `"["`, so the `"[::1]"` comparison can never be true and a browser on IPv6 loopback receives 403 (dashboard/WebSocket dead on `::1`) while the code says it is accepted.

`routes.rs:96` and `ws.rs:38` require the exact prefix `"Bearer "`; RFC 6750 defines the scheme as case-insensitive, so `bearer <token>` clients get 401. The same bracketed-IPv6 parse bug exists in `gateway/admin/curl_util.rs:104-112` (`validate_endpoint_security`), so the documented `http://[::1]` localhost exception never matches there either.

**Fix:** parse with a URL parser (or split the authority at the last `:` only when the host is not bracketed) and compare case-insensitively; check the scheme with `eq_ignore_ascii_case`.

---

### 23. Auth is optional at the type level, and POST routes have no Origin check — Medium, OPEN

**Evidence:** `src/server/routes.rs:89-104` — `verify_bearer_auth` returns `Ok(())` whenever `state.auth_token` is `None`. `create_app` (`217-247`) applies CORS but no Origin predicate to handlers; `post_router_snapshot` (`214`) takes no body, so a cross-origin `text/plain` form POST is a "simple request" that reaches the handler without preflight.

**Impact:** Both `main.rs` server paths set a random token, so the shipped binary is authenticated. But `AppState` is public, unauthenticated mode is one struct literal away, and any future mutating route is CSRF-reachable from a local page. CORS prevents *reading* responses, not *sending* requests.

**Fix:** make `auth_token` non-optional (or reject construction with `None` unless an explicit `--insecure-no-auth` was passed), and enforce `is_valid_local_origin` plus `Content-Type: application/json` on every mutating route.

---

### 38. WebSocket Origin check is skipped when the header is absent — Low, OPEN (new)

**Evidence:** `src/server/ws.rs:19-27`

```rust
if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
    ...
    if !crate::server::routes::is_valid_local_origin(origin_str) {
        return Err(StatusCode::FORBIDDEN);
    }
}
```

**Impact:** Non-browser clients can omit `Origin` and pass, which is normal — but it also means the CSWSH defence is only as strong as the token check. The initial burst from `handle_socket` sends the **entire host inventory** (IP, MAC, hostname, vendor, interface type) to the newly connected socket, so any local process that learns the token — printed to the console at startup (`main.rs:493`) — receives the whole LAN map without needing a valid Origin. Given issue 22, a normal browser on `::1` is rejected while a header-less client is accepted: the check is simultaneously too strict and too lax.

**Fix:** keep the absent-Origin allowance for native clients but tighten the Origin/`Host` pair when present, and require `Origin` (or a custom header) on browser-shaped requests; never print the token in a context that ends up in a shared console log.

---

### 28. SSH pinned-host-key temp file is predictable and unhardened — Low, OPEN

**Evidence:** `src/gateway/admin/ssh.rs:203-216`: `temp_dir().join(format!("rustrict_kh_{}_{}.tmp", host, port))`, written with `fs::write` (default ACLs, no `ensure_secure_dacl`), removed only on the success and timeout paths — a crash or `taskkill` leaves it behind. `find_ssh_client` (`44-80`) falls back to scanning `PATH` for `ssh.exe` when the System32 copy is missing.

**Impact:** Not a credential leak (a host key is public), but it is a predictable file in a shared temp directory: another local user can pre-create, read or alter the pin used for `StrictHostKeyChecking=yes`, and a planted `ssh.exe` earlier in `PATH` is executed by an Administrator-level tool.

**Fix:** use a random suffix with `create_new`, apply `ensure_secure_dacl` (and check the result, see issue 6), delete in a guard's `Drop`, and drop the PATH fallback in favour of an explicit error.

---

### 29. `is_cache_healthy` treats "unknown" as healthy — Low, OPEN

**Evidence:** `src/resilience/arp_guard.rs:41-49` returns `true` when the gateway IP is absent from the sampled cache.

**Impact:** A missing neighbor entry (flushed, expired, interface just came up) is reported as a healthy pin, so the self-heal path does not re-apply the lock and the operator is told the guard is fine.

**Fix:** return a three-state result (`Healthy`, `Poisoned`, `Unknown`) and re-pin on `Unknown`.

---

### 30. `ArpSpoofer::add` bypasses scope exclusions — Low, OPEN

**Evidence:** `src/spoofer/engine.rs:145-171` rejects the gateway IP/MAC and non-unicast values but never consults `ScopeManager::excluded_ips`/`excluded_macs`.

**Impact:** The CLI admission path validates scope, so this is defence-in-depth only; any future caller (dashboard, restored state, scripted API) can add an excluded host — e.g. the controller or the admin workstation — to the poison set.

**Fix:** pass the `ScopeManager` (or the validated `Host`) into `add` and reject excluded addresses there.

---

### 31. Offensive 802.11 builders still ship — Low, OPEN

**Evidence:** `src/wireless/mod.rs` re-exports `craft_deauth_frame` / `craft_bidirectional_deauth` unconditionally, while the module docs state active offensive transmission is "deprecated and completely decoupled".

**Impact:** No injection sink was found (a grep for deauth outside `src/wireless` is empty), so there is no live exploit path — but "completely decoupled" is stronger than the code: the builders are public library API in the shipped binary with no `#[cfg]` gate.

**Fix:** gate them behind a `wireless-lab` feature used only by tests, or delete them and keep the parser.

---

### 32. Test mock ships in production — Low, OPEN

**Evidence:** `src/gateway/admin/ssh.rs:349-700+`: `MockSshExecutor` is not behind `#[cfg(test)]`; it includes `simulate_reboot_cycle` and a command interpreter.

**Impact:** ~500 lines of simulation code in the release binary and the public API surface, in the same compilation unit as the real transport, which makes accidental production use easy.

**Fix:** move it to `tests/` or `#[cfg(any(test, feature = "test-mocks"))]`.

---

### 37. Permissive mode admits any RFC1918/CGNAT target outside the boundary — Low (design/doc), OPEN (new)

**Evidence:** `src/core/admission.rs:99-124`

```rust
} else {
    let is_private = ip.is_private()
        || ip.is_link_local()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64); // RFC 6598
    let in_allowed = self.scope.allowed_cidrs.iter().any(|c| c.contains(ip));
    if !is_private && !in_allowed {
        return Err(... "outside authorized network boundary CIDRs for active local enforcement.");
    }
}
```

**Impact:** With `strict_mode == false` — which issue 5 shows is the state on every launch — the CIDR boundary is not enforced for any private address. A target on a completely different private network reachable over a VPN (`10.76.113.26`, another company's `192.168.x.0/24`) is admitted, and the error text that mentions "authorized network boundary CIDRs" describes a constraint that did not apply. The function's own doc comment says it guarantees "concrete boundary requirement for active local operations"; the test at `admission.rs:231-250` asserts the permissive leak as intended behaviour.

**Fix:** if the intent is only "the LAN we discovered", require membership in an allowed CIDR or the interface subnet in both modes and let `strict_mode` control only explicit CIDR additions; otherwise rename the guarantee and state the permissive behaviour in the docs and help text.

---

### 39. `save_report` writes non-atomically with no DACL — Low, OPEN (new)

**Evidence:** `src/cli/export.rs:270-273`

```rust
pub fn save_report(path: &str, content: &str) -> std::io::Result<()> {
    std::fs::write(path, content)
}
```

**Impact:** Reports contain the full host inventory, open ports, banners and audit findings. `fs::write` truncates in place (a crash mid-write leaves a truncated or empty report) and never calls `ensure_secure_dacl`, unlike every other artefact this tool writes. There is also no `--overwrite` guard on this path, so an existing file is silently replaced.

**Fix:** use `crate::resilience::atomic_write_file`, apply and check `ensure_secure_dacl`, and refuse to clobber without an explicit flag.

---

### 40. `sanitize_text` is quadratic in the worst case — Low, OPEN (new)

**Evidence:** `src/gateway/admin/engine.rs:57-70` and `296-310`: both `sanitize_auth_headers_in_place` and `sanitize_key_values_in_place` allocate a lowercased `Vec<u8>` of the **entire remaining suffix** on every loop iteration, then `position`-scan it.

**Impact:** Redaction cost is O(n²) in the number of matches, with a full-suffix allocation per iteration. It runs on every persisted execution record (`persistence.rs` `sanitize_all_secrets` + `append_record`) and on every error string. A router error page echoed into an error message, or a long SSH transcript, makes the policy store path slow enough to be noticeable — and it is paid while holding the store's write lock (issue 10).

**Fix:** lowercase once into a scratch buffer and advance a single index through it, or use a compiled `regex` set.

---

## 7. Documentation and dependency alignment

### 41. README test-count claim is stale — DOC

**Evidence:** `README.md:1027` says "400+ automated tests across **31 test binaries**". This tree has 48 `tests/*.rs` files, the runner emits **50** test-result targets, and the total is **403** tests. The "400+" figure is right; "31 binaries" is not.

**Fix:** say "50 test targets (48 integration suites plus unit/bench targets)" or drop the binary count.

---

### 42. KNOWN_GAPS S1-19 overstates the lockout guard — DOC

**Evidence:** `docs/KNOWN_GAPS.md` S1-19 previously marked the item "Partial" and said "Central policy engine checks `management_plane_safe` for network-wide scope", omitting that every provider hardcodes the flag to `true` (issue 4).

**Fix (applied 2026-12-01):** S1-19 now describes the derived flag (`EnforcementScope` + target set), the engine's enforcement across both scopes, and the registry's gateway/controller/verified-address check. It no longer advertises a check that cannot fire.

---

### 43. KNOWN_GAPS S1-7 claims removal of a listener that still ships — DOC (new)

**Evidence:** `docs/KNOWN_GAPS.md:15` says the remediation "deleted `--tunnel-relay` CLI flag in accordance with ADR D1; full tunnel server deferred." The flag is indeed gone from `--help`, but `TunnelRelayServer::run_blocking` (`resilience/tunnel.rs:553`) is still compiled, still `pub`, still re-exported from `resilience/mod.rs:10`, still binds `0.0.0.0`, and its doc comment still advertises `rustrict --tunnel-relay <PORT>`.

**Impact:** The gap register reads as "no relay server in the product". A reader auditing the binary's attack surface would skip it.

**Fix:** delete the type (see issue 24) or state that a non-relaying UDP listener remains as library API.

---

### 44. `cargo audit` warning is allowed, not resolved — INFO

**Evidence:** `cargo audit` reports `rustix 1.1.4` RUSTSEC-2026-0486 as an allowed warning. The affected code is the non-Windows `xattr` path, which this Windows-only product does not call.

**Fix:** pin a fixed `rustix` when available, or record the rationale next to the existing allow entry so the exception is not silently inherited.

---

## 8. Test-suite gaps that let the above survive

None of the following is asserted anywhere in the 409 tests, which is why the corresponding defects are still present:

| Missing assertion | Issue |
| :--- | :--- |
| Final teardown frame's ARP sender MAC equals the gateway MAC | 1 |
| `ensure_started` returns `Err` when the handle never appears | 3 |
| Filter fallback produces `"false"`, never `"true"` | 14 |
| A saved `strict_mode = true` survives `RustrictCli::new` | 5 |
| `save_protected_credentials` is reachable from `router connect` | 7 |
| Policy store survives a panic while holding the lock | 10 |
| LLMNR reply from a non-target source is rejected | 12 |
| SOAP response larger than the cap is truncated, not buffered | 13 |
| `compute_diff` reports `identical: false` for reordered lines | 26 |
| Flow table stays ≤ cap under all-active traffic | 34 |
| Any fixture for WPA messages 3/4 | 19 |
| `is_valid_local_origin("http://[::1]:3001")` | 22 |
| `record_packet` does not create entries for unmanaged addresses | 15 |

There is also no `WinDivertOpen`/`WinDivertShutdown` seam analogous to the existing `WinDivertClose` injection (`limiter/divert.rs:33-38`), so filter-open and shutdown behaviour cannot be tested in CI without the driver.

---

## 9. Suggested order of work

1. **Issue 5** — stop discarding the persisted strict mode. One-line-per-site change, and it currently disables the primary safety boundary at every start.
2. **Issue 1** — stop re-poisoning on teardown; highest user-visible harm, two-line change.
3. **Issue 2** — add `WinDivertShutdown`, never close a handle under a blocked `recv`. The only item here that can crash or corrupt.
4. **Issue 8** — gate the mock provider; it currently writes durable fake policy records.
5. **Issue 6 / 7** — propagate `ensure_secure_dacl` results, then wire the DPAPI store into `router connect` (or delete the at-rest claim).
6. **Issue 3** — make `ensure_started` fail when the handle is absent.
7. ~~**Issue 4** — derive `management_plane_safe` and test the guard.~~ Done 2026-12-01; the remaining refinement is verifying the declared rule shape against the applied router rule.
8. **Issues 9-13, 26** — compile-time persistence decision, `parking_lot` + bounded store, LLMNR origin/TxID validation, SOAP size cap, real diff.
9. **Issues 14-25** — filter fallback, bounded meters, TTL'd identity table, opcode-aware ARP detector, WPA/EAPOL parsing, HTTP header banner, exact adapter resolution, URL-parsed origins, non-optional auth token, relay removal, CBC detection.
10. **Issues 27-40** — transport, surface and reporting hardening.
11. **Issues 41-44** — documentation alignment and the advisory note.

---

## 10. Scope and limitations

- **Executed in this pass:** `cargo test --all-targets` (exit 0), `git log`/`git status`, and source reads of `gateway/admin/{engine,persistence,registry,credentials,config_backup,capabilities}.rs`, `core/{restoration,admission}.rs`, `resilience/{mod,persistence,tunnel}.rs`, `scanner/arp.rs`, `probes/{tls_audit,smb_audit}.rs`, `resolver/{dns,mdns,llmnr,netbios,smb,tls}.rs`, `gateway/{ssdp,soap}.rs`, `monitor/{tls_sni,flow_tracker,counter}.rs`, `limiter/{divert,token_bucket}.rs`, `server/{ws,routes}.rs`, `state.rs`, `cli/export.rs`, `cli/prompt.rs` (constructor, command dispatch, `strict`/`mode`, `router connect mock`, help text) and `main.rs` (strict-mode flag application, server token).
- **Carried forward without re-execution:** `cargo clippy`, `cargo fmt --check`, `cargo audit`, `--version`, and the hardware-dependent conclusions, because the tree is unchanged at this HEAD.
- **Not executed:** anything requiring the WinDivert driver, Npcap, a second host, real 802.11 hardware, router credentials, or a second Windows account for DPAPI/ACL checks. Issues 1-3, 6, 17, 21 and 36 in particular are source-level conclusions and deserve lab confirmation.
- **No production impact:** no network state, router configuration, credentials or persistent data were touched. This pass added this one documentation file; no source code was modified.
