# Rustrict — Defect Review (Third Pass, Post-Remediation Audit)

**Subject:** `Neutron-0/Rustrict` v2.0.2 — Windows ARP/MITM traffic-control and LAN assessment tool
**Tree reviewed:** `D:\Vault\Rustrict`, HEAD `694e984` (2026-11-28), working tree clean
**Delta since the second pass:** 6 commits on top of `4f301e4` — 33 files changed, +1 334 / −295 lines
**Verdict:** The repository is real, substantial and now measurably healthier than at the second pass — the suite is green and several earlier findings are genuinely fixed. But a meaningful subset of the headline remediations is **inert, partial, or contradicted by the code**: the WinDivert target filter is still opened as `"true"` on every realistic path, the router lockout guard can never fire, the DPAPI credential store is dead code never called, and `--tunnel-relay` is advertised in `--help` with no implementation behind it. This is not a fake project; it is a project whose remediation report is more confident than its code.

**Method:** full re-read of the changed surface (`src/limiter/`, `src/platform/`, `src/state.rs`, `src/resilience/`, `src/server/`, `src/cli/`, `src/gateway/admin/`, `src/probes/`, `crates/rustrict-agent/`), `git diff 4f301e4..HEAD`, execution of `cargo test --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo audit`, `rustrict --version`, plus claim tracing from `README.md`, `docs/INSTALL.md`, `docs/DECISIONS.md` and `docs/KNOWN_GAPS.md` into code.

**Status legend:** `FIXED` = verified resolved in code. `PARTIAL` = the stated goal is only partly met. `INERT` = the code exists but cannot take effect on the path it was written for. `NOT FIXED` = unchanged. `NEW` = found in this pass.

---

## 0. Verification log (this pass, on this machine)

| Check | Command | Result |
| :--- | :--- | :--- |
| Full suite | `cargo test --all-targets` | **398 passed, 0 failed**, exit 0 — including the `curl_util` DACL test that failed in the second pass |
| Lints | `cargo clippy --all-targets -- -D warnings` | clean, exit 0 |
| Formatting | `cargo fmt --check` | clean, exit 0 |
| Advisories | `cargo audit` | 0 vulnerabilities, exit 0; **1 warning** `rustix 1.1.4` RUSTSEC-2026-0486 (unsound, non-Windows xattr code) |
| Version output | `rustrict --version` | `rustrict (x86_64-pc-windows-msvc) [rolling release]` — no version number (finding 12) |

Not executable on this host: WinDivert interception, ARP poisoning, router mutations, installer, driver signing, real hardware. Every statement below about those paths is from source, not from observed runtime behaviour, and is labelled as such.

---

## 1. What the remediation actually achieved

The previous remediation report listed 23 fixed defects. Verified one by one against `694e984`:

| # | Claimed fix | Verdict | Evidence |
| :-: | :--- | :--- | :--- |
| 1 | Scoped WinDivert filter instead of `"true"` | **INERT** | `build_target_filter` exists but its only call site (`divert.rs:435-438`) reads the rule map at handle-open time, which is always empty on first activation. See finding 1. |
| 2 | Delay-queue drops counted in a metric | **FIXED** | `QUEUE_DROP_COUNT` incremented on `try_send` failure (`divert.rs:663-670`). |
| 3 | Synchronous `ensure_started` + transactional rollback | **PARTIAL** | 225 ms handle wait added (`divert.rs:114-125`); rollback in `handle_limit` verified at `prompt.rs:1264-1280`. Residual: `ensure_started` returns `Ok` on timeout if the thread is merely alive, and rule-before-open ordering is still wrong (finding 1). |
| 4 | CSPRNG token + constant-time compare + no query tokens | **PARTIAL** | 32-byte `getrandom` token (`main.rs:210`), `subtle::ConstantTimeEq` (`routes.rs:42-48`). **Query-string tokens still accepted** (`ws.rs:44-48`) — finding 4. |
| 5 | CSPRNG HMAC key, no legacy fallback | **FIXED (with a new failure mode)** | Legacy unsigned path removed; unsigned files are quarantined (`state.rs:194-200`). The quarantine itself destroys live state — finding 7. |
| 6 | Safe DLL loading (no CWD) | **FIXED** | `load_safe_system_or_app_dll` uses full paths + `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` / `..._SYSTEM32` (`windows.rs:110-181`); no bare-name `LoadLibraryW` remains. No signature check (unchanged, documented). |
| 7 | DnsAnomalyEngine wired into live inspection | **INERT** | Verdict is computed then discarded (`divert.rs:306-307`); `ArpSpoofDetector` has **zero** call sites outside its own module. See finding 6. |
| 8 | Spoofer worker joined before restore, paced ARP, verify probes | **FIXED** | `worker_handle` join (`engine.rs:199-205`), 1200 ms refresh, 3 passes + directed ARP probes (`engine.rs:225-270`). |
| 9 | Token bucket 5 s queue, debit-on-schedule | **FIXED (test gap)** | `consume_or_wait` allows 5 s and debits (`token_bucket.rs:57-72`). The new test injects a custom capacity the shipping code never uses — finding 15. |
| 10 | Atomic state replacement + file locking | **PARTIAL** | `atomic_write_file` does temp + flush + sync + rename (`persistence.rs`), but deletes the lock file after unlocking, which defeats cross-process exclusion — finding 9. |
| 11 | Hardened `ensure_secure_dacl` | **PARTIAL** | Exit status is now checked; **but** it returns `Ok(())` on access-denied when not elevated (`windows.rs:915-921`) and every caller discards the result — finding 8. |
| 12 | `management_plane_safe` verified before firewall mutation | **INERT** | Hardcoded `true` in all five providers (`unifi.rs:910`, `avm.rs:1311`, `mikrotik.rs:979`, `openwrt.rs:700`, `mock.rs:286`); the guard is `if ... && !plan.management_plane_safe` (`engine.rs:716`) — unreachable. Finding 2. |
| 13 | Confirmation for destructive multi-target actions | **FIXED** | `block` (`prompt.rs:1208-1220`), `limit` (`prompt.rs:1419-1430`), `simulate` (`prompt.rs:2460`), with `-y/--yes/--force`. |
| 14 | DPAPI-protected router credential store | **NOT FIXED (dead code)** | `save_protected_credentials` / `load_protected_credentials` are exported and **never called anywhere** (`credentials.rs:297,323`). Finding 3. |
| 15 | Static-ARP journal + crash recovery | **PARTIAL** | Journal written/cleared (`arp_guard.rs:92,124`, `windows.rs:951-1002`), but each write replaces the file with a one-element vector — latent multi-pin loss (finding 19). |
| 16 | Scan clamping + reject 0 bps | **FIXED** | `scanner/arp.rs:126` caps at 4096 hosts; `ports.rs:116` caps at 4096 ports; `BitRate` rejects 0 (unit test). |
| 17 | TLS CSPRNG + SNI + protocol targeting | **FIXED** | SNI extension built at `tls_audit.rs:306-316`, discrete version bounds, full record read. |
| 18 | SMB chunked read + SARIF locations | **FIXED** | `read_netbios_smb_message` uses two `read_exact` calls (`smb_audit.rs:8-22`); `artifactLocation` present (`export.rs:245-248`). |
| 19 | Inbound bandwidth tracking + host auto-registration | **PARTIAL** | Direction derived from managed set (`divert.rs:264-270`); counter updated, but the tracker now ingests every diverted packet including unrelated hosts (finding 1 impact). |
| 20 | Test event-bus isolation | **FIXED** | `alerts test` prints locally and states it is not broadcast (`prompt.rs:3009-3011`). |
| 21 | curl config escaping | **PARTIAL** | UniFi escaped (`unifi.rs:124-160`), MikroTik path escaped (`mikrotik.rs:180`); **AVM and OpenWrt have no `escape_curl_config_value` at all** — `avm.rs:250-258` escapes only `"` by hand and leaves username, URL and SOAPAction unescaped. Finding 10. |
| 22 | NIC subcommand + dead code removal | **PARTIAL** | `nic list` / `nic status` implemented and dispatched (`main.rs:153-163`, `prompt.rs:2817`). `TunnelRelayServer`, `ResilientTunnel` and `TunnelDaemon` remain unreachable from the product (finding 13). |
| 23 | Docs/MSRV/test-count alignment | **NOT FIXED** | `README.md:882` still says Rust 1.75+, `README.md:916` still says "350 tests across 30 binaries" while `README.md:1061` says 398, `docs/INSTALL.md:17` still names a `v2.0.1` archive. Finding 12. |

Seven of the 23 claims are fully fixed, nine are partial, six are inert or false, one is dead code. The suite being green is real and matters — but green tests did not catch any of the six.

---

## 2. Critical and High findings

### 1. `NEW` / `INERT` — The WinDivert target filter is still `"true"`, and its behaviour depends on a startup race (Critical)

**Evidence**

- `limit()` and `block()` call `self.ensure_started()?` (lines 148 and 176) and only then `self.rules.write().insert(ip, rule)` (lines 170 and 186).
- `ensure_started` starts the worker and waits for `active_handle` (lines 114-125).
- `run_windivert_loop` reads `initial_ips` from the rule map **once** and opens the handle with `build_target_filter(&initial_ips)` (lines 435-438). Nothing reopens or updates the filter afterwards; `WinDivertOpen` appears exactly once in the tree.
- `build_target_filter` returns `"true"` for an empty slice (`divert.rs:48-52`).

**Impact**

On the normal path — the first `block`/`limit` of a session — the rule map is empty at the moment the kernel filter is compiled, so the handle is opened with `"true"`. Every forwarded packet on the machine is diverted into user space, exactly the blast radius this function was written to remove. The fix is present but cannot take effect.

The behaviour is worse than merely inert, because it is **nondeterministic**:

- Fast machine: the handle opens before the rule is inserted → filter `"true"` → works, globally.
- Slow machine: `ensure_started` hits its 225 ms ceiling, returns `Ok` because the thread is alive (`divert.rs:126-130`), the rule is inserted, and the worker opens the handle afterwards → filter is now *scoped to the targets that existed during that window*. Any target added next is not matched by the kernel filter at all, so `block B` prints success and silently does nothing while `block A` works.

So the same binary either diverting everything or silently ignoring new targets, depending on timing, with the same green test suite in both cases.

**Why the tests miss it:** `build_target_filter` has **no test at all**; `tests/test_divert_flow_integration.rs` only exercises `observe_packet`.

**Fix:** insert/remove the rule first, then (re)open the handle with the recomputed filter — or keep `"true"` deliberately and delete the misleading filter code and its documentation. Do not ship a scoping mechanism whose correctness depends on a 225 ms window. Add a test that activates A then B and asserts both addresses appear in the expression handed to `WinDivertOpen`.

### 2. `NEW` / `INERT` — The router lockout guard cannot fire: `management_plane_safe` is `true` everywhere (High)

**Evidence**

- Guard: `if req.scope == PolicyScope::NetworkWide && !plan.management_plane_safe { return Err(LockoutPrevented...) }` (`engine.rs:716-721`).
- Every provider returns `management_plane_safe: true` as a literal: `unifi.rs:910`, `avm.rs:1311`, `mikrotik.rs:979`, `openwrt.rs:700`, `mock.rs:286`.
- No code computes it from discovered interfaces, management VLANs, firewall rules or the controller's own address.

**Impact:** Network-wide policies are accepted for every provider. The separate `registry.validate_scope_safety` check does exclude the gateway and controller IPs, so this is not an unconditional lockout — but the specific protection the remediation report claims ("dynamically verified before applying router-level firewall mutations") does not exist, and the error branch is dead code nothing can reach. An operator reading `docs/KNOWN_GAPS.md` S1-19 ("prevents permanent lockout") is being told about a guard that is a constant.

**Fix:** compute the flag per operation from the provider's actual discovered management-plane state (interface/VLAN membership, DHCP scope, firewall base chain), or mark it `false` for providers that cannot prove it and document that network-wide scope is unavailable there.

### 3. `NEW` — The DPAPI router-credential store is dead code (High, honesty)

**Evidence**

- `save_protected_credentials` (`credentials.rs:297`) and `load_protected_credentials` (`credentials.rs:323`) are re-exported from `gateway/admin/mod.rs:27` and called from **nowhere** — no CLI command, no provider, no test.
- Router credentials therefore live only in memory for the session. The claimed "integrated DPAPI protected store" for router credentials does not exist; only the state-file HMAC key actually uses DPAPI (`state.rs:46-78`).

**Impact:** The zeroization work is real and exercised (providers accept `&RouterCredentials`, `ProtectedString` zeroes on drop). But an operator is told credentials are stored protected at rest, and they are not stored at all. If the code were later wired up, it would also be unsafe: `fs::write(path, encrypted)` (line 315) bypasses `atomic_write_file`, applies no DACL, and can leave a truncated blob after a crash.

**Fix:** either wire it into `router connect` (atomic write + `ensure_secure_dacl`, overwrite semantics) or delete the module and the claim.

### 4. `OPEN` — WebSocket tokens are still accepted in the query string (High)

**Evidence:** `ws.rs:41-48` — `let token = auth_header.or(query.token.as_deref());` with `WsAuthQuery { token }`. The remediation reported query tokens as deprecated; they are fully functional.

**Impact:** Bearer tokens end up in browser history, proxy logs, terminal scrollback and any URL captured by monitoring. Combined with the printed-token UX (`main.rs:215-219` prints the token to the console), the token is the single secret protecting the whole API, and the code invites leaking it through URLs.

**Fix:** remove `WsAuthQuery`; accept `Authorization` only (or a short-lived single-use ticket issued over HTTP).

### 5. `OPEN` — Origin validation is still a string prefix, on both CORS and WebSocket (Medium-High)

**Evidence**

- CORS: `s.starts_with("http://127.0.0.1") || s.starts_with("http://localhost")` (`routes.rs:230-236`).
- WebSocket: strips the scheme, then `starts_with("127.0.0.1") || starts_with("localhost")` (`ws.rs:30-36`); a missing `Origin` is accepted unconditionally.

**Impact:** `http://localhost.attacker.example` and `http://127.0.0.1.attacker.example` are attacker-registrable names that satisfy both checks, and DNS rebinding makes `localhost.attacker.example` resolve to 127.0.0.1. Because auth is now mandatory, a hostile origin still needs the bearer token — so this is no longer the data-exfiltration hole it was in the second pass. It remains a real weakening: origin checks that accept arbitrary suffixes provide no CSWSH protection worth the name, and the moment the token leaks (finding 4) the origin check is not a second line of defence. Accepting an absent `Origin` also means any non-browser client is treated as trusted.

**Fix:** parse the header as a URL, require scheme `http`/`https`, and compare the **host** to exactly `127.0.0.1`, `localhost` or `[::1]` **and** the port to the server's port. Reject absent `Origin` on upgrade, or require the ticket instead.

### 6. `NEW` / `INERT` — "Live" DNS intrusion detection inspects traffic and throws the verdict away; `ArpSpoofDetector` is unused (Medium-High)

**Evidence**

- `divert.rs:298-309`: on UDP/53, a fresh `DnsAnomalyEngine::new(4.0, 50)` is constructed **per packet**, `evaluate_domain(&query.qname)` is called, and the result is discarded with `let _ =`.
- No `EngineEvent`, log line, counter or `self.findings` entry is produced. The `alerts` command reads only `self.findings`, which is populated by `audit`/`scan` (`prompt.rs:2950-2975`).
- `ArpSpoofDetector` (`defense/arp_detector.rs`) has no call site outside its own file and `defense/mod.rs`.
- `docs/DECISIONS.md` D3 states both sensors are wired into the live `alerts` command.

**Impact:** A user running `alerts` sees posture findings from active scans and nothing from live traffic, while the documentation and the code path imply live detection. The engine's heuristics are stateless (pure entropy/length), so per-packet construction is not a detection-state bug — but it allocates a `HashMap` per DNS packet inside the packet loop, and the discard makes the entire wiring cosmetic.

**Fix:** keep one engine instance, publish an `EngineEvent::DnsAnomaly` (rate-limited) and append to `findings`, or remove the call and the ADR sentence.

### 7. `NEW` — Any integrity error silently deletes persisted state (High, availability)

**Evidence**

- `PersistentState::load` calls `backup_bad_file(&path)` then returns `default()` on: HMAC-key retrieval failure (`state.rs:174-178`), envelope re-serialization failure (line 184), HMAC mismatch (lines 188-191), and any unsigned/unparseable file (lines 196-200).
- `backup_bad_file` does `fs::copy(path, bad_path)` with the result ignored, then `fs::remove_file(path)` (`state.rs:81-89`).
- `get_or_create_hmac_key` refuses to overwrite the key (`state.rs:56-59`) but the caller then deletes the **state**, which is the thing the refusal was meant to protect.

**Impact:** Any of the following quietly erases every persisted block: the key file being quarantined by antivirus, a user-profile or DPAPI-context change, running the same installation under a different administrator account, a partial disk write, or `fs::copy` failing while `remove_file` succeeds (permanent loss, no backup). The operator sees `[SECURITY] ... Quarantining file` and an empty runtime; enforcement that was supposed to survive a restart is gone, and the next `save()` writes an empty state over the same path.

**Fix:** never delete on verification failure — rename to `.bad.<ts>` and return a hard error that the CLI surfaces, keeping the previous runtime state read-only. Do not treat DPAPI failure as corruption; treat it as "wrong user context" and say so. Verify the copy before removing the original.

### 8. `NEW` — DACL hardening fails open, silently, for every caller (Medium)

**Evidence**

- `ensure_secure_dacl` returns `Ok(())` when `icacls` reports access-denied **and** the process is not elevated (`windows.rs:915-921`).
- Every caller discards the result: `let _ = crate::platform::ensure_secure_dacl(...)` in `state.rs:71,119,148`, `persistence.rs:9,30`, `windows.rs:1012,1018,1024`, `curl_util.rs:187`.
- It also grants `%USERNAME%` as a bare name (`windows.rs:905-909`), which need not resolve to the process token's SID (service accounts, `runas /user:`).

**Impact:** A standard-user run — including the `--offline` path the CLI recommends to non-admins — produces state, key and temp payload files with the default `%ProgramData%`/`%TEMP%` ACLs and reports success. The previous pass's finding ("breaks non-elevated runs") is gone, but it was replaced by a hardening step that cannot tell anyone it did nothing. The one real risk left is modest (router payload XML files in `%TEMP%` are readable by other local users), but the pattern — a security function whose failure is unobservable — is the same one that produced finding 7.

**Fix:** return the error and let the caller decide (state can fall back to `APPDATA`; temp payloads should refuse or use a private directory). Resolve the owner SID with `OpenProcessToken`/`GetTokenInformation` instead of `%USERNAME%`.

---

## 3. Medium findings

### 9. `PARTIAL` — The atomic writer deletes its own lock file, defeating cross-process exclusion (Medium)

`atomic_write_file` opens `<name>.lock`, takes `lock_exclusive`, writes, then `FileExt::unlock` **and** `fs::remove_file(&lock_path)` (`persistence.rs:14-38`). A second process that opened the same path before the removal holds a lock on an unlinked inode; a third process then creates a fresh lock file and also "wins". Two writers can therefore commit concurrently and the last rename wins. `README.md:1042` and `docs/KNOWN_GAPS.md` advertise "multi-instance file lock synchronization". Also: no directory `fsync` after rename, so the atomicity guarantee covers ordering, not durability on power loss. **Fix:** keep the lock file (never unlink), or lock the destination itself.

### 10. `PARTIAL` — AVM and OpenWrt curl configurations are still unescaped (Medium)

- `avm.rs:234-258`: `url = "{}"`, `SOAPAction: "{}#{}"`, and `user = "{}:{}"` where only the password has `"` replaced by hand; a backslash or newline in username/password/CA path/URL is interpolated verbatim into a `--config -` document.
- `openwrt.rs`: no `escape_curl_config_value` call at all (grep returns nothing).
- UniFi and MikroTik do escape (`unifi.rs:124-160`, `mikrotik.rs:180`).

The `--config -` sink treats newlines as directive separators, so an unescaped credential containing `\n` is option injection (`output =`, `url =`, `-K`), not merely a broken request. Values come from operator input, so this is a robustness/injection footgun rather than a remote hole today — but the remediation claims uniform protection and only two of four providers have it. **Fix:** route every provider through `escape_curl_config_value` and delete the manual `replace('"', ...)`.

### 11. `NEW` — `--server` exposes a router engine that is not the one the REPL is using (Medium)

`main.rs:434-462` constructs `AppState { router_engine: Some(standalone_engine) }` from a fresh `RouterRegistry::new(192.168.1.1)`. `attach_server_bridge` shares only `hosts` and `event_bus` (`prompt.rs:280-288`); the CLI's real `router_registry`/`policy_engine` is never attached, and `router_engine` is not assignable after construction.

**Impact:** With `rustrict router connect unifi ... --server`, the dashboard's `/api/router/status` always reports `connected: false` with an empty inventory, `/api/router/policies` is always empty, and `POST /api/router/snapshot` runs diagnostics against an unattached engine. The WebSocket host feed works; the router half of the dashboard is permanently wrong, which reads as "router not supported" rather than "not wired".

**Fix:** put the shared `PolicyExecutionEngine` behind the same handle the CLI uses (`Arc<Mutex<Option<...>>>` or an `ArcSwap`), or return 501 for router routes in `--server` mode instead of a plausible-looking empty answer.

### 12. `NOT FIXED` — `--version` prints a hardcoded fiction, and help/version flags hijack any command line (Medium)

`main.rs:89-95` prints `rustrict (x86_64-pc-windows-msvc) [rolling release]` — no `env!("CARGO_PKG_VERSION")`, and the architecture is a literal. Verified by running the binary. In the same block, `args.iter().any(|a| a == "-v" ...)` means `rustrict block 192.168.1.50 -v` prints the version and exits instead of blocking; `--help` and `-l` behave the same way, and `nic` is only recognised at `args[1]` (`main.rs:151-153`). `--blockmode bogus` is silently ignored (`main.rs:430-441`) and so is every unknown flag, which is why `--tunnel-relay` (finding 13) looks like it started something.

**Fix:** `println!("rustrict {}", env!("CARGO_PKG_VERSION"))`; parse flags with a real argument parser (or at least only inspect `args[1..]` before the first non-flag token) and reject unknown options with exit code 2.

### 13. `NOT FIXED` — `--tunnel-relay` is advertised in `--help` with no implementation (Medium, honesty)

- Help line: `main.rs:29` — "Run authenticated UDP tunnel relay server (default: 51820)".
- No argument parsing for it anywhere; `TunnelRelayServer` (`resilience/tunnel.rs:550`) is never constructed or called.
- `docs/KNOWN_GAPS.md` S1-7 records the tunnel command as "Removed", and `docs/DECISIONS.md` D1 says "designated as experimental ... or removed". Both statements are untrue of the shipped CLI surface.

**Impact:** A documented network service that does not exist. An operator who runs `rustrict --tunnel-relay 51820` gets the normal privileged diagnostic path (or an administrator error), not a relay. `tests/test_tunnel.rs` still passes because it tests the library, not the command.

**Fix:** delete the help line and the dead module, or implement the dispatch. Do not leave a service flag that does nothing.

### 14. `NEW` — One global bearer token, no per-device identity, guessable device IDs (Medium)

- The server validates a single `auth_token` (`routes.rs:65-83`); `post_agent_telemetry` accepts any `device_id` string under 64 chars and publishes it to the event bus (`routes.rs:100-135`).
- The agent sends `Bearer $RUSTRICT_ENROLLMENT_TOKEN` — the same token the server prints to its console (`main.rs:210-219`) — and derives its ID from `SystemTime::as_nanos()` written to `%ProgramData%\Rustrict\agent_id` (`telemetry.rs:116-140`).

**Impact:** "Enrollment" is a shared password. Any local process that can read the console/terminal buffer or the token environment can post heartbeats for any `device_id`, and the device IDs are predictable timestamps. The server's own `device_id` uniqueness is not enforced. Fine for a lab; not what "enrollment token" implies.

**Fix:** per-device tokens issued at enrollment and bound to `device_id` server-side; random 128-bit IDs (`getrandom`), not timestamps.

### 15. `PARTIAL` — The new low-rate shaping test does not exercise the shipping configuration (Medium)

`tests/unit_tests.rs::test_token_bucket_low_rates_no_packet_loss` constructs `TokenBucket::new(rate, Some(frame_bits * 2))`. Production calls `SharedTokenBucket::new(rate.0, None)` (`divert.rs:152,158`), which uses the adaptive capacity in `token_bucket.rs:20-30`. The test therefore proves the queueing branch works when the caller hands it 24 608 bits of headroom; it does not prove the shipped default capacity paces a 1500-byte frame at 50 kbit/s without dropping. Separately, `is_tcp_control` exempts SYN/FIN/RST from shaping entirely (`divert.rs:560-580`), so a SYN flood on a rate-limited host is unshaped. **Fix:** test with `None` and assert the default-capacity path; decide deliberately whether handshake packets should bypass a rate limit (they should not bypass a block, and they do not).

### 16. `NEW` — `simulate` can start the kernel driver without checking availability (Medium-Low)

`set_fault` calls `self.start_worker()` unconditionally (`divert.rs:201-207`), unlike `limit`/`block`, which go through `ensure_started` (and honour `dry_run`). So `simulate <ip> drop 50` reports success, spawns the WinDivert loop, and — if the DLL happened to load but the driver open fails — silently mutates nothing while the CLI prints the fault profile as active. `QUEUE_DROP_COUNT`/handle state are not consulted. **Fix:** route through the same precondition check and surface failure.

---

## 4. Low and documentation findings

### 17. `OPEN` — `/api/status` leaks the version without auth and always says "online"

`get_status` returns `version: env!("CARGO_PKG_VERSION")` and `status: "online"` in the unauthenticated branch (`routes.rs:50-64`); the host count and router flag are correctly zeroed. Version disclosure is minor; a health endpoint that cannot report unhealthy is misleading. Return `{"status":"online"}` only, or add a real readiness field behind auth.

### 18. `OPEN` — Startup reconciliation runs before argument parsing, including for `--version` and `--help`

`main()` calls `reconcile_startup_neighbor_pins()` and `reconcile_startup_forwarding()` before inspecting `args` (`main.rs:68-80`). Running `rustrict --version` as an administrator can therefore execute `netsh`/routing cleanup — a "read-only" invocation that mutates system state. Move reconciliation below the standalone-command block.

### 19. `NEW` — The neighbour journal silently keeps only one pin

`record_neighbor_pin_journal` serialises `vec![record]` — a one-element vector — on every call (`windows.rs:951-968`), overwriting any previous entries. Today only the gateway is pinned (`arp_guard.rs:92`), so the filesystem content is correct by accident; the first per-host pin added later will drop the others, and crash recovery will leave stale static ARP entries. Use a read-modify-write with deduplication.

### 20. `NOT FIXED` — README and INSTALL still contradict the tree

- `README.md:882`: "`rustc` / `cargo` 1.75+" vs `Cargo.toml:11` `rust-version = "1.88.0"` (and `docs/DECISIONS.md` says 1.88.0).
- `README.md:916`: "350 tests across 30 binaries" vs `README.md:1061` "398" vs the measured 398 across the lib target, the binary target and 46 files under `tests/`.
- `README.md:1031`: lib target "46" tests; measured 55.
- `docs/INSTALL.md:17`: release archive `rustrict-v2.0.1-...zip` while `Cargo.toml` is 2.0.2 and `scripts/install.ps1:24` defaults to 2.0.2.
- `CHANGELOG.md` `[Unreleased]` contains none of the six remediation commits.

Docs that disagree with the binary are how the previous two passes' claims survived; this is the same class of defect.

### 21. `NEW` — `docs/KNOWN_GAPS.md` records remediation that the code does not contain

| Register entry | Claim | Code |
| :--- | :--- | :--- |
| S2-3 | "clamped negative token counts to 0.0" | `token_bucket.rs:70` deliberately allows negative tokens after deferring (`self.tokens -= bits`); no clamp exists |
| S2-4 | "Graceful handle shutdown and immediate re-injection during shutdown" | On loop exit the delay worker stops and `delay_worker.join()` returns (`divert.rs:686-700`); queued packets are dropped, not re-injected |
| S1-7 | Tunnel command "Removed" | `--tunnel-relay` still in `--help` (`main.rs:29`); `TunnelRelayServer` still exported |
| S1-11 | "strictly uses system `%ProgramData%`" | `get_state_file_path` falls back to `%APPDATA%`, `%USERPROFILE%`, then `%TEMP%` (`windows.rs:1008-1028`) |
| S1-19 | "prevents permanent lockout" | Flag is hardcoded `true`; guard unreachable (finding 2) |
| S1-4 | device ID from "high-entropy timestamp/nanos" | `format!("node-{:032x}", as_nanos)` — predictable (finding 14) |

The register is a useful instrument, and the six entries above make it less trustworthy than having no register at all: a reader cannot distinguish verified remediation from asserted remediation.

### 22. `NEW` — No CI supply-chain gate, and `deny.toml` is decorative

`.github/workflows/windows.yml` runs `fmt`, `clippy` and `test`; `release.yml` builds. Neither runs `cargo audit` or `cargo deny`, although `deny.toml` exists with `[advisories] vulnerability = "deny"` and a license allow-list. `cargo audit` currently exits 0 with one unsound advisory (`rustix 1.1.4`, RUSTSEC-2026-0486, xattr, non-Windows path). Add a job; otherwise the policy file implies enforcement that never happens.

---

## 5. Test-suite gaps this pass exposed

The suite is genuinely useful — 398 tests, hermetic router emulators, real behavioural assertions in the forwarding and admission paths. But it does not cover the six inert claims above because of a consistent pattern: **tests assert helpers, not integrations.**

- `build_target_filter` is unit-testable and untested; the code that decides what it receives is untested.
- `management_plane_safe` is a constant nobody asserts against a real capability inventory.
- `save_protected_credentials` has no test because nothing calls it.
- `TokenBucket` is tested with a capacity the product does not use.
- `TunnelRelayServer` is compiled, exported and unused, so `cargo test` cannot notice it is unreachable.
- Nothing asserts that a `block` on a *second* target is visible to the kernel filter, because that requires the fake-handle seam the limiter does not have.

A `WinDivertOpen` seam (function-pointer injection, as already done for `WinDivertClose`) would let the suite assert the filter string and the reopen-on-rule-change behaviour in CI with no driver present. That single seam would have caught findings 1 and 2.

---

## 6. What is genuinely solid

Worth stating plainly, because the above is dense:

- **Packet-crafting, ARP and scan logic** are real implementations with arithmetic that checks out (RFC 3021 /31 and /32 boundaries, directed-broadcast rejection, subnet caps, blackhole MAC properties).
- **Probes** improved materially: SNI + supported_versions in the ClientHello, discrete legacy version bounds, two-stage NetBIOS/SMB read, SARIF with `artifactLocation`.
- **Persistence crypto** is correct in design: HMAC-SHA256 over the compact serialization, `verify_slice` (constant-time), DPAPI-wrapped key, legacy unsigned format removed. The failure handling around it is the problem (finding 7), not the crypto.
- **Router providers** are substantial: HTTPS enforcement with loopback exception, typed plans, capability pre-flight, per-operation retry semantics that refuse to retry state-changing operations, bounded subprocess output, and rollback paths that are actually exercised by tests.
- **Zeroization** uses the audited `zeroize` crate, `ProtectedString`/`ProtectedBuffer` redact in `Debug`/`Display`, and curl credentials go over stdin rather than `argv`.
- **Error handling** on the enforcement path is transactional: partial activation rolls back spoofer and limiter together and says so.

The project is a real tool with real engineering. The gap is between what the reports say and what the code does, concentrated in exactly the places a reviewer cannot exercise without hardware.

---

## 7. Suggested order of work

1. **Finding 1** — rule-before-open, or delete the filter mechanism. One commit, plus a fake-handle test asserting the filter for two sequential targets.
2. **Finding 3** — wire or delete the DPAPI credential store (and use `atomic_write_file` if wired).
3. **Finding 2** — compute `management_plane_safe` per provider or set it `false`.
4. **Finding 7** — stop deleting state on integrity errors; fail loud, keep a `.bad` copy.
5. **Findings 4, 5** — remove query tokens; compare parsed origins exactly.
6. **Findings 12, 13, 20, 21** — one honesty pass: real `--version`, remove or implement `--tunnel-relay`, fix the three stale doc numbers, correct the six false register entries.
7. **Findings 6, 9, 10, 11, 14** — sensors that emit, a lock that survives, escaping in all four providers, a router engine the dashboard can actually see, real enrollment.
8. **Finding 22** — add `cargo audit`/`cargo deny` to CI so the next remediation is checked by a machine.

---

## 8. Scope and limitations

- **Executed here:** `cargo test --all-targets` (398/398), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo audit`, `rustrict --version`, and source-level tracing of every claim in section 1.
- **Not executed:** WinDivert interception and filter behaviour (needs the driver, Administrator and a second host), ARP poisoning and restoration, router mutations against real UniFi/AVM/MikroTik/OpenWrt hardware, the PowerShell installer, driver signature verification, IPv6 shaping, and any measurement of actual throughput versus configured rate. Findings 1, 2, 6 and 16 are therefore source-level conclusions; finding 1 in particular deserves a hardware confirmation of the race described.
- **Deliberately out of scope:** exploit development, and any mutation of this machine's network state. No production data, credentials or router configuration was touched; all changes in this pass are documentation.
