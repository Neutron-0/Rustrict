# Rustrict — Defect Review (Second Pass, Re-audited)

**Subject:** `Neutron-0/Rustrict` v2.0.2 — Windows ARP/MITM traffic-control and LAN assessment tool
**Tree reviewed:** `D:\Vault\Rustrict`, HEAD `4f301e4` (2026-11-27)
**Verdict:** Real, substantial codebase — not a fake repository. The security posture has improved since the first pass, but the central enforcement path now carries a regression that defeats its own scoping fix, the router-credential hardening breaks non-elevated runs, and several unauthenticated or hardcoded paths remain.

**Method:** source review of the limiter, persistence, platform, server and router-admin paths, plus `cargo test --all-targets`, `cargo audit`, and claim tracing from `README.md`/`docs/` into code. Packet interception, ARP poisoning, router mutations and the installer were **not executed** (they need Npcap, WinDivert, Administrator rights and lab hardware).

**Status:** `FIXED` = verified resolved since the first pass. `OPEN` = still present. `NEW` = found in this pass, including regressions introduced by the fixes.

## What the first pass got wrong, and what changed

The working tree changed during the review (commits dated 2026-11-27). These findings from the earlier version of this document no longer hold and have been removed or rewritten:

| Earlier finding | Current state |
| :--- | :--- |
| Enforcement reported success before the kernel filter existed | `limit()`/`block()` now call `ensure_started()`, which opens the driver, waits up to 225 ms for the handle and returns `Err` on failure. Residual: after the loop it returns `Ok` if the worker is merely alive, so a very slow open still reports success. |
| System-wide `"true"` filter | A target filter is built (`build_target_filter`). It is still ineffective in practice — see finding 1. |
| Rate limits below ~250 kbit/s became packet loss | `consume_or_wait` now queues up to 5 s and debits paced bits; the 100k/200k examples work. Residual: packets are dropped outright below ~2.5 kbit/s, and SYN/FIN/RST (and data-carrying SYNs) bypass pacing entirely. |
| DLL preloading from CWD via bare names | All loads go through `load_safe_system_or_app_dll`: full path, app directory then System32/Npcap, never CWD. Residual in finding 23 (no signature check). |
| ACL hardening always "succeeded" and granted `%USERNAME%` full control | `ensure_secure_dacl` now checks exit status and grants only `S-1-5-32-544` and `S-1-5-18`. The side effects are findings 8 and 10. |
| `block all` / `limit all` ran without confirmation | Confirmation is now required for multi-target and `all` selections in `block`, `limit` and `simulate`, with `-y` to bypass. |
| Flow tracking always reported direction `Outbound` | Direction is now derived from which endpoint is managed. The flow table is genuinely bidirectional. |

## 1. NEW — The target filter is `"true"` on first activation and never refreshed (Critical)

**Evidence**

- `limit()` and `block()` call `ensure_started()` **before** inserting the rule (`src/limiter/divert.rs`, both methods).
- `run_windivert_loop` builds the filter from the rule map at open time; with no rules yet, `build_target_filter` returns `"true"` (`src/limiter/divert.rs`).
- `ensure_started()` returns immediately when the worker is already running, and nothing reopens or updates the handle when a rule is added or removed.

**Impact**

In the normal path — first `block`/`limit` of a session — every forwarded packet on the machine is diverted into the user-space loop, exactly the blast radius the filter was written to remove. If the handle *was* opened while rules existed (for example after a worker restart), targets added later are not matched by the kernel filter at all, so `block` returns success and does nothing.

**Fix:** register the rule first and open with the new filter, or reopen the handle on every rule change; add a test that blocks A, then B, and asserts both appear in the filter expression.

## 2. OPEN — `--server-only` is unauthenticated, and `/api/status` skips auth (High)

**Evidence**

- `--server-only` builds `AppState { auth_token: None, .. }` (`src/main.rs`); `verify_bearer_auth` returns `Ok` when no token is configured (`src/server/routes.rs`).
- `/api/status` never calls the auth helper.
- `--server` falls back to `SystemTime::as_nanos()` formatted as hex, prints it, and compares with `==`.
- The WebSocket accepts `?token=` in the query string.

**Impact:** In standalone mode any local process can read inventory, router policies and diagnostics. The printed token is guessable enough to matter locally, and query-string tokens land in logs and history.

**Fix:** require a token in both modes from the OS CSPRNG, compare in constant time, accept only `Authorization`, authenticate `/api/status`.

## 3. NEW — Origin checks are string prefixes (High)

**Evidence**

- CORS predicate (`src/server/routes.rs`): `starts_with("http://127.0.0.1") || starts_with("http://localhost")`.
- WebSocket check (`src/server/ws.rs`): strips the scheme, then `starts_with("127.0.0.1") || starts_with("localhost")`; a missing `Origin` is accepted.
- `docs/KNOWN_GAPS.md` S1-1 claims "CORS restricted to loopback origins".

**Impact:** origins such as `http://localhost.attacker.example` or `http://127.0.0.1.attacker.example` are registrable domains an attacker can own, and they pass. Combined with finding 2, any page the operator visits can read `/api/hosts` and `/api/router/policies` and trigger `POST /api/router/snapshot` (a CORS-simple request with no body). The loopback bind does not help: the browser is the proxy.

**Fix:** parse the `Origin` as a URL, require the host to be exactly `127.0.0.1`, `localhost` or `[::1]` and the port to match, and reject missing `Origin` on state-changing requests.

## 4. OPEN — IPv6 bypasses shaping and blocking entirely (High)

**Evidence:** non-IPv4 packets are re-injected unchanged, with a comment stating IPv6 shaping is not implemented (`src/limiter/divert.rs`); ARP discovery cannot see IPv6-only hosts at all. `README.md` still claims "100% reliability on Wi-Fi and mobile OSes".

**Impact:** on any dual-stack LAN a "blocked" device keeps full IPv6 connectivity, and the inventory still says `Blocked`.

**Fix:** implement IPv6 rules, or fail closed with an explicit refusal when the target has a global IPv6 address.

## 5. OPEN — Legacy unsigned state is accepted and re-signed (High)

**Evidence:** `PersistentState::load()` tries the signed envelope, then falls back to parsing a plain `PersistentState` and immediately re-saves it in signed form (`src/state.rs`). The HMAC key is derived from `SystemTime::as_nanos()` XOR PID XOR a fixed pattern before DPAPI wrapping.

**Impact:** dropping a legacy-shaped `rustrict_state.json` into `%ProgramData%\Rustrict` injects blocks and scope with no key.

**Fix:** delete the fallback, or gate migration on an authenticated marker; generate the key with `getrandom`.

## 6. OPEN — Router lockout gate can never fire (High)

**Evidence:** `apply_policy` rejects a `NetworkWide` policy only when `!plan.management_plane_safe` (`src/gateway/admin/engine.rs:716`); every provider hardcodes `management_plane_safe: true` (`openwrt.rs:700`, `mikrotik.rs:979`, `unifi.rs:893`, `avm.rs:1311`, `mock.rs:286`). `validate_scope_safety` does nothing for `NetworkWide`.

**Impact:** a network-wide rule that matches the router's own management address is applied with no protection, and recovery can require a physical reset.

**Fix:** evaluate the generated rule set against management endpoints before applying, or require a reachability probe; never hardcode the flag.

## 7. OPEN — TLS audit cannot detect the matrix it advertises (High)

**Evidence:** the legacy probe is `craft_tls_client_hello(0x03, 0x01, "")`; SNI is added only when `minor >= 3`, so the legacy hello has none and is rejected by most vhosts/CDNs. Only one legacy handshake is sent, so a server supporting SSL 3.0 and TLS 1.0 negotiates 1.0 and SSL 3.0 is never reported; no `0x0300` hello is ever sent. The client random is the constant `[0x42; 32]`. The NULL-cipher branch is unreachable because no NULL suites are offered.

**Impact:** "no findings" is produced for hosts that still accept TLS 1.0/SSL 3.0; `KNOWN_GAPS` S2-14 claims SNI and full version coverage were added.

**Fix:** one probe per version and cipher family, SNI in every probe, random client random, distinguish alert from unsupported version.

## 8. NEW — Restrictive DACL on curl payloads breaks non-elevated router admin (High)

**Evidence**

- `AutoCleanFile::create` writes the request body to `%TEMP%` and then applies `ensure_secure_dacl` (`src/gateway/admin/curl_util.rs`), which strips inheritance and grants only Administrators and SYSTEM.
- `curl` is then invoked with `--data-binary @<that file>` in the same user context.
- `cargo test --all-targets` now fails: `test_auto_clean_file_lifecycle` panics at `curl_util.rs:358` with `Os { code: 5, kind: PermissionDenied, message: "Access is denied." }` reading back the file the test just created.
- CI runs on `windows-latest`, where the runner is elevated, so this can pass in CI and fail for a non-elevated operator (the same token lacks the Administrators ACE when the process is not elevated, and a filtered admin token has it deny-only).

**Impact:** router, UniFi, AVM and MikroTik operations can fail with permission errors on any non-elevated run, and the local test suite is red. The ACL hardening solved a real problem but was applied to files the process must read back.

**Fix:** grant the creating user read on that file (or use a per-user temp directory with an owner-only ACE), keep the hardening for state and keys, and add a test that runs the lifecycle without elevation.

## 9. OPEN — Host state is written non-atomically and key-write failures are ignored (Medium-High)

**Evidence:** `PersistentState::save()` uses a plain `fs::write`; the key write is `let _ = fs::write(...)`. `fs2` locking plus temp/`sync_all`/rename exists only in the router policy store (`src/gateway/admin/persistence.rs`).

**Impact:** a crash mid-write leaves truncated JSON that `load()` deletes; a failed key write silently produces a new key on the next start, invalidating every saved block.

**Fix:** reuse the policy-store writer for state and propagate key-write errors.

## 10. NEW — `--offline` cannot read state as a standard user (Medium)

**Evidence:** `get_state_file_path()` applies `ensure_secure_dacl` to `%ProgramData%\Rustrict`, granting only Administrators and SYSTEM. `PersistentState::load()` then fails `read_to_string` with access denied and silently returns an empty state. `main.rs` prints "run with `--offline` to inspect state and scopes without administrator privileges", and the README marks `--offline` as "Admin Required: No". If `ProgramData`, `APPDATA` and `USERPROFILE` are all unset, the state path falls back to `%TEMP%\rustrict_state.json`, contradicting the "zero CWD fallback" comment.

**Impact:** the documented non-admin inspection mode shows an empty blocklist and default scope, with no actionable error.

**Fix:** separate read from write (Users read on the directory), or give read-only mode its own path; reject the `%TEMP%` fallback.

## 11. NEW — DPAPI key rollover silently destroys the blocklist (Medium)

**Evidence:** when the key file exists but `dpapi_decrypt` fails, `get_or_create_hmac_key()` generates a new key and **overwrites** the key file; `load()` then fails HMAC, backs the state up and deletes it. DPAPI is user-scoped, so a different admin account, a rebuilt/roamed profile or a restored machine triggers this. Any process running as that admin can also decrypt the key and forge state, so the HMAC defends against file edits by other users, not against same-user code.

**Impact:** silent loss of every block on an account/machine change, presented as tamper detection.

**Fix:** never overwrite on decrypt failure — fail closed with an explicit message and a documented recovery path; store a key ID; document the user-bound trust boundary.

## 12. REVISED — Monitoring: meter never registered, DNS findings computed and discarded (Medium)

**Evidence**

- `BandwidthMeter::register_host` (`src/monitor/counter.rs`) has no caller, and `TrafficLimiter::meter()` has none either, so `record_packet` looks up an empty map. No per-host throughput exists anywhere.
- Flow direction is now correct (fixed).
- UDP/53 packets are parsed on every packet and fed to a freshly constructed `DnsAnomalyEngine`, whose result is discarded (`let _ = engine.evaluate_domain(...)`); no alert is published.

**Impact:** the README's per-host counters remain fictional, and the one live detector does per-packet work with no output.

**Fix:** register hosts, sample rates in `status`/`hosts`, and either publish the DNS result or delete the per-packet evaluation.

## 13. OPEN — `alerts test` fabricates a HIGH detection (Medium)

**Evidence:** it evaluates a hardcoded domain (`a9f8e7d6c5b4a3928170z1x2.tunnel.test.local`) and publishes `SystemAlert { severity: "high", title: "DNS Tunneling / High-Entropy Domain" }` to the event bus (`src/cli/prompt.rs:2981`), indistinguishable from a real alert to API/WS consumers.

**Impact:** a dashboard can show a DNS-tunneling alert no traffic produced, in a product whose ADR D1 says fabricated results were removed.

**Fix:** label it as a self-test event, or publish nothing.

## 14. OPEN — Curl config injection in the UniFi and AVM providers (Medium)

**Evidence:** `escape_curl_config_value` is used in exactly one place (a MikroTik path). UniFi interpolates `url`, `cookie` and `X-API-KEY` raw into the stdin config (`unifi.rs`), with only `"` replaced in the key. AVM interpolates `user = "user:pass"`, the control URL and the SOAPAction with only `"` escaped (`avm.rs`). A newline in a host, cookie, password or `Set-Cookie` value injects curl directives.

**Impact:** an administrative path that holds router credentials can be made to write files, change the target URL or add headers, with the operator's privileges. The config goes over stdin (good — not visible in the process list), but that does not stop directive injection.

**Fix:** escape every interpolated value, reject CR/LF/NUL, and validate the host before building the URL.

## 15. OPEN — ARP poisoning is loud, and restore races the worker (Medium)

**Evidence:** for ≤10 targets the worker sends 4–8 frames per target every 180 ms (≈5.5 Hz), commented as an "unbreakable, instantaneous lock" (`src/spoofer/engine.rs`). Poisoning also runs for targets that are merely rate-limited. `stop()` and `remove()` clear the target map and send restoration frames but do not join the worker thread, so an in-flight sweep can re-poison a just-restored device.

**Impact:** DAI/ARP-watch/IDS and switch port security flag this immediately; the final frames can leave victim and gateway caches poisoned after `free` reports success.

**Fix:** pace at ~1 Hz with jitter, join the worker before restoring, and verify with an ARP probe.

## 16. OPEN — ARP-guard pin can outlive a crash; its journal is never called (Medium)

**Evidence:** `netsh interface ipv4 add neighbors ... store=active` pins the **gateway** (`src/resilience/arp_guard.rs`). Removal happens only on the matching disable command. `record_neighbor_pin_journal` and `reconcile_startup_neighbor_pins` exist (`src/platform/windows.rs`) but **neither is called anywhere**; `main` reconciles forwarding only. Even if wired, `record_neighbor_pin_journal` writes `vec![record]`, so each pin overwrites the previous one.

**Impact:** a crash or router replacement leaves the host pinned to a stale gateway MAC until the entry is deleted or the machine reboots — the tool that would fix it may be the broken one.

**Fix:** call the journal from `apply_windows_neighbor_lock`, append rather than replace, reconcile at startup, and remove on panic/exit.

## 17. OPEN — "Blackhole" floods the VLAN instead of dropping at L2 (Medium)

**Evidence:** `BLACKHOLE_MAC = 02:bf:00:00:00:01` is used as the spoofed next hop (`src/spoofer/engine.rs`), with comments claiming the switch/AP silently drops it.

**Impact:** no bridge has that MAC, so frames are unknown unicast and are flooded to every port in the VLAN (or aired by the AP). The victim's traffic reaches every NIC on the segment, and unknown-unicast filtering is not the norm.

**Fix:** implement a real ACL-based drop, or document it as flooding and default to MITM.

## 18. OPEN — SMB audit is a single read (Medium)

**Evidence:** after the SMB2 negotiate, `audit_smb_posture` performs one `stream.read` and parses only if the response arrived in that one segment (`src/probes/smb_audit.rs`); the SMBv1 probe does the same. No retries, and "port closed", "filtered", "not SMB" and "partial read" are indistinguishable.

**Impact:** a host with signing disabled can be reported clean, and the report cannot say the probe was inconclusive.

**Fix:** loop until the NetBIOS length is satisfied or a timeout expires, retry once, and emit an explicit inconclusive finding.

## 19. NEW — Agent telemetry is unauthenticated and unbound (Medium-Low)

**Evidence:** `POST /api/agent/telemetry` only runs the bearer check that is skipped when no token is set, then publishes `AgentHeartbeat` with the caller-supplied `device_id`, `hostname`, CPU and memory to the same bus the dashboard consumes (`src/server/routes.rs`). There is no registration, nonce or per-device binding.

**Impact:** any local process — or a page exploiting finding 3 — can mint phantom nodes and fake load, and consumers cannot tell them from real agents.

**Fix:** issue per-agent credentials, bind `device_id` to them, and reject unknown devices.

## 20. OPEN — Dead modules and tests inflate the capability story (Medium)

**Evidence:** `monitor::tls_sni`, `resilience::tunnel`, `resilience::router_exemption`, `core::restoration`, `AdapterConnectivityMonitor`, `ArpSpoofDetector` and `RogueDhcpDetector` are defined but never used in a production path (`KNOWN_GAPS` S2-20 claims the adapter monitor is implemented). `attack-graph` builds a star from open-port presence. Tests cover dead code, so a green suite overstates exercised behaviour.

**Impact:** README architecture diagrams describe a sensor platform that is largely absent; the test count is not a quality signal for shipped paths.

**Fix:** wire or delete, and remove the corresponding claims and tests.

## 21. NEW — CLI parsing is ad-hoc; `--version` is hardcoded (Low)

**Evidence:** `--version` prints `rustrict (x86_64-pc-windows-msvc) [rolling release]` regardless of `CARGO_PKG_VERSION` or target (`src/main.rs`). `--help`/`--version` anywhere in argv short-circuit every other command. `nic` is recognized only as `args[1]`. `--blockmode` with an invalid value is silently ignored, `-s`/`-b` are accepted but undocumented, and an unparsable `--server` port silently becomes 3001.

**Impact:** `rustrict nic status --help` prints the global help; a v2.0.2 binary reports "rolling release"; a typo in `--blockmode` silently keeps the default.

**Fix:** use a real parser (clap) and print the crate version.

## 22. NEW — Markdown export allows report injection (Low)

**Evidence:** `export_markdown` escapes `|` and control characters in banners, titles and remediation, but writes `f.description` raw and never neutralizes HTML or backticks (`src/cli/export.rs`). Banner text comes from scanned hosts.

**Impact:** a malicious service banner can inject links, images or HTML into a report an operator opens in a Markdown viewer or browser.

**Fix:** escape HTML and backticks, and wrap untrusted fields in code spans.

## 23. NEW — Supply-chain gates are declared but not enforced (Low)

**Evidence:** `deny.toml` exists, but no CI job runs `cargo deny` (and it is not installed here). `cargo audit` reports no vulnerabilities and one *unsound* warning: `rustix 1.1.4`, RUSTSEC-2026-0486. `build.rs` copies `drivers/WinDivert64.*` into the target directory with no hash or signature check and silently ignores copy failures. The released binary is unsigned and the documented install pipes the `main` branch into `iex`.

**Impact:** advisory and license policy is documentation only, and a tampered file in `drivers/` is bundled without detection.

**Fix:** add `cargo deny check` and `cargo audit` to CI, pin hashes for bundled drivers, verify Authenticode before load, sign releases.

## 24. OPEN — Architectural ceiling (High, design)

- **One machine, one segment.** Enforcement ends when this PC sleeps, roams, changes adapter, crashes, or loses its drivers; ARP caches expire within minutes and the state file still says `Blocked`.
- **IPv4, single NIC.** No IPv6 discovery or enforcement, no VLANs, no multi-NIC, no routed subnets.
- **MITM bottleneck.** All managed traffic crosses one user-space loop; finding 1 can make unrelated forwarded traffic depend on it too.
- **Router administration duplicates LuCI/WinBox/UniFi/FRITZ!Box** with emulator-only validation and a lockout gate that cannot fire (finding 6).
- **Drop-based shaping** is inferior to router QoS and is inaccurate below a few kbit/s.
- **Legal exposure.** ARP poisoning, traffic dropping, TLS/SMB scanning and router credential handling are unlawful outside an authorized lab in most jurisdictions; the licence forbids commercial use and redistribution.
- **Net assessment:** a capable lab/CTF toolkit and a solid Rust/Win32 reference — not a dependable network-management product. Most of the "platform" surface (monitoring, sensors, alerts, adapter health, hardware integrations) is unwired or dead.

## Claim vs. reality

| Claim | Reality |
| :--- | :--- |
| "350 automated tests across 29 test binaries" (and "30" elsewhere) | The suite no longer passes: `test_auto_clean_file_lifecycle` fails with access denied (finding 8). Earlier count was 397 tests across 47 files, not 350/29. |
| "Rust 1.75+" (`README`, `INSTALL.md`) | `rust-version = "1.88.0"`; CI's MSRV job is 1.88.0. |
| "100% reliability on Wi-Fi and mobile OSes" | IPv4 only; IPv6 is explicitly passed through. |
| "Atomic write replacement, cross-process file locking" | True for the router policy store only; host state is a plain `fs::write`. |
| "CORS restricted to loopback origins" (`KNOWN_GAPS` S1-1) | Prefix match; `http://localhost.attacker.example` is accepted. |
| "Mandatory bearer token authentication on all HTTP endpoints" (ADR D2) | `--server-only` has no token; `/api/status` is unauthenticated. |
| "Added SNI … to ClientHello" (`KNOWN_GAPS` S2-14) | The legacy TLS 1.0 probe is sent without SNI and SSL 3.0 is never probed. |
| "BandwidthMeter: per-host atomic counters" | `register_host` is never called; no consumer of the meter exists. |
| "Alerts sourced strictly from real findings" | `alerts test` publishes a fabricated HIGH DNS-tunneling alert; the live DNS result is discarded. |
| "Detects SSL 3.0 / TLS 1.0 / 1.1 and weak ciphers" | One SNI-less legacy hello; only the best negotiated version is visible. |
| "SARIF compatible with GitHub Code Scanning" | Results carry only `logicalLocations`, no `physicalLocation`. |
| "AdapterConnectivityMonitor implemented" (`KNOWN_GAPS` S2-20) | Type exists; never instantiated. |
| "`--offline` … without administrator privileges" (`main.rs`, README) | The state directory DACL excludes Users, so it reads an empty state. |
| "`-v, --version` prints version information" (README) | Hardcoded "rolling release"; crate version and target are not used. |
| Hardware compatibility matrix | Every row says "Emulator Validated / Production hardware pending"; the emulator ships in the repo. |
| DPAPI credential protection | Module has no production caller. |
| "2026-11-27 independent code review" (`KNOWN_GAPS`) | Every commit, including remediation, is by the same author; `TEST_EVIDENCE` lists "rustc 1.97.1-nightly / current stable". |

## Scope and limitations

Not executed: WinDivert interception and injection, Npcap capture, ARP poisoning and restoration, router/UniFi/AVM operations, SSH execution, the installer, and the signed driver on a live adapter. Findings are from source reading plus the checks listed above. `cargo test --all-targets` currently fails at the library target, so the integration suites after it did not run in this pass.
