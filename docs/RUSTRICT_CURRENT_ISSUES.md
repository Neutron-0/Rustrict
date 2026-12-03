# Rustrict — Current Issues Register (Fifth Pass, Deep Audit)

**Subject:** `Neutron-0/Rustrict` v2.0.2 — Windows ARP/MITM traffic-control and LAN assessment tool
**Tree audited:** `D:\Vault\Rustrict`, HEAD `96df444` (working tree clean, 2026-11-30)
**Scope of this pass:** the modules earlier passes only skimmed — `spoofer/`, `resolver/`, `wireless/`, `monitor/`, `defense/`, `probes/`, `server/`, plus the router admin transports (`ssh.rs`, `curl_util.rs`, `credentials.rs`) and the `--server`/CLI wiring.
**Status legend:** `OPEN` = defect present in this tree. `PARTIAL` = the fix exists but is unreachable or incomplete. `DOC` = documentation/reality mismatch. `INFO` = advisory, no action strictly required.

---

## 0. Verification log (run on this machine at HEAD `96df444`)

| Check | Result |
| :--- | :--- |
| `cargo test --all-targets` | **50 test-result targets, 403 tests, 0 failed**, exit 0 |
| `cargo clippy --all-targets -- -D warnings` | clean, exit 0 |
| `cargo fmt --check` | clean, exit 0 |
| `cargo audit` | 0 vulnerabilities; **1 allowed warning** `rustix 1.1.4` RUSTSEC-2026-0486 (unsound, non-Windows xattr path) |
| `cargo run --quiet -- --version` | `rustrict 2.0.2 (x86_64-windows)` |
| Test files | 48 `tests/*.rs`; runner emits 50 test-result targets |
| Commits reviewed | `96df444`, `97665ef`, `68c50b5` on top of the earlier remediation set |

**Not executable on this host:** WinDivert kernel interception and filter behaviour, Npcap raw-frame injection, ARP poisoning and restoration against real peers, live 802.11 capture, router mutations against real UniFi/AVM/MikroTik/OpenWrt hardware, the installer and driver signing. Anything below that depends on those paths is a source-level conclusion and is labelled as such.

---

## 1. Issue index

| # | Severity | Area | Issue | Status |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **High** | Spoofer teardown | `restore_all` sends a final "probe" that re-poisons the victim (gateway IP → our MAC) | OPEN |
| 2 | **High** | Limiter startup | `ensure_started` can return `Ok` with no kernel handle (false success) | OPEN |
| 3 | **High** | Limiter lifecycle | `reload_filter`/`stop` close a WinDivert handle while another thread is blocked in `recv` | OPEN |
| 4 | **High** | Router lockout | `management_plane_safe` is the literal `true` in every provider; the lockout guard is dead code | OPEN |
| 5 | **High** | Credential storage | DPAPI credential store has no caller anywhere in `src/` — credentials are never persisted | PARTIAL |
| 6 | Medium | Limiter filter | `CString` failure on the filter falls back to the match-all expression `"true"` | OPEN |
| 7 | Medium | Metrics | `BandwidthMeter::record_packet` permanently registers every unmanaged IP it sees | OPEN |
| 8 | Medium | Metrics | `sample_rates` resets one global sample clock, so concurrent readers see near-zero rates | OPEN |
| 9 | Medium | Passive resolver | Identity table is unbounded and fed by unauthenticated DHCP/ARP; pcap header read is offset-fragile | OPEN |
| 10 | Medium | ARP detector | Alerts on every MAC change (no opcode check, no dedupe, no expiry) → false positives and alert storms | OPEN |
| 11 | Medium | 802.11 parser | WPA message 4 is classified as message 2; EAPOL/PMKID detection is substring-based | OPEN |
| 12 | Medium | Port scanner | HTTP banner grab returns only the status line, so `Server:` headers are never detected | OPEN |
| 13 | Medium | Raw L2 | Npcap adapter fallback matches substrings both ways and can bind the wrong NIC | OPEN |
| 14 | Medium | HTTP server | Origin validator rejects IPv6 loopback; `Bearer` scheme is case-sensitive | OPEN |
| 15 | Medium | HTTP server | Auth is fully disabled when `auth_token` is `None`; POST routes have no Origin/CSRF check | OPEN |
| 16 | Low | Agent API | `device_id` is unbound and unrate-limited under a single shared token | PARTIAL |
| 17 | Low | SSH transport | Pinned known-hosts temp file is predictable and not DACL-hardened; PATH fallback for `ssh.exe` | OPEN |
| 18 | Low | ARP guard | `is_cache_healthy` reports healthy when the gateway entry is absent (unknown ≠ healthy) | OPEN |
| 19 | Low | Spoofer input | `ArpSpoofer::add` never consults `ScopeManager` exclusions | OPEN |
| 20 | Low | Wireless surface | Offensive 802.11 frame builders remain public and compiled despite ADR D3 | OPEN |
| 21 | Low | Test code | `MockSshExecutor` (test mock) ships in the production binary | OPEN |
| 22 | Low | Metrics | Policy/limit drops are not counted anywhere; only pacing-queue overflow is | OPEN |
| 23 | DOC | README | Claims "31 test binaries"; the tree has 48 test files / 50 test targets / 403 tests | DOC |
| 24 | DOC | KNOWN_GAPS | S1-19 says the lockout check exists, not that its condition is a constant `true` | DOC |
| 25 | INFO | Dependencies | `rustix 1.1.4` unsound-warning is allowed rather than resolved | INFO |

Verified-and-closed in this tree (do not re-report): empty-target WinDivert filter now compiles to `"false"` (`divert.rs:53-55`, `291`), AVM `fetch_description` escapes through `escape_curl_config_value`, live DNS alerts are produced (`divert.rs:379-386`) and shown by `alerts` (`prompt.rs:2973-2987`), ARP alerts are produced (`passive.rs:184`) and shown (`prompt.rs:3010`), version output is real, `--tunnel-relay` is gone from help, and unknown flags exit 2.

---

## 2. Enforcement and cleanup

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

`craft_directed_arp_request(dst, src, sender_ip, sender_mac, target_ip)` (`raw_l2.rs:361-390`) writes `sender_ip`/`sender_mac` into the ARP body. The probe therefore announces **"gateway IP is at my MAC"** — the exact poison the restore frames just removed — as the last frame of the teardown.

**Impact:** After `unblock`, `remove`, `stop`, or process exit, the victim's neighbor cache is re-armed to route the gateway through this host. If forwarding has already been cleaned up (panic hook, exit guard) the victim loses gateway connectivity until its cache expires. Removing a block can therefore leave the target *more* broken than blocking it did.

**Fix:** send the probe with `sender_mac = self.gateway_mac` (a genuine gratuitous request from the gateway), or with `sender_ip = 0.0.0.0` (ARP probe, RFC 5227), or delete the probe loop. Add a unit test asserting the last frame's ARP sender MAC equals the gateway MAC.

---

### 2. `ensure_started` can report success with no kernel handle — High, OPEN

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

The worker sets `running = true` before it even attempts `WinDivertOpen` (`start_worker`), so the 225 ms timeout expiring while the driver is slow (first load, antivirus, driver signing check) returns `Ok(())` with `active_handle == None`. `limit`/`block`/`set_fault` then commit their rules and tell the operator enforcement is active.

**Impact:** Silent no-op enforcement for slow driver initialization; rules sit in the maps while every packet passes.

**Fix:** require `active_handle.is_some()` at the end of the wait, and treat timeout as `Err`; roll back the rule exactly as the existing failure path does.

---

### 3. Handle is closed while another thread is blocked in `WinDivertRecv` — High, OPEN

**Evidence:** `src/limiter/divert.rs:146-155` (`reload_filter`) and `281-292` (`stop`)

`reload_filter` takes the handle out of `active_handle` and calls `close_fn(h.0)` immediately; the worker thread is concurrently inside `recv_fn(handle, ...)` on that same handle (`divert.rs:583-590`). `stop` does the same. WinDivert's supported interruption is `WinDivertShutdown(handle, WINDIVERT_SHUTDOWN_BOTH)`, after which the blocked `WinDivertRecv` returns and the handle can be closed safely. The code also never imports `WinDivertShutdown`.

**Impact:** Undefined behaviour window at every rule change and every shutdown: use of a closed handle inside the driver call. In practice this ranges from a dropped/duplicated packet to an access violation at exactly the moment blocking or cleanup matters. It also means the "rollback" in `limit`/`block` can run while the loop is still touching the filter state.

**Fix:** add `WinDivertShutdownFn` to the dynamically resolved function set; signal shutdown, join or wait for the worker's recv to return, then close. Only close from one owner.

---

### 4. `management_plane_safe` is still a constant — High, OPEN (guard is INERT)

**Evidence:** guard at `src/gateway/admin/engine.rs:716`; every provider returns the literal:

- `unifi.rs:910` → `management_plane_safe: true`
- `avm.rs:1330` → `true`
- `mikrotik.rs:979` → `true`
- `openwrt.rs:705` → `true`
- `mock.rs:73` → `AtomicBool::new(true)`

No provider derives the flag from discovered management interfaces, VLANs, the firewall base chain, or the controller's own address.

**Impact:** Network-wide policies are accepted unconditionally. The `LockoutPrevented` branch is unreachable, and `docs/KNOWN_GAPS.md` S1-19 describes a protection that is a compile-time constant. `registry.validate_scope_safety` does separately exclude gateway/controller IPs, which limits the blast radius, but the specific advertised guard does not exist.

**Fix:** compute the flag per plan from live provider state, or set it `false` where it cannot be proven and reject network-wide scope there. Add a test that flips it to `false` and asserts `LockoutPrevented`.

---

### 5. DPAPI router credential store is dead code — High (honesty), PARTIAL

**Evidence:** `src/gateway/admin/credentials.rs:320` (`save_protected_credentials`), `348` (`load_protected_credentials`). `grep -rn "save_protected_credentials|load_protected_credentials" src/` returns only the definitions and the re-export in `gateway/admin/mod.rs:27-28`. There is no call site in the connect flow, the REPL, or any provider.

**Impact:** Router credentials remain in process memory for the session and are never written through the DPAPI path. Any document claiming "credentials are protected at rest" is describing infrastructure that the product never invokes. The store itself is implemented and tested (`tests/test_router_credentials.rs`), so the defect is purely the missing wiring.

**Fix:** call `save_protected_credentials(router_credentials_path(provider, host), &creds)` in `router connect`, and load it on startup when no password is supplied. Add an integration test that saves, drops the in-memory credentials, reloads, and connects.

---

### 6. Match-all fallback if the filter string cannot be converted — Medium, OPEN

**Evidence:** `src/limiter/divert.rs:563`

```rust
let filter = CString::new(filter_str.as_str())
    .unwrap_or_else(|_| CString::new("true").unwrap());
```

`filter_str` is built from `Ipv4Addr` formatting today, so a NUL cannot appear — but the fallback for the one failure mode is "capture the entire host's traffic". That is the exact failure the empty-target fix was made to prevent, reintroduced as an error path.

**Fix:** fall back to `"false"` and abort the loop with an error; a filter you cannot express must never become a wider filter.

---

## 3. Monitoring, sensors and parsing

### 7. Bandwidth meter grows without bound on unmanaged traffic — Medium, OPEN

**Evidence:** `src/monitor/counter.rs:48-73`. The fast path only updates when **both** `src_ip` and `dst_ip` are already registered; otherwise execution falls through to `self.stats.write()` and creates entries for *both* addresses.

**Impact:** Every diverted packet involving an unregistered address permanently inserts that address into `stats`. Sources of unregistered addresses include internet hosts replying to a managed target, scans, and — because the DNS/ARP observers reuse the meter — arbitrary LAN traffic. `unregister_host` is only called for managed hosts, so the map only grows for the process lifetime. On a busy link this is a slow memory leak plus an ever-longer `sample_rates`/UI list.

**Fix:** only record when at least one endpoint is a registered managed host; otherwise return. Add idle expiry (LRU or last-seen watermark).

---

### 8. `sample_rates` resets a single global clock — Medium, OPEN

**Evidence:** `src/monitor/counter.rs:76-86`: `last_sample.write()` is swapped for every caller, then `elapsed` is measured from that shared timestamp.

**Impact:** With two consumers in the same second (REPL `status` line and a dashboard/poll), the second caller measures a few milliseconds of traffic and reports near-zero rates, while the first reports an inflated rate. Rate readings are non-deterministic under concurrent reads.

**Fix:** compute per-host deltas with per-host `last_sampled` values (or an atomic "last sample generation" that only the owner resets).

---

### 9. Passive identity table: unbounded, unauthenticated, offset-fragile — Medium, OPEN

**Evidence:** `src/resolver/passive.rs:172-205`, ingest at `176`.

- `entries` is a plain `HashMap` with no capacity, no expiry, and no validation: any observed DHCP packet (including a rogue server's OFFER/ACK with an arbitrary Option 12) or ARP sender inserts a mapping. A malicious host can inflate the map or spoof device names shown in the host table.
- `let caplen = unsafe { *(header_ptr.offset(8) as *const u32) }` assumes the pcap `timeval` is two 32-bit fields. That holds for Npcap's Windows ABI today; on any build where `time_t` is 64-bit the read silently takes padding and `from_raw_parts` gets a wrong length — an out-of-bounds read risk in an `unsafe` block.
- `arp_alerts` grows to 100 and stays there; it is never cleared after being read, so the same alert is reprinted by every `alerts` invocation for the rest of the session.

**Fix:** cap and TTL the identity map; parse `pcap_pkthdr` through a `#[repr(C)]` struct rather than a hard-coded offset; drain or timestamp-and-acknowledge alerts when they are displayed.

---

### 10. ARP spoof detector: any change is an alert, flapping re-triggers — Medium, OPEN

**Evidence:** `src/defense/arp_detector.rs:41-70`; ingest from `parse_arp_packet` at `passive.rs:293`.

- The detector keys only on IP and alerts on *any* new MAC. Legitimate changes (DHCP reassignment, VM MAC change, Wi-Fi/Ethernet roaming, HA failover) are reported as poisoning.
- It then overwrites the binding with the observed MAC, so an attacker alternating two MACs produces an alert on every frame and evicts real history from the 100-entry buffer.
- `parse_arp_packet` never checks the ARP opcode, so a *request* also seeds/overwrites a binding. ARP requests carry sender mappings and are trivially forged; an attacker can poison the detector's baseline with a single request per IP.
- No timestamps, no dedupe, no gateway/known-good allowlist.

**Impact:** Alert fatigue and a detector that is trivially steered. The operator either ignores ARP alerts or drowns in them during normal DHCP churn.

**Fix:** compare against a confirmed baseline (gateway MAC from discovery), require a repeat within a window before alerting, include opcode and timestamp, dedupe by (ip, mac) pair, and never let a request overwrite a reply-derived baseline.

---

### 11. 802.11 handshake parser misclassifies message 4 and over-matches EAPOL — Medium, OPEN

**Evidence:** `src/wireless/handshake.rs:13-15`, `45-52`.

- Message 4 has `pairwise=1, ack=0, mic=1, install=0`. The message-2 branch (`is_pairwise && !is_ack && is_mic && !is_install`, line 47) matches first, so **msg4 is reported as msg2** and the msg4 branch at line 51 is unreachable for a compliant frame. The secure bit (`key_info & (1<<9)`) would disambiguate and is not read.
- `is_eapol_frame` returns true if the bytes `88 8e` appear *anywhere* in the payload — ordinary data containing that pair is counted as EAPOL.
- The PMKID search scans the whole EAPOL body for `00 0f ac 04` rather than parsing the key-data KDE list, so a PMKID can be reported from non-KDE bytes and genuine PMKIDs behind other KDEs can be missed.
- Offsets are used without checking the EAPOL version/descriptor type.

**Impact:** Passive WPA telemetry (used for handshake/PMKID capture reporting) is wrong in the common case; false PMKID events are security-relevant noise.

**Fix:** add the secure-bit test for msg4, parse the key-data KDE sequence properly, require an LLC/SNAP or radiotap-anchored EtherType rather than a substring scan, and add fixture tests for all four messages.

---

### 12. HTTP banner grab can never see `Server:` — Medium, OPEN

**Evidence:** `src/probes/ports.rs:179-185`. `read_banner_loop` returns `text.lines().find(|l| !l.trim().is_empty())` — a single line (the status line). The caller then iterates `resp.lines()` looking for a line beginning `server:`.

**Impact:** For HTTP on 80/8080/8000/5000 the banner is always `None`; the status line is discarded and the `Server` header on line 2+ is never examined. The audit reports "open, unknown service" for every web port.

**Fix:** return the header block (bounded, say 2 KiB) and search that, or fetch the header set with a small parser.

---

### 13. Npcap adapter fallback can bind the wrong interface — Medium, OPEN

**Evidence:** `src/spoofer/raw_l2.rs:180-200`

```rust
if !clean_iface.is_empty() && (dev_s.contains(&clean_iface) || clean_iface.contains(dev_s)) { ... }
if !matches && !desc_ptr.is_null() && (desc_s.contains(&clean_iface) || clean_iface.contains(&desc_s)) { ... }
```

Bidirectional substring matching means `-i "Ethernet"` can match `\Device\NPF_{...}` for "Ethernet 2" or "vEthernet (Default Switch)" depending on enumeration order. The exact-address attempt runs first, but it is built by blindly prefixing `\Device\NPF_` to the alias, which essentially never matches, so the substring path is the one that actually executes.

**Impact:** ARP injection and deauth traffic can be emitted on a different adapter than the one the gateway and targets were discovered on: the block silently fails, or frames are injected onto a hypervisor/VPN interface.

**Fix:** resolve the CLI interface name through the platform NIC table to its exact `\Device\NPF_{GUID}` (already available in `monitor/nic.rs`), and make the enumeration path require exact alias/description equality, otherwise return an error listing candidates.

---

## 4. HTTP server and agent API

### 14. Origin validation breaks IPv6 loopback; Bearer scheme is case-sensitive — Medium, OPEN

**Evidence:** `src/server/routes.rs:35-50`

```rust
let host = without_scheme.split(':').next().unwrap_or("")...
host == "127.0.0.1" || host == "localhost" || host == "[::1]"
```

Splitting on `:` truncates a bracketed IPv6 literal: `http://[::1]:3001` yields `"["`, and `http://[::1]` also yields `"["`. The `"[::1]"` comparison can never be true, so a browser talking to the server over IPv6 loopback is rejected with 403 (dashboard/WebSocket dead on `::1`), even though the code and docs say it is accepted.

`routes.rs:96` and `ws.rs:38` require the exact prefix `"Bearer "`; RFC 6750 defines the scheme as case-insensitive, so `bearer <token>` clients get 401.

The same bracketed-IPv6 parse bug exists in `curl_util.rs:104-112` (`validate_endpoint_security`), which splits `http://` URLs on `:`, so the documented `http://[::1]` localhost exception never matches.

**Fix:** parse with a URL parser (or split the authority at the last `:` only when the host is not bracketed), compare case-insensitively; check the scheme with `eq_ignore_ascii_case`.

---

### 15. Auth is optional at the type level, and POST routes have no Origin check — Medium, OPEN

**Evidence:** `src/server/routes.rs:89-104` — `verify_bearer_auth` returns `Ok(())` whenever `state.auth_token` is `None`. `create_app` (`217-247`) applies CORS but no Origin predicate to the handlers; `post_router_snapshot` (`214`) has no body, so a cross-origin `text/plain` form POST is a "simple request" that reaches the handler without preflight.

**Impact:** Both `main.rs` server paths set a random token, so the shipped binary is authenticated. But `AppState` is public, the unauthenticated mode is one struct literal away, and any future mutating route is CSRF-reachable from a local web page. CORS prevents *reading* responses, not *sending* requests.

**Fix:** make `auth_token` non-optional (or reject construction with `None` unless an explicit `--insecure-no-auth` flag was passed), and add `is_valid_local_origin` enforcement plus `Content-Type: application/json` to every mutating route.

---

### 16. Agent telemetry identity is unbound — Low, PARTIAL

**Evidence:** `src/server/routes.rs:143-160`. `device_id` is any string ≤64 chars under the single shared bearer; no per-device credential, no server-side binding, no rate limit.

**Impact:** Any holder of the shared token can impersonate or overwrite another agent's heartbeat, and an agent can flood the event bus with 64 KiB bodies (the body limit) at line rate.

**Fix:** issue per-device tokens at enrollment and bind `device_id` to the presented credential; add a simple per-device rate limit.

---

## 5. Router admin transports

### 17. SSH pinned-host-key temp file is predictable and unhardened — Low, OPEN

**Evidence:** `src/gateway/admin/ssh.rs:203-216`: `temp_dir().join(format!("rustrict_kh_{}_{}.tmp", host, port))`, written with `fs::write` (default ACLs, no `ensure_secure_dacl`), removed only on the success and timeout paths — a crash or `taskkill` leaves it behind. `find_ssh_client` (`44-80`) falls back to scanning `PATH` for `ssh.exe` when the System32 copy is missing.

**Impact:** Not a credential leak (a host key is public), but it is a predictable file in a shared temp directory: another local user can pre-create it or read/alter the pin used for `StrictHostKeyChecking=yes`, and a planted `ssh.exe` earlier in PATH would be executed by an Administrator-level tool.

**Fix:** use a random suffix, `create_new`, apply `ensure_secure_dacl`, delete in a guard's `Drop`; remove the PATH fallback and fail with instructions instead.

### 18. `is_cache_healthy` treats "unknown" as healthy — Low, OPEN

**Evidence:** `src/resilience/arp_guard.rs:41-49` returns `true` when the gateway IP is absent from the sampled cache.

**Impact:** A missing neighbor entry (flushed, expired, interface just came up) is reported as a healthy pin, so the self-heal path does not re-apply the lock and the operator is told the guard is fine.

**Fix:** return a three-state result (`Healthy`, `Poisoned`, `Unknown`) and re-pin on `Unknown`.

### 19. `ArpSpoofer::add` bypasses scope exclusions — Low, OPEN

**Evidence:** `src/spoofer/engine.rs:145-171` rejects the gateway IP/MAC and non-unicast values but never consults `ScopeManager::excluded_ips`/`excluded_macs`.

**Impact:** The CLI admission path validates scope, so this is defence-in-depth only; any future caller (dashboard, restored state, scripted API) can add an excluded host — e.g. the controller or the admin workstation — to the poison set.

**Fix:** pass the `ScopeManager` (or the validated `Host`) into `add` and reject excluded addresses there.

### 20. Offensive 802.11 builders still ship — Low, OPEN

**Evidence:** `src/wireless/mod.rs` re-exports `craft_deauth_frame` / `craft_bidirectional_deauth` unconditionally, and the module docs state that active offensive transmission is "deprecated and completely decoupled".

**Impact:** No injection sink was found (`grep` for deauth outside `src/wireless` is empty), so there is no live exploit path. But the claim "completely decoupled" is stronger than the code: the builders are public library API in the shipped binary, with no `#[cfg]` gate.

**Fix:** gate them behind a `wireless-lab` feature used only by tests, or delete them and keep the parser.

### 21. Test mock ships in production — Low, OPEN

**Evidence:** `src/gateway/admin/ssh.rs:349-700+`: `MockSshExecutor` is not behind `#[cfg(test)]`; it includes `simulate_reboot_cycle` and a command interpreter.

**Impact:** ~500 lines of simulation code in the release binary and in the public API surface. It also means "tested with the mock" and "tested with the real transport" share a compilation unit, which makes accidental production use easy.

**Fix:** move it to `tests/` or `#[cfg(any(test, feature = "test-mocks"))]`.

### 22. Policy drops are invisible in metrics — Low, OPEN

**Evidence:** `src/limiter/divert.rs:724` (`if drop_packet { continue; }`) drops silently; only `QUEUE_DROP_COUNT` (pacing queue overflow, `760-767`) is exported via `queue_drop_count()`.

**Impact:** An operator shaping a link cannot tell policy drops (intended) from queue drops (buffer pressure), and the dashboard shows zero drops for a fully blocked host.

**Fix:** add `POLICY_DROP_COUNT` split by block-vs-rate, export alongside the queue counter.

---

## 6. Documentation and test gaps

### 23. README test-count claim is stale — DOC

**Evidence:** `README.md:1027` says "400+ automated tests across **31 test binaries**". This tree has 48 `tests/*.rs` files, the runner emits **50** test-result targets, and the total is **403** tests. The "400+" figure is right; "31 binaries" is not.

**Fix:** say "50 test targets (48 integration suites plus unit/bench targets)" or drop the binary count.

### 24. KNOWN_GAPS S1-19 overstates the lockout guard — DOC

**Evidence:** `docs/KNOWN_GAPS.md` S1-19 marks the item "Partial" and says "Central policy engine checks `management_plane_safe` for network-wide scope". True, but the register omits that every provider hardcodes the flag to `true`, so the check cannot fail. Finding 4 above is the code defect; this is the documentation half.

**Fix:** state explicitly that the flag is currently always `true` and the guard is unreachable until providers compute it.

### 25. `cargo audit` warning is allowed, not resolved — INFO

**Evidence:** `cargo audit` reports `rustix 1.1.4` RUSTSEC-2026-0486 as an allowed warning. The affected code is the non-Windows `xattr` path, which this Windows-only product does not call.

**Fix:** either pin a fixed `rustix` when available or record the rationale next to the existing allow entry so the exception is not silently inherited.

### Test-suite gaps that let the above survive

None of the following is asserted anywhere in the 403 tests, which is why the defects above are still present:

- `restore_all`'s final frame (ARP sender MAC must equal the gateway MAC) — Finding 1.
- `ensure_started` returning `Err` when the handle never appears — Finding 2.
- Filter fallback producing `"false"`, never `"true"` — Finding 6.
- `record_packet` not creating entries for unmanaged addresses — Finding 7.
- `is_valid_local_origin("http://[::1]:3001")` — Finding 14.
- `save_protected_credentials` being reachable from `router connect` — Finding 5.
- `management_plane_safe: false` producing `LockoutPrevented` — Finding 4.
- Any fixture for WPA messages 3/4 — Finding 11.

There is also no WinDivert `WinDivertOpen`/`WinDivertShutdown` seam analogous to the existing `WinDivertClose` injection (`divert.rs:33-38`), so filter-open and shutdown behaviour cannot be tested in CI without the driver.

---

## 7. Suggested order of work

1. **Finding 1** — stop re-poisoning on teardown. Highest user-visible harm (leftover blocks) and a two-line change.
2. **Finding 3** — add `WinDivertShutdown`, stop closing handles under a blocked `recv`. This is the one item here that can crash or corrupt.
3. **Finding 5** — wire the DPAPI store into `router connect`, or delete the claim that credentials are protected at rest.
4. **Finding 2** — make `ensure_started` fail when the handle is absent.
5. **Finding 4** — derive or disable `management_plane_safe`; add the guard-fires test.
6. **Findings 7-13** — bounded meters, TTL'd identity table, opcode-aware ARP detector, correct WPA/EAPOL parsing, HTTP header banner, exact adapter resolution.
7. **Findings 14-15** — URL-parse origins (fixes both the `[::1]` bug and the curl-exception bug), case-insensitive scheme, non-optional token.
8. **Findings 17-22** — transport and surface hardening.
9. **Findings 23-25** — documentation alignment and the advisory allow-list note.

---

## 8. Scope and limitations

- **Executed:** the four commands in section 0, plus `git log`/`git diff --stat`, `grep`/`wc` counts, and full source reads of `spoofer/engine.rs`, `spoofer/raw_l2.rs`, `resolver/passive.rs`, `defense/arp_detector.rs`, `defense/dns_heuristics.rs`, `wireless/{mod,deauth,handshake}.rs`, `monitor/counter.rs`, `monitor/nic.rs` (command runner), `probes/{ports,smb_audit}.rs`, `server/{mod,routes,ws}.rs`, `gateway/admin/{engine,credentials,curl_util,ssh,views}.rs`, `resilience/arp_guard.rs`, `core/{scope,restoration}.rs`, `limiter/divert.rs` and `main.rs` (server/token paths).
- **Not executed:** anything requiring the WinDivert driver, Npcap, a second host, real 802.11 hardware, or router credentials. Findings 1-4, 9 and 13 in particular are source-level conclusions and deserve a lab confirmation.
- **No production impact:** no network state, router configuration, credentials or persistent data were touched. This pass added one documentation file; no source code was modified.
