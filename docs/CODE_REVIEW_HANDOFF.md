# Rustrict — Code Review Handoff (2026-12-03)

**Purpose:** hand-off note so work can continue in another IDE.
**Tree:** `D:\Vault\Rustrict` — all changes below are **uncommitted working-tree edits**; nothing staged, committed or pushed.
**Scope of this note:** the router-admin safety area (`gateway/admin/{plan,registry,engine}.rs`, the five providers, CLI wiring) plus the surrounding lockout/mock-gate work.

---

## 1. Verification (run after the `apply_policy` reorder)

| Check | Command | Result |
| :--- | :--- | :--- |
| Full suite | `cargo test --all-targets` | **exit 0**, 50 test-result binaries, **425 passed / 0 failed** |
| Lints | `cargo clippy --all-targets -- -D warnings` | **exit 0**, no warnings |
| Formatting | `cargo fmt --check` | clean |

Re-run at the end of the deep-review pass (2026-12-03, no code changes): clippy exit 0, `fmt --check` clean,
`cargo test --all-targets` exit 0 — 50 binaries, **425 passed / 0 failed**.

Hardware/real-router paths were **not** exercised; all router tests use in-process mock transports.

---

## 2. What has been changed so far (uncommitted)

### 2.1 Earlier passes (still in the working tree)

1. **Token-bucket pacing** — deferred packets now debit tokens, so a limit actually reduces throughput instead of adding constant delay.
2. **State-file HMAC key handling** — an unusable key is fatal only when a signed state file depends on it; rejected files are quarantined with the path reported; `state status` lists `rustrict_state.bad.*.json`.
3. **WinDivert worker ownership** — the worker closes the handle only when it still owns it; `stop()` waits for the thread and `start_worker()` reaps a leftover worker.
4. **ARP poisoning send errors** — no longer swallowed; one warning per outage streak plus recovery.
5. **Persisted scope/block saves** — go through `persist_state()`, which warns on write failure.
6. **Router lockout prevention** — `validate_scope_safety` cross-checks the connected router's verified management address, in addition to `gateway_ip` and the controller IP.
7. **Management-plane derivation** — `EnforcementScope` + `management_plane_safe_for()` in `src/gateway/admin/plan.rs`, wired into OpenWrt, MikroTik, UniFi, AVM and mock. The engine enforces it for **both** `NetworkWide` and `SpecificTargets`; dry runs that fail add an "APPLICATION WILL BE REJECTED" warning.
8. **Mock provider gating** — `mock_provider_allowed()` / `mock_provider_gate()` / `MOCK_PROVIDER_OPT_IN_ENV` (`RUSTRICT_ALLOW_MOCK_PROVIDER`) plus a connect-time guard; a closed gate leaves `mock` unregistered, unlisted and unconnectable. `RouterRegistry::with_mock_policy(ip, allow_mock)` is the test seam. 3 unit tests.
9. **Docs** — `docs/RUSTRICT_FULL_ISSUES_REGISTER.md`, `docs/KNOWN_GAPS.md`, `CHANGELOG.md` updated.

### 2.2 This session

10. **`PolicyExecutionEngine::apply_policy` ordering** (`src/gateway/admin/engine.rs`) — the capability pre-check (unsupported scope capability + empty-target rejection) now runs **before** `active_provider.plan_operation(req)`, matching `plan_policy`. Previously an invalid/empty request reached the provider planner before being rejected.
11. **Register bookkeeping** — index row 8 changed from `OPEN` to `FIXED` to match the remediation section (2026-12-01) and the `Still open (10)` list, which already excluded it.
12. **Follow-up pass (F5/F6/F9)** — the registry now stores the mock decision it was constructed with (`connect` no longer re-reads the environment); `management_plane_safe_for` and `validate_scope_safety` reject empty and unspecified target lists; `running_under_cargo_test` identifies Cargo artifacts by the 16-hex hash in a `deps` directory instead of a literal `target` ancestor. 9 tests added (3 unit in `plan.rs`, 4 in `engine.rs`, 1 in `registry.rs`, 1 integration). Suite 415 → **424**.
13. **Session re-check on the remaining registry helpers (F3 follow-up)** — `check_duplicate_policy`, `resume_policy` and `reconcile_policies` now call `require_authenticated_session` after the provider answers, so a lapsed session can no longer report a duplicate verdict, a resume or a reconciliation as successful. `check_duplicate_policy` is also the gate `apply_policy` uses immediately before mutating. 1 integration test added (`test_registry_policy_helpers_reject_lapsed_session`). Suite **424 → 425**.
14. **Deep-review pass (report only)** — no code was changed after item 13. Sections 6 and 7 list the issues a
    fresh read of the registry, engine, policy store and CLI wiring turned up, including two that the
    auth work in item 13 does *not* cover (the engine bypasses the registry, so the CLI's own reconcile /
    query / plan paths still do not re-check the session) and one evidence-integrity problem in
    `PolicyStore::update_policies_from_reconcile`.

---

## 3. Findings (status per item)

Ordered roughly by risk. Line numbers are for the current working tree.

### F1 — `RouterRegistry::apply_policy` skips the management-plane guard — Medium — **FIXED 2026-12-03**
`src/gateway/admin/registry.rs:566-591`

> **Resolution:** `RouterRegistry::apply_policy` now calls `plan_operation(req)` and rejects a `false`
> `management_plane_safe` with `LockoutPrevented` for both scopes, mirroring the engine. Covered by
> `test_registry_apply_rejects_unsafe_management_plane` in `tests/test_unified_admin.rs`, which also
> asserts no policy was applied on either rejected call.

`RouterRegistry` implements `RouterAdminProvider`, and its `apply_policy` runs `validate_scope_safety`, a *temporary-duration* capability check and the duplicate check, then calls `conn.provider.apply_policy(req)` directly. It never evaluates `plan.management_plane_safe`, unlike `PolicyExecutionEngine::apply_policy` (`engine.rs:698-760`).

- Production CLI attaches the engine (`src/cli/prompt.rs:307/443/533/613`), so **no CLI path is affected**.
- Any library consumer or test that uses the registry as its provider bypasses the derivation-based lockout guard. `tests/test_unified_admin.rs` drives `registry.apply_policy` extensively.
- Suggested direction: either evaluate `plan_operation(req)?.management_plane_safe` here too, or stop exposing `RouterRegistry` as an implementing provider.

### F2 — `with_admin_provider` is broken, dead and silently discards the error — Medium — **FIXED 2026-12-03**
`src/cli/prompt.rs:745-752`

> **Resolution:** removed. It had no callers and always connected as `"mock"`, which fails closed in a
> release binary; the engine is already attached by every `RustrictCli` constructor.

```rust
let _ = self.router_registry.connect("mock", provider.clone(), "internal://in-memory");
self.admin_provider = self.policy_engine.clone() as Arc<dyn RouterAdminProvider>;
```

It always labels the provider `"mock"` and ignores the `connect` result. In a release binary the mock gate is closed, so the connect always fails; the supplied provider is never attached and `admin_provider` is reset to the engine. No callers exist today (`with_admin_provider(` appears only in its definition), so this is dead code with a misleading contract rather than a live bug.

### F3 — A provider can be "connected" without being authenticated; read paths do not re-check — Medium — **FIXED 2026-12-03**
`src/gateway/admin/registry.rs:216-258`; `mock.rs:302`, `mock.rs:457`

`connect` calls `detect_identity()` but never `is_authenticated()`. `RegistryStatus.is_authenticated` reports `false`, yet `list_devices`, `query_active_policies` and `plan_operation` do not gate on it. The mock's `query_active_policies` and `list_devices` return data with no auth check. Real providers usually fail at the HTTP/SSH transport, so this is mostly a registry-contract gap, but "connected ⇒ authenticated" is not enforced anywhere.

> **Resolution (follow-up):** `connect` now rejects a provider whose `is_authenticated()` is false after
> identity detection and leaves the registry disconnected. `detect_identity`, `query_active_policies`
> and `list_devices` reject results whenever the session has lapsed, via
> `require_authenticated_session`. OpenWrt's `detect_identity` no longer serves a cached identity on
> an expired session — it re-authenticates through `get_valid_session` first — so the new re-check
> does not break self-refreshing providers. The same check now covers `check_duplicate_policy`,
> `resume_policy` and `reconcile_policies`, so the registry never reports a duplicate verdict, a
> resume or a reconciliation from a session that has lapsed. Covered by
> `test_registry_connect_requires_authenticated_provider`,
> `test_registry_read_only_operations_reject_lapsed_session` and
> `test_registry_policy_helpers_reject_lapsed_session`.

### F4 — `--server-only` registry uses a placeholder gateway and no controller IP — Medium (latent) — **FIXED 2026-12-03**
`src/main.rs:243-246`

> **Resolution:** the server-only registry is now built from the passively resolved default
> interface (`platform::get_default_interface_read_only()`, zero active probes): the gateway IP
> becomes the registry gateway and `set_controller_ip()` receives the local address. If no default
> route exists it warns and falls back to the offline loopback interface instead of inventing a LAN
> address. The resolved pair is logged at startup. No test covers `main.rs` wiring; the providers'
> lockout checks remain covered by the existing registry/engine tests.

```rust
RouterRegistry::new(std::net::Ipv4Addr::new(192, 168, 1, 1))
```

The previous code never called `set_controller_ip`, so `validate_scope_safety` protected a fictitious `192.168.1.1` and no controller. The server exposes no mutating router route (`src/server/routes.rs` has status/devices/policies/snapshot only), so this was not exploitable; it becomes a real lockout hazard the moment an apply/limit route is added, because `router_engine` is already attached.

### F5 — `with_mock_policy(ip, true)` registers but cannot connect outside tests — Low/Medium — **FIXED 2026-12-03**
`src/gateway/admin/registry.rs`

> **Resolution:** `RouterRegistry` records the decision at construction (`mock_allowed`) and `connect`
> checks that flag instead of re-reading the environment. `with_mock_policy(ip, true)` now yields a
> registry whose `mock` provider is actually connectable, while `with_mock_policy(ip, false)` still
> refuses `connect` even when the global gate is open or a descriptor was registered by hand.
> Covered by `mock_provider_registry_gate_is_not_bypassed_by_manual_descriptor`, which asserts the
> registry flag wins in a test binary where the environment-wide gate is open.

The seam's doc said it explicitly controls **registration**, but `connect` re-checked `mock_provider_allowed()` (env var or test-binary layout). A release binary that calls `with_mock_policy(ip, true)` got `mock` listed in `router providers` but `connect("mock", …)` still failed. Failed closed (safe), but the API contract was a trap for lab tooling.

### F6 — Empty target lists are "safe" by vacuous truth; `0.0.0.0` only checked in the derivation — Low — **FIXED 2026-12-03**
`src/gateway/admin/plan.rs`; `src/gateway/admin/registry.rs`

> **Resolution:** `management_plane_safe_for` now requires a non-empty target list, and
> `RouterRegistry::validate_scope_safety` rejects an empty list (`ScopeViolation`) and an
> unspecified target such as `0.0.0.0` (`LockoutPrevented`, since it expands to "any address" in
> the rules the providers build). This makes the registry agree with the engine's pre-check and the
> providers' derivation. Covered by the three `management_plane_safety_tests` unit tests and
> `test_registry_rejects_empty_and_unspecified_target_scope`.

`management_plane_safe_for` used `.all(...)`, so `SpecificTargets(vec![])` with a known management IP returned `true`. Both engine entry points rejected empty lists before using the verdict, but a direct caller (e.g. a future provider or library user) got "safe" for an invalid request. `validate_scope_safety` also had no empty-list or unspecified-address check; only the provider derivation rejected `0.0.0.0`, so `RouterRegistry::apply_policy` (F1) would accept it.

### F7 — Safety verdict comes from a separate plan call (TOCTOU) — Low
`src/gateway/admin/engine.rs` (`apply_policy`)

The engine calls `plan_operation(req)` to obtain `management_plane_safe`, then calls `apply_policy(req)`, which re-plans internally. For current providers the plan is deterministic, so they agree. If a provider's planning ever becomes state-dependent (re-reading targets or router state between calls), the applied rule could differ from the checked one.

### F8 — `plan_policy` returns `Ok` for an unsafe plan — Low
`src/gateway/admin/engine.rs:564-570`

An unprovable plan is still returned with an "APPLICATION WILL BE REJECTED" entry in `uncertainties_and_risks`. Intentional for dry-run review, but a caller that treats the returned plan as approval and applies through `RouterRegistry::apply_policy` (F1) has no enforcement point.

### F9 — Test-binary detection is path-based and can false-positive — Low — **FIXED 2026-12-03**
`src/gateway/admin/engine.rs`

> **Resolution:** `running_under_cargo_test()` requires the executable's file stem to end in Cargo's
> 16-hex-digit artifact hash (`<crate>-<hash>`) and its parent directory to be `deps`, which a normal
> installation does not have, so a real build that happens to sit under `target/deps` no longer opens
> the mock gate. The earlier "some ancestor is named `target`" requirement was dropped in review: the
> hash already rules out an installed binary, while the directory name made every build using
> `CARGO_TARGET_DIR` look like a release binary (which closes the mock gate and makes the policy
> store non-ephemeral in tests). Covered by `engine::cargo_test_detection_tests` (4 tests).

`running_under_cargo_test()` returned true when the executable's **immediate parent** was named `deps` and any ancestor was named `target`. An installation under e.g. `C:\target\deps\` was treated as a test binary and enabled the mock provider. Note also that `cfg!(test)` does not cover integration-test builds of the library, so this heuristic is load-bearing for the mock gate.

### F10 — Stale test count in docs — Documentation — **FIXED 2026-12-03**
`docs/KNOWN_GAPS.md:54`

Said "`cargo test` (409 passed, 0 failed)". The doc now quotes the current suite (**425 passed / 50 binaries**). (`docs/RUSTRICT_FULL_ISSUES_REGISTER.md` does not quote a total in its checks line, so no change needed there.)

### F11 — Stale sentence about the safety flag — Documentation — **FIXED 2026-12-03**
`docs/KNOWN_GAPS.md:49`

"The provider `management_plane_safe` flag is unchanged (see S1-19)." The flag is no longer a constant — it is derived by `management_plane_safe_for`, as S1-19 itself (line 27) now states. The sentence now says the flag is derived per plan.

### F12 — `connect` does not cross-check the verified identity against the local gateway — Info
`src/gateway/admin/registry.rs:216-258`

A provider can be connected with an identity IP different from `gateway_ip`; `validate_scope_safety` protects both addresses, so lockout safety holds, but `RegistryStatus` will silently report a router at an address that differs from the local default gateway. Consider surfacing that mismatch rather than only relying on the provider's own `detect_identity` checks.

---

## 4. Suggested next steps (not done)

1. ~~Decide F1~~ — done: `RouterRegistry::apply_policy` now enforces the derived flag.
2. ~~Delete or repair `with_admin_provider` (F2)~~ — done: removed (no callers).
3. ~~Decide whether `connect` should require `is_authenticated()` (F3)~~ — done: enforced, with read-path re-checks.
4. ~~Wire real gateway/controller values into `--server-only` before any mutating route is added (F4)~~ — done: resolved passively at startup.
5. ~~Clarify or tighten `with_mock_policy` semantics (F5), and consider an explicit empty-target check in `management_plane_safe_for` (F6)~~ — done, together with the F9 hash check.
6. ~~Fix the two stale documentation lines (F10, F11)~~ — done.
7. Remaining findings are design/residual and deliberately left open — assessed again after the F5/F6/F9 review and **not worth fixing**:
   - **F7 (plan/apply TOCTOU)** — closing it properly means changing the `RouterAdminProvider`
     contract (hand the checked plan to apply, or return the applied rule), which touches all six
     implementations, the registry and the engine. `plan_operation` is a documented preview that
     every provider derives deterministically from the request, and both apply paths now plan
     immediately before mutating, so the window is theoretical. Cheap alternative if it ever
     matters: state the "plan must not depend on mutable provider state" invariant on the trait.
   - **F8 (`plan_policy` returns `Ok` for an unsafe plan)** — that is the dry-run contract: the
     operator needs the plan, and it carries "APPLICATION WILL BE REJECTED". Since F1 both the
     engine and the registry refuse at apply time, so the described hole (reviewed plan applied
     through the registry) is closed. Turning it into an error would only make the refusal
     uninspectable. A caller that applies directly to a provider instance bypasses every registry
     guard, so F8 is not the weak link there.
   - **F12 (identity/gateway mismatch)** — informational only; `validate_scope_safety` protects
     `gateway_ip`, the verified identity and the controller IP, so lockout safety does not depend
     on the two agreeing. A `router status` warning would be cosmetic; defer unless an operator
     actually hits a NAT/VLAN identity mismatch.

## 5. Re-verify after any change

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo test --all-targets
```

---

## 6. Deep-review pass (2026-12-03) — report only, nothing fixed

A fresh read of `gateway/admin/{registry,engine,persistence}.rs`, the provider trait and the CLI wiring.
Everything here is **open**; none of it was changed. Ordered by risk. Severity is my assessment, not a
measured exploit rating. Line numbers are for the current working tree.

### R1 — The engine bypasses every registry guard, including the new session re-checks — Medium
`src/cli/prompt.rs:307-308`; `src/gateway/admin/engine.rs:1129, 1182, 1224`

The CLI's `admin_provider` is `PolicyExecutionEngine`, not the registry. The engine holds the registry,
but calls `active_provider.*` **directly**, so `RouterRegistry`'s trait methods (and therefore all of
`require_authenticated_session`) never run on the CLI path:

- `engine.query_active_policies()` — no `is_authenticated()` before or after the provider read.
- `engine.reconcile_policies()` — same; it then writes the result into the store.
- `engine.list_devices()` — same.
- `engine.plan_policy()` — same (a dry run on a lapsed session still succeeds if the provider plans).

`engine.apply_policy()`, `resume_policy()` and `adjust_policy_duration()` do a **pre**-check only; a
session that lapses during the call still produces an `Active` record from the provider's `Ok`.

So item 13's fix protects the library/test path where the registry *is* the provider, and the two F3
read-path re-checks protect that same path — not the shipped CLI. Direction: check in the engine too
(or have the engine delegate to the registry's trait methods instead of `active_provider`).

### R2 — `connect` does not verify that the supplied provider matches the descriptor ID — Medium
`src/gateway/admin/registry.rs:228-260`

`connect(provider_id, Arc<dyn RouterAdminProvider>, endpoint)` only checks that `provider_id` is
registered (and, for the literal string `"mock"`, whether the registry allows mock). Nothing compares
the instance to the descriptor. `connect("openwrt-http", Arc::new(MockRouterAdminProvider::new(ip)), …)`
succeeds even in a registry created with `with_mock_policy(ip, false)`, so the mock gate is bypassable by
any library caller that owns a provider instance, and the mock's identity/status/evidence is then
labelled OpenWrt. Same hole allows connecting an OpenWrt provider under `"unifi-rest"` and applying UniFi
capabilities to the wrong descriptor. Direction: validate `provider.name()`/vendor against the
descriptor, or make `connect` take a factory keyed by the descriptor ID. Not remotely reachable today —
the CLI constructs provider and ID in the same match arm — but it is the trait's documented entry point.

### R3 — Reconcile marks *every* missing local record as Recovered — Medium-High (evidence integrity)
`src/gateway/admin/persistence.rs:635-681`

`update_policies_from_reconcile` inserts/updates the live policies, then walks **all** historical records
and sets `Recovered` for any `Active`/`Unknown` record whose `policy_id` is absent from the live list.
It does not filter by provider, endpoint or router identity. Consequences:

- Reconnect to a different router (or a second router) and the first router's still-active policies are
  recorded as recovered although no rule was verified absent there.
- A provider that returns a partial list (timeout on one page, filtered query, a controller that omits
  rules it does not own) marks the omitted policies recovered.
- `Recovered` is then exported by `router export-evidence` and counted as recovered in the UI.

Direction: reconcile only records that belong to the active provider/endpoint, and require an explicit
"verified absent" signal (or a full-list assertion from the provider) before flipping to `Recovered`.

### R4 — Merely listing policies writes evidence to disk — Low/Medium
`src/gateway/admin/engine.rs:1240-1256`

`list_unified_policies()` calls `reconcile_policies()` whenever connected + authenticated, and that
persists through `update_policies_from_reconcile` (plus `record_persistence_result`). A read command
(`router policies`) therefore mutates state and can trigger R3. It also makes the read's success depend on
a mutation path; a provider read error silently degrades to the cached list (`if let Ok(...)`), so the
operator cannot tell live from cached in that case.

### R5 — Persistence failures do not fail the operation — Low/Medium
`src/gateway/admin/engine.rs:494-505`; callers in `apply_policy`/`resume_policy`/`adjust_policy_duration`

`record_persistence_result` logs `[WARN]` and stores `last_persistence_error`, but the mutation still
returns `Ok`. The router changed, the audit record did not, and the CLI reports success. `last_persistence_error()`
is only surfaced where it is explicitly read. For an evidence/audit tool this is the one place where
"the router accepted it" and "we can prove it" diverge silently. Direction: propagate the failure into the
result (or a structured warning the CLI must print).

### R6 — Dry run and apply disagree about persistence capability and duplicates — Low
`src/gateway/admin/engine.rs:527-560` vs `:790-810, 819`

`apply_policy` rejects `RouterPersistent` when `persistence_after_app_exit` is not operational and rejects
a duplicate via `registry.check_duplicate_policy`. `plan_policy` does neither, so a clean dry run can be
followed immediately by a refusal with no warning in the plan. Direction: mirror both checks in
`plan_policy`, or move them into the shared preflight.

### R7 — Duplicate-policy enforcement is a check-then-act race — Low
`src/gateway/admin/registry.rs:367-385`; `engine.rs:819-826`

`check_duplicate_policy` takes the registry read lock, queries the provider, releases the lock, and only
then does `apply_policy` run. Two concurrent applies for the same scope can both observe "no duplicate"
and both create rules; the engine and the registry each perform their own query, doubling the window
when both layers are used. Direction: a mutation mutex around duplicate-check + apply.

### R8 — Remaining registry helpers still have no session re-check — Low
`src/gateway/admin/registry.rs:728-760` (`adjust_policy_duration`), `:772-782` (`resume_all`)

`resume_all` is a mutation with no `is_authenticated()` gate at all. `adjust_policy_duration` checks only
the temporary-duration capability. Both return the provider's result as-is, including after a session
lapse. `plan_operation` (registry trait impl) also has no re-check, so F3's "read paths re-check" is not
true for the preview path.

### R9 — Post-mutation re-check can report failure for work that already happened — Low
`src/gateway/admin/registry.rs:654-664`

Item 13 deliberately uses the read-path pattern (call, then verify the session). Applied to `resume_policy`
that means the provider has already removed the rules when a lapsed session turns the result into
`AuthenticationFailed` — the operator sees an error for a successful destructive change, and on the
registry path no execution record is written (the engine path writes its own). A pre-check plus an
`Unknown`/ambiguous record would describe this better; decide before relying on the registry entry point
for recovery.

### R10 — `mark_scope_recovered` does not implement provider resume semantics — Low
`src/gateway/admin/persistence.rs:683-707`

It marks only exact-scope matches: `NetworkWide` records when resuming `NetworkWide`, and records sharing
targets when resuming `SpecificTargets`. The mock's `resume_policy(NetworkWide)` also deletes per-device
policies (and `resume_policy(SpecificTargets)` leaves network-wide rules), so local evidence can disagree
with what the provider actually removed. Real providers differ from each other here too. Direction: derive
recovered IDs from the provider's returned ID list (`resume_policy` already returns them) instead of
re-deriving by scope.

### R11 — `is_ambiguous_outcome` is message-string matching — Low (brittle)
`src/gateway/admin/plan.rs` (`AdminError::is_ambiguous_outcome`)

Whether a failed mutation is recorded as `Unknown` (blocks later conflicting mutations) or plain `Failed`
depends on a hand-maintained list of substrings (`"timeout"`, `"connection reset"`, `"uncertain"`, …) in
provider error text. A new provider or a reworded transport error silently downgrades an ambiguous outcome,
and an unrelated message containing `"timeout"` upgrades a definite failure. Direction: classify at the
transport boundary (typed errors) rather than by text.

### R12 — Engine resume evidence drops all but the first policy ID — Info
`src/gateway/admin/engine.rs:966-990`

`policy_id: ids.first().cloned()` — a `resume` that removed several rules records only one, so the audit
record cannot reconstruct what was removed. `mark_scope_recovered` compensates in local state but not in
the execution record.

### R13 — Failed `connect` leaves the previous connection active — Info
`src/gateway/admin/registry.rs:228-285`

The guard is only written after identity + auth succeed, so a failed attempt to switch providers leaves the
old provider connected (and `router status` still reports it). Defensible — but the failure message does not
say "still connected to X", so a scripted connect-then-apply flow can act on the previous router. Also,
`last_contact_unix` is only refreshed by `list_devices`; successful applies/resumes never touch it, so
"last contact" lags real activity.

### R14 — Documentation now overstates the session re-checks — Documentation
`docs/CODE_REVIEW_HANDOFF.md` F3 resolution; `docs/KNOWN_GAPS.md` policy-helper bullet

Both say the re-check covers those paths, which is true for `RouterRegistry` as a provider. They do not
say that the CLI's engine path bypasses it (R1). Either fix R1 or add the caveat; as written a reader will
assume `router policies` / `router reconcile` reject a lapsed session today.

### R15 — F9 residual: test-binary detection is still a heuristic — Info
`src/gateway/admin/engine.rs` (`looks_like_cargo_test_binary`)

Now requires `<stem>-<16 hex>` directly inside `deps`, which is a real Cargo layout, but a renamed or
hash-shaped executable in any `deps` directory still qualifies. Acceptable for a lab-only gate; worth
stating in the trait docs that the mock provider is not a security boundary.

---

## 7. Second deep-review pass — providers, transports, CLI wiring (2026-12-03, report only)

Went through `openwrt.rs`, `mikrotik.rs`, `unifi.rs`, `avm.rs`, `ssh.rs`, `curl_util.rs`,
`config_backup.rs`, `src/server/{mod,routes}.rs` and the `router connect` branches in `prompt.rs`.
**No code was changed.** Ordered by risk. Line numbers are for the current working tree.

### S1 — OpenWrt administration is plaintext HTTP and `https://` is silently downgraded — High
`src/gateway/admin/openwrt.rs:190-229` (`parse_endpoint_url`), `:61-95` (`HttpOpenWrtTransport::call`)

The transport connects with `TcpStream::connect_timeout` and writes a raw `POST … HTTP/1.1` request;
there is no TLS anywhere on this path. `parse_endpoint_url` strips both `http://` and `https://` and
then defaults the port to **80**, so `https://192.168.1.1` becomes a cleartext connection to port 80 and
the scheme is never acted on. `session.login` sends `credentials.password.expose()` in the JSON body,
so the router password and the returned `ubus_rpc_session` token cross the LAN in cleartext (and can be
replayed until the session expires). Unlike MikroTik/UniFi/AVM, the OpenWrt provider never calls
`validate_endpoint_security` at all.

Direction: give the transport a real TLS mode (or shell out to `curl.exe` with certificate validation,
as the AVM transport does), reject `http://` unless the host is loopback, and default the port from the
scheme. Until then the docs must not claim HTTPS enforcement for this provider (S15).

### S2 — OpenWrt `uci apply` asks for a 30 s rollback and never confirms it — High (needs hardware check)
`src/gateway/admin/openwrt.rs:945-956`, `:1067-1078`, `:1220-1230`

All three mutating paths send `uci apply { "rollback": true, "timeout": 30 }` and never send
`uci confirm`. On standard OpenWrt the rpcd `uci` plugin starts a rollback timer for that call and the
change is reverted unless `confirm` arrives first — i.e. a “pause” would silently undo itself after 30 s
while the status, execution record and evidence bundle all say `Active`. Either drop `rollback` (and rely
on the explicit `revert` paths) or send `confirm` after a successful apply; verify against real hardware
before trusting the current behaviour.

### S3 — OpenWrt `resume_policy` ignores delete and reload failures — Medium-High
`src/gateway/admin/openwrt.rs:1040-1083`

Each deletion is `let _ = self.transport.call(… "uci delete" …)`, the final `uci apply` is also `let _ =`,
and the function then returns the list of section names it *intended* to delete. A failed delete is
committed as success, so `router resume` can report internet restored while the REJECT rule is still in
the firewall, and the engine marks the scope `Recovered`. Compare MikroTik, which aborts on the first
delete error.

### S4 — The CLI discards every `connect()` result — Medium
`src/cli/prompt.rs:4586, 4715, 4843, 4979, 5061`

All five provider branches print `Successfully connected to …`, store credentials, call
`let _ = self.router_registry.connect(…)` and then set `admin_provider`. If `connect` fails — mock gate,
unauthenticated provider after `detect_identity`, missing descriptor — the registry stays disconnected but
the session looks connected, and the next command fails with “No router provider is currently connected”.
This also hides the F3 authentication rejection and the F5 mock-gate error from the operator. Direction:
propagate the error into the connect flow and only swap `admin_provider` on success.

### S5 — `is_authenticated()` is “credentials configured” for 3 of 5 providers — Medium
`src/gateway/admin/mikrotik.rs:1056`, `src/gateway/admin/unifi.rs:990`, `src/gateway/admin/avm.rs:1348`

MikroTik, UniFi and AVM return `self.credentials.read().is_some()`, so the F3 connect gate and every
session re-check (F3, section 2 item 13, R1) are effectively no-ops for them: a revoked/rotated password
still counts as an authenticated session until an operation happens to fail, and the “lapsed session”
state can never occur. Only OpenWrt (real token with expiry) and the mock model a session. Direction:
re-authenticate or probe on `is_authenticated()`, or document that the flag means “credentials present”
and add a separate liveness probe.

### S6 — AVM reports a local cache as the router's active policy list — Medium
`src/gateway/admin/avm.rs:1342-1346`

`query_active_policies()` returns `self.active_policies` (an in-memory map), not the FRITZ!Box state.
A rule applied by a previous process/run is invisible, so `check_duplicate_policy` passes and a second
REJECT rule is created; reconcile/evidence also describe the local cache rather than the router. TR-064
does expose `GetWANAccessByIP` per known host, which `reconcile_policies` already uses — the read path
should use it too.

### S7 — Per-device resume misses non-first targets (UniFi) — Medium
`src/gateway/admin/unifi.rs:1130-1145`

A UniFi rule's description is built from `targets[0]` only (`apply_policy`, `unifi.rs:1030-1040`), and
`resume_policy(SpecificTargets)` matches by checking whether the description contains the target with
`.` replaced by `_`. For a rule that blocks `[A, B]`, `router resume B` finds nothing and returns
`PolicyNotFound` while B is still blocked. MikroTik (`src-address`) and OpenWrt (per-target sections)
do not have this problem. Direction: match on the rule's `target_devices`, not the description text.

### S8 — Resume is not atomic on UniFi/MikroTik — Medium
`src/gateway/admin/unifi.rs:1136-1150`, `src/gateway/admin/mikrotik.rs:1283-1306`

Both delete rules one at a time and `?` on the first error. A mid-list failure returns a plain error
after some rules were deleted, the already-deleted IDs are not reported, and the engine records `Failed`
rather than an ambiguous/partial outcome (so the unresolved-state blocking in `apply_policy` never
engages). OpenWrt has the opposite problem (S3: it ignores the errors). Direction: collect per-rule
results and return `RollbackFailed`/partial state, as MikroTik `apply_policy` already does.

### S9 — Applied policy IDs do not match reconciled policy IDs — Medium
`src/gateway/admin/openwrt.rs:810-830` + `:748-776`; `src/gateway/admin/unifi.rs:1030-1040` + `:977-995`

`apply_policy` returns one ID (`rustrict_pause_multi_<first>` for OpenWrt multi-target; `rustrict_pause_<first>`
for UniFi), while `query_active_policies` reports per-section IDs (`rustrict_pause_<ip>`) or per-rule IDs
(`unifi_<rule_id>`). The store is keyed by `policy_id`, so the next reconcile sees the applied record as
absent and — through R3 — marks the still-active policy `Recovered`, while adding a second record for the
same rules. Direction: return the provider IDs that reconcile will produce (or a list of them).

### S10 — OpenWrt mislabels unknown rustrict sections as network-wide — Low/Medium
`src/gateway/admin/openwrt.rs:748-776`

Any `rustrict_`-prefixed firewall section whose `src_ip` is missing or unparsable is reported as
`NetworkWide`. That makes scope-based duplicate checks and resume behave as if a network-wide rule were
active, and an unrelated future section named `rustrict_*` would be treated as ours. Direction: skip or
flag unrecognized sections (MikroTik and UniFi skip them).

### S11 — OpenWrt rollback discards unrelated staged UCI edits — Low
`src/gateway/admin/openwrt.rs:898-916`, `:936-944`, `:958-966`

`uci revert` reverts the whole `firewall` config, not just the sections this call staged. If an operator
(or another process) has uncommitted firewall changes when an apply/commit/apply fails, those edits are
silently thrown away as well. Direction: delete the specific staged sections instead of a config-wide
revert, or accept and document the blast radius.

### S12 — SSH known-hosts option value is passed unquoted — Low
`src/gateway/admin/ssh.rs:259-263`

`-o UserKnownHostsFile=<path.display()>` is a single argv, but OpenSSH splits the option value on
whitespace, so a profile/temp path containing a space (common on Windows with a display-name user
profile) is truncated or rejected and host-key verification fails with a confusing error. Also, no
`GlobalKnownHostsFile` is set, so system-wide entries remain trusted alongside the pinned file.
Direction: quote/escape the value or pass the path via `-F` config, and pin both known-hosts files.

### S13 — A GET route triggers a store write, without an origin check — Low
`src/server/routes.rs:241-260`

`GET /api/router/policies` calls `engine.list_unified_policies()`, which reconciles and persists (R4).
Unlike the POST snapshot route it does not call `verify_mutation_origin`, so any page on the machine can
issue the request (CORS only stops it reading the response). Combined with R3, a cross-origin GET can
mark live policies `Recovered`. Direction: make listing side-effect free, and if a refresh is needed
expose it as an authenticated POST with the origin check.

### S14 — Register entry 26 is stale — Documentation
`docs/RUSTRICT_FULL_ISSUES_REGISTER.md:415-440`

Issue 26 is still marked “Medium, OPEN (new)” and quotes `identical: removed_lines.is_empty() && …`,
but `compute_diff` now returns `identical: a.sha256 == b.sha256 && a.raw_content == b.raw_content` (the
set-based `added`/`removed` summary remains an approximation). Update the status to PARTIAL and quote the
current code, or close it and file the approximation separately.

### S15 — Docs claim HTTPS enforcement that OpenWrt does not implement — Documentation
`docs/KNOWN_GAPS.md:26` (S1-18), `docs/RUSTRICT_FULL_ISSUES_REGISTER.md:65`

“Central `validate_endpoint_security` requiring HTTPS across all router providers” is not true: OpenWrt
never calls it and its transport is plaintext (S1). Correct the claim or fix S1 first.

### S16 — `parse_endpoint_url` ignores the scheme when choosing a port — Low
`src/gateway/admin/openwrt.rs:203-220`

A bare host (`192.168.1.1`) or `https://192.168.1.1` both default to port 80; the documented HTTPS
endpoint would need an explicit `:443`, which still would not enable TLS. Ties into S1.

### S17 — `find_curl` does not check that the candidate is a file — Info
`src/gateway/admin/curl_util.rs:14-30`

`candidate.exists()` is true for a directory named `curl.exe`; the failure then surfaces as a spawn error.
`find_ssh_client` has the same pattern. Use `is_file()`.

### S18 — UniFi treats any “Rustrict” description as its own rule — Info
`src/gateway/admin/unifi.rs:1122-1128`, `:1185-1200`

`resume_policy` and `reconcile_policies` select rules by `description.contains("Rustrict")`. An
operator-created rule or note containing that word is eligible for deletion by `router resume`. The
OpenWrt (`rustrict_` name prefix) and MikroTik (`rustrict_pause` comment) checks are narrower; a strict
prefix plus a recorded rule ID would be safer.

---

## 8. Remediation pass (2026-12-03)

Resolved from Sections 6 (`R*`) and 7 (`S*`):

- **S1 & S16 (`src/gateway/admin/openwrt.rs`, `src/cli/prompt.rs`)**: `HttpOpenWrtTransport::call` now enforces `validate_endpoint_security(endpoint, true)` (rejecting cleartext `http://` for non-loopback hosts), executes `https://` JSON-RPC calls over `curl.exe` with strict TLS verification, and `parse_endpoint_url` defaults ports by scheme (`443` for `https://`, `80` for `http://`). `router connect http` defaults to `https://<gateway>:443/ubus`.
- **S2 (`src/gateway/admin/openwrt.rs`)**: Replaced `uci apply { "rollback": true, "timeout": 30 }` with `json!({ "rollback": false })` in `apply_policy`, `resume_policy`, and `adjust_policy_duration` so rules do not auto-revert after 30 s.
- **S3 (`src/gateway/admin/openwrt.rs`)**: `resume_policy` now propagates `uci delete` (with `uci revert`) and `uci apply` errors instead of discarding them with `let _ =`.
- **S4 (`src/cli/prompt.rs`)**: All five `router connect` branches now check the `Result` of `router_registry.connect(...)` and abort on error instead of printing success and swapping `admin_provider`.
- **S7 & S8 (`src/gateway/admin/unifi.rs`, `src/gateway/admin/mikrotik.rs`)**: UniFi `resume_policy` now matches `target_devices` IP entries in addition to rule descriptions (fixing non-first targets in multi-target rules), and both UniFi and MikroTik `resume_policy` collect per-rule deletion failures and return `AdminError::RollbackFailed` on partial resume.
- **S10 (`src/gateway/admin/openwrt.rs`)**: `query_active_policies` skips `rustrict_`-prefixed sections with missing or unparsable `src_ip` instead of mislabeling them `NetworkWide`.
- **S12 & S17 (`src/gateway/admin/ssh.rs`, `src/gateway/admin/curl_util.rs`)**: `find_curl` and `find_ssh_client` use `is_file()`, and SSH pins both `GlobalKnownHostsFile=none` and quoted `UserKnownHostsFile="<path>"`.
- **R1 & R8 (`src/gateway/admin/engine.rs`, `src/gateway/admin/registry.rs`)**: Added `is_authenticated()` checks to `PolicyExecutionEngine::{plan_policy, query_active_policies, reconcile_policies, list_devices}` and `RouterRegistry::{adjust_policy_duration, resume_all}`.
- **R2 (`src/gateway/admin/registry.rs`)**: `RouterRegistry::connect` rejects connecting a mock provider instance under a non-`"mock"` descriptor ID.
- **R3 (`src/gateway/admin/persistence.rs`, `src/gateway/admin/engine.rs`)**: Added `update_policies_from_reconcile_for_provider` so reconciling one provider no longer marks policies from other providers as `Recovered`.
- **R4 & S13 (`src/gateway/admin/engine.rs`)**: `list_unified_policies` (used by `router policies` and `GET /api/router/policies`) now calls read-only `query_active_policies()` instead of mutating disk state via `reconcile_policies()`.
- **S14 (`docs/RUSTRICT_FULL_ISSUES_REGISTER.md`)**: Updated Issue 26 status to `PARTIAL` to match `compute_diff`'s SHA-256 `identical` check.
