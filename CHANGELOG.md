# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

- Security: Enforced native `rustls` HTTPS/WSS transport (`RUSTRICT_TLS_CERT` / `RUSTRICT_TLS_KEY`) on all non-loopback controller binds and rejected `RUSTRICT_TRUSTED_PROXY=1` on non-loopback addresses.
- Security: Replaced query-string WebSocket bearer auth with single-use, origin-bound, 30s-TTL tickets (`POST /api/ws/ticket`) validated via first-frame `{"type":"auth","ticket"}` before any events are streamed.
- Security: Added persistent `DeviceRegistry` (`device_registry.json`) with atomic writes, native Win32 ACLs (`SetNamedSecurityInfoW`), fail-closed corruption handling, and bounded per-client auth rate limiting.
- Security: Replaced `icacls` in `rustrict-agent` credential storage with native Win32 `SetNamedSecurityInfoW` ACLs applied before atomic rename, with temp-file cleanup on failure.
- Added: `inspect6 <ipv6>` and `uninspect6 <ipv6|all>` CLI commands for WinDivert IPv6 inspection-only capture.
- Fixed: Isolated `DnsEtwMonitor` sessions per instance (`RustrictAgentDnsEtw-<pid>-<seq>`), added version-checked ETW decoding and drop/error counters, and stopped labeling ordinary DNS Client ETW lookups as encrypted DNS.
- Fixed: Corrected `TcpHandshakeReassembler` overlap validation and `total_bytes` accounting across retransmissions and early out-of-order segments.

- Added: Hardware Layer-2 Blackholing (`BLACKHOLE_MAC` `02:bf:00:00:00:01`) for blocked devices, dropping traffic at switch/AP level and eliminating adapter airtime saturation and local host bandwidth drop.
- Added: Asynchronous background worker queue for WinDivert latency and jitter simulation, preventing packet processing loop stalls.
- Added: Scope persistence across CLI restarts saved to `%ProgramData%\Rustrict\rustrict_state.json`.
- Added: Native Windows WinSock `getnameinfo` reverse DNS resolution replacing `nslookup.exe`.
- Added: DHCP `chaddr` client hardware address parsing from BOOTP/DHCP payload and Option 50 requested IP handling.
- Fixed: SMB negotiate dialect rejection on Windows 10/11 targets (`0xC000000D`).
- Fixed: TLS posture probe order to prioritize modern TLS 1.2 before testing legacy handshakes.
- Fixed: Subnet scanning boundary calculation for RFC 3021 `/31` and `/32` networks.
- Fixed: Mermaid architecture diagrams in `README.md` to prevent "Unable to render rich display" failures across GitHub and markdown viewers.
- Fixed: Protected router gateway identity from being overwritten by passive sniffer traffic.
- Added: MIT license, security policy, install/usage/safety docs.
- Fixed: Token-bucket pacing now debits tokens for deferred packets, so a limit actually reduces throughput instead of adding a constant delay; packets whose wait would exceed 5 s are dropped without spending tokens.
- Fixed: State-file key handling — an unusable HMAC key is fatal only when a signed state file depends on it, and the key length is validated after DPAPI decryption. Rejected state files are quarantined with their path reported and listed by `state status`.
- Fixed: WinDivert reload ownership — the worker clears the shared handle slot only when it still holds that handle and reopens only for an explicit reload, so a stop/start cycle can no longer orphan or double-open the kernel filter. `stop()` now also waits for the worker thread to exit.
- Fixed: ARP poisoning send failures are logged (first of a streak, plus recovery) instead of silently discarded, so a broken Npcap no longer leaves devices listed as Blocked while poisoning has stopped.
- Fixed: Persisted scope and block changes report a failed state-file write instead of silently claiming success, and router lockout prevention now also checks the connected router's verified management address.
- Fixed: Mock router provider can no longer be connected in production. Registration is gated by `RUSTRICT_ALLOW_MOCK_PROVIDER=1` or a test binary (via `target/<profile>/deps/` detection); a closed gate leaves `mock` unregistered, unlisted and unconnectable. `RouterRegistry::with_mock_policy(ip, allow_mock)` exposes the seam for tests.
- Fixed: `--server-only` now derives its router gateway and controller IP from the passively resolved default interface instead of a hard-coded `192.168.1.1`, so lockout prevention targets the real management plane.
- Fixed: Management-plane safety derivation tightened — `management_plane_safe_for()` now fails closed unless the provider's enforcement scope is `ForwardPathOnly` for both network-wide and per-device scope, and per-device scope also requires a non-empty target list, a known (non-unspecified) router management IP, and no unspecified (`0.0.0.0`) target. `RouterRegistry::validate_scope_safety()` rejects the same malformed scopes.
- Fixed: `RouterRegistry::with_mock_policy(ip, true)` now yields a genuinely connectable `mock` provider. The registry records the mock decision at construction and `connect` uses it instead of re-reading the environment, so an explicitly closed registry still refuses `mock` even when a descriptor is registered by hand.
- Fixed: Router registry policy helpers (`check_duplicate_policy`, `resume_policy`, `reconcile_policies`) now reject a lapsed administrative session instead of reporting success, matching the existing read-path re-checks.
- Fixed: Test-binary detection now identifies Cargo artifacts by the 16-hex-digit hash in the executable name inside a `deps` directory, so a real installation under a `target/deps` directory cannot be mistaken for a test binary and open the mock provider gate. A literal `target` directory is no longer required, so builds using `CARGO_TARGET_DIR` are still recognised.

## [2.0.2] - 2026-10-29

- Fixed: Corrected Layer-2 Ethernet frame crafting in `ArpSpoofer` (`src/spoofer/engine.rs`). All outgoing ARP reply and restoration packets now use the transmitting station's physical MAC (`local_mac`) in the Ethernet frame source header (`src_mac`), resolving fatal frame drops by Wi-Fi card drivers and 802.11 Access Points.
- Added: CLI network adapter selection (`--interface <name|index>` / `-i <name|index>`) and adapter listing (`--list-interfaces` / `-l`), allowing operators to inspect and choose specific network adapters.
- Added: Decoupled offline mode (`--offline`, `--no-adapter`), permitting inspection of persistent scopes, rules, and configuration without binding to a physical NIC.
- Added: Interactive `blockmode [blackhole|mitm]` (alias: `spoofer`) command and CLI flag `--blockmode <MODE>` to toggle between L2 unicast blackholing and WinDivert kernel packet drop.
- Fixed: Resolved PowerShell piped stdin UTF-8 Byte Order Mark (`\u{feff}`) stripping in interactive REPL and confirmation inputs.
- Fixed: Display active Scope Mode and Block Mode prominently on startup to eliminate confusion over persistent strict mode settings.

## [2.0.1] - 2026-10-28

- Added: `scope add all` convenience command to quickly admit all RFC 1918 private subnets into operational scope.
- Added: Permissive scope mode admitting cross-subnet RFC 1918 private LAN endpoints (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`).
- Added: Multi-target space-separated and comma-separated syntax (e.g. `block 40 61 84 93`).
- Added: Command aliases (`devices`, `targets`, `unblock`, `unlimit`, `upgrade`, `update`).
- Fixed: Robust installer handling for locked Windows kernel drivers (`WinDivert64.sys`) during version upgrades.

## [2.0.0] - 2026-09-09

- Added: parallel ARP subnet scanner (batches of 48, 10 ms pause).
- Added: 10-step identity resolution (router UPnP, SMB, TLS, NetBIOS,
  mDNS, LLMNR, HTTP, reverse DNS, OUI vendor).
- Added: WinDivert token-bucket limiter with upload/download direction.
- Added: persistent blocks in `rustrict_state.json`, re-armed on launch.
- Added: scope manager (CIDR allow-list, IP/MAC excludes, strict mode).
- Added: port scanner (top 25 + custom), TLS and SMB posture audits.
- Added: fault injection (drop %, delay ms, jitter ms) via `simulate`.
- Added: evidence export (Markdown, JSON, SARIF v2.1.0).
- Added: 39 automated tests across 8 test files.
