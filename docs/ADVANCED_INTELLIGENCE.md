# Rustrict — Advanced Network Intelligence, Endpoint Correlation & Session Security Lab

## 1. Gateway `Inspect` Policy (Tier A, IPv4 + IPv6)

- `inspect <id|ip|all>` enrolls explicitly authorized in-scope IPv4 devices (`TrafficLimiter::inspect`) into WinDivert `NETWORK_FORWARD` inspection without applying a bandwidth cap or dropping packets.
- `inspect6 <ipv6>` / `uninspect6 <ipv6|all>` enrolls/removes explicitly authorized IPv6 addresses (`TrafficLimiter::inspect_v6` / `uninspect_v6`) in WinDivert inspection-only mode (no IPv6 ARP/NDP spoofing or bandwidth shaping).
- `uninspect <id|ip|all>` removes IPv4 devices from the inspection filter while preserving any active `limit` or `block` rules.
- When no `rules`, `fault_profiles`, or `inspected_hosts`/`inspected_v6_hosts` remain, WinDivert closes (`build_target_filter_dual(&[], &[]) == "false"`).
- Packet forwarding never blocks on protocol dissection: incoming IPv4 and IPv6 packets are handed off via non-blocking `try_enqueue` to a bounded `InspectionPipeline` (`2048`-packet `sync_channel` with `catch_unwind` panic recovery and queue-full drop counters).
- **IPv6 Support**: Parses 40-byte IPv6 headers, walks extension headers (`0`, `43`, `44`, `51`, `60`), skips L4 parsing on non-initial/incomplete IPv6 fragments, and feeds IPv6 TCP/UDP/DNS/TLS/QUIC metadata into `CorrelationEngine`. (IPv6 bandwidth shaping/throttling remains unsupported; IPv6 packets are forwarded unchanged.)

## 2. Gateway Protocol Intelligence & Honest Limitations

- **DNS (`src/monitor/dns_dissector.rs`)**: Parses UDP/53 queries and responses (RFC 1035 compressed labels with loop guard, A/AAAA/CNAME records). Encrypted DNS (DoH/DoT) cannot be decrypted at the gateway and is reported as `Encrypted`.
- **TLS (`src/monitor/tls_sni.rs`)**: Sequence-aware `TcpHandshakeReassembler` handles out-of-order segments, duplicate retransmissions, missing-segment gaps, overlapping-byte conflicts, bounded per-flow memory/timeout limits, and duplicate suppression. Extracts SNI, ALPN, `supported_versions`, ECH presence (`SniStatus::EncryptedEch`), JA3, and JA4.
- **QUIC (`src/monitor/quic.rs`)**: Decrypts RFC 9001 QUIC v1 (`0x00000001`) Initial CRYPTO frames to extract ClientHello SNI, ALPN (`h3`), and `q13d...` JA4 fingerprints. Unsupported QUIC versions are reported honestly as `UnsupportedVersion` without fabricating SNI.
- **App Classifier (`src/monitor/app_classifier.rs`)**: Correlates DNS, SNI, ALPN, JA4, optional ASN/endpoint process, and flow patterns with explicit `ConfidenceLevel` (`High` / `Medium` / `Low` / `Unknown`) and supporting evidence. Never infers private messages, prompts, or passwords.

## 3. Authorized Endpoint Agent (`crates/rustrict-agent`) & Fail-Closed Controller

- **Process-to-Socket Attribution (`process_sockets.rs`)**: Windows IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable` for both `AF_INET` and `AF_INET6`, `GetIpAddrTable`, `QueryFullProcessImageNameW`).
  - TCP connections (IPv4 & IPv6) are marked `Attributed` with verified remote endpoints.
  - UDP sockets from `GetExtendedUdpTable` expose local bindings only and are honestly marked `LocalBindingOnly` without fabricating remote addresses.
- **Windows DNS Client ETW (`dns_etw.rs`)**: Version-aware event decoder for `Microsoft-Windows-DNS-Client` (`3006`, `3008`, `3010`, `3020`) using isolated per-instance ETW sessions (`RustrictAgentDnsEtw-<pid>-<seq>`). Reports `RequiresElevation` / `SessionStarted` / `ProviderEnabled` / `ActivelyReceivingEvents` / `Failed` honestly and only sets `encrypted_dns_hint` when explicit DoH/DoT evidence (`https://` or `:853`) is present.
- **Per-Device Auth, Native TLS & WS Tickets (`device_registry.rs`, `server/mod.rs`, `server/routes.rs`, `server/ws.rs`)**:
  - Loopback bind (`127.0.0.1`) is the default; non-loopback binds require `RUSTRICT_ALLOW_REMOTE=1`, mandatory operator `auth_token`, `!allow_insecure_dev_mode`, and native `rustls` TLS (`RUSTRICT_TLS_CERT` + `RUSTRICT_TLS_KEY`). Non-loopback binds with `RUSTRICT_TRUSTED_PROXY=1` or without TLS are rejected at startup.
  - WebSocket streams (`/api/ws`, `/api/events`) authenticate via `POST /api/ws/ticket` (single-use, 30s TTL, SHA-256 hashed, origin-bound) followed by a first-frame `{"type":"auth","ticket":"..."}` handshake within 5 seconds; zero events are emitted before authentication.
  - `DeviceRegistry` persists enrolled device records across restarts in the per-machine path `%ProgramData%\Rustrict\enrolled_devices.json` (overridable via `RUSTRICT_DEVICE_REGISTRY_PATH`, with automatic one-time migration from the current process's `%LOCALAPPDATA%\Rustrict\enrolled_devices.json` only when no primary or backup registry exists).
    - **Crash recovery & durability boundary**: Staged writes (`.tmp`, `.bak`, `.recover.tmp`) flush file contents via `File::sync_all()` (`FlushFileBuffers` on Windows) and replace primary files via `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows (and `rename` + parent-directory `sync_all()` on Unix). Startup validates the primary registry's JSON and structured Win32 DACL before retiring `.tmp`/`.bak`. If the primary is missing, unreadable, corrupt, or fails ACL verification, startup stages and verifies `.bak` via `.recover.tmp` and only removes `.bak` after final primary validation. Runtime rollback or post-replace sync failures poison the live `DeviceRegistry` so stale authentication and mutations fail closed. Note: because unprivileged Windows directory handles cannot reliably `FlushFileBuffers`, this provides deterministic **process-crash recovery**, while full power-loss durability across arbitrary storage write caches remains an OS/hardware boundary.
    - **`LocalSystem` migration limitation**: When the controller runs as `LocalSystem`, `%LOCALAPPDATA%` points to the system profile rather than a prior interactive user's profile, so it cannot automatically discover a prior interactive user's legacy file. Operators migrating to a `LocalSystem` service should copy the legacy file to `%ProgramData%\Rustrict\enrolled_devices.json` (or run once interactively as Administrator) or pass `RUSTRICT_DEVICE_REGISTRY_PATH`.
  - Agent credentials are stored DPAPI-encrypted (`CryptProtectData`) with native Win32 `SetNamedSecurityInfoW` ACLs (no `icacls` shell-out) and transmitted via `X-Rustrict-Device-Id` + per-device Bearer token.

## 4. Session Security Research Lab (`crates/rustrict-session-lab`)

- Isolated loopback-only by default (`validate_bind_scope` rejects non-loopback unless `allow_lab_network=true`).
- **Real HTTPS in Hardened Profile**: Generates an ephemeral ECDSA P-256 X.509 v3 certificate (`tls_cert.rs`) and serves Axum over `tokio-rustls` (`https://127.0.0.1:<port>`), validated by `reqwest` with strict root-certificate pinning (no `danger_accept_invalid_certs`).
- Strictly accepts only `RUSTRICT_LAB_*` synthetic tokens and distinguishes server `Strict-Transport-Security` header presence from browser-level HSTS enforcement.

## 5. Capability Matrix

| Capability | Implemented | Unit Tested | Windows Verified | Physical 2nd Device | Notes / Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Gateway `Inspect` (IPv4 + IPv6) | Yes | Yes | Yes (dry-run + driver API) | Unverified | IPv6 is inspection-only (no bandwidth shaping) |
| Bounded Async `InspectionPipeline` | Yes | Yes | Yes | Unverified | Drops inspection copies on burst saturation; forwarding never blocks |
| Sequence-Aware TCP ClientHello + JA3/JA4 + ECH | Yes | Yes | Yes | Unverified | ECH hides real SNI (`EncryptedEch`) |
| QUIC v1 Initial SNI/ALPN | Yes | Yes | Yes | Unverified | Non-v1 QUIC reported as `UnsupportedVersion` |
| Windows IPv4/IPv6 TCP Process Attribution | Yes | Yes | Yes | N/A (local host) | Protected system PIDs reported in `attribution_warnings` |
| Windows UDP Process Attribution | Partial (`LocalBindingOnly`) | Yes | Yes | N/A | Remote UDP endpoints not fabricated |
| Windows DNS Client ETW | Yes | Yes | Yes (non-elevated fallback + schema) | N/A | Requires Administrator / Performance Log Users for live ETW |
| Session Security Lab (Real HTTPS + Replay) | Yes | Yes | Yes | N/A | Loopback-only synthetic `RUSTRICT_LAB_*` tokens |
| General TLS Decryption Proxy (Phase 7) | **Deferred** | No | No | No | Explicitly excluded from this milestone |
