# Rustrict — Advanced Network Intelligence, Endpoint Correlation & Session Security Lab

## 1. Gateway `Inspect` Policy (Tier A)

Rustrict separates traffic observation from bandwidth shaping/blocking:

- `inspect <id|ip|all>` enrolls explicitly authorized in-scope devices into WinDivert `NETWORK_FORWARD` inspection without applying a bandwidth cap or dropping packets.
- `uninspect <id|ip|all>` removes the device from the inspection filter while preserving any active `limit` or `block` rules.
- When no `rules`, `fault_profiles`, or `inspected_hosts` remain, WinDivert closes (`build_target_filter(&[]) == "false"`).
- Packet forwarding never blocks on protocol dissection: incoming IPv4 packets are handed off via non-blocking `try_enqueue` to a bounded `InspectionPipeline` (`2048`-packet `sync_channel` with `catch_unwind` panic recovery and saturation drop counters).

## 2. Gateway Protocol Intelligence & Honest Limitations

- **DNS (`src/monitor/dns_dissector.rs`)**: Parses UDP/53 queries and responses (RFC 1035 compressed labels with loop guard, A/AAAA/CNAME records). Encrypted DNS (DoH/DoT) cannot be decrypted at the gateway and is reported as `Encrypted`.
- **TLS (`src/monitor/tls_sni.rs`)**: Reassembles fragmented TCP ClientHellos (`TcpHandshakeReassembler`, bounded per-flow memory and idle timeout, duplicate-event suppression), extracts SNI, ALPN, `supported_versions`, ECH presence (`SniStatus::EncryptedEch`), JA3, and JA4.
- **QUIC (`src/monitor/quic.rs`)**: Decrypts RFC 9001 QUIC v1 (`0x00000001`) Initial CRYPTO frames to extract ClientHello SNI, ALPN (`h3`), and `q13d...` JA4 fingerprints. Unsupported QUIC versions are reported honestly as `UnsupportedVersion` without fabricating SNI.
- **App Classifier (`src/monitor/app_classifier.rs`)**: Correlates DNS, SNI, ALPN, JA4, optional ASN/endpoint process, and flow patterns with explicit `ConfidenceLevel` (`High` / `Medium` / `Low` / `Unknown`) and supporting evidence. Never infers private messages, prompts, or passwords.

## 3. Authorized Endpoint Agent (`crates/rustrict-agent`)

- **Process-to-Socket Attribution**: Uses Windows IP Helper APIs (`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIpAddrTable`) and `QueryFullProcessImageNameW`. Protected/exited PIDs are reported honestly via `attribution_warnings`.
- **Windows DNS Client ETW**: Subscribes to `Microsoft-Windows-DNS-Client` (`{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`) when elevated, surfacing OS-observed DNS lookups even when DoH is active (without claiming to decrypt DoH wire packets).
- **Per-Device Enrollment**: Replaced shared-secret trust with per-device tokens (`POST /api/devices/enroll`, `/rotate`, `/revoke`), SHA-256 hashed server-side (`DeviceRegistry`) and DPAPI-protected (`CryptProtectData`) client-side (`rustrict-agent --enroll <id> <token>`).
- **Privacy Controls**: `RUSTRICT_COLLECT_APP_ACTIVITY=0` disables process/socket/ETW collection. Form contents, clipboard, cookies, and passwords are never collected.

## 4. Session Security Research Lab (`crates/rustrict-session-lab`)

- Isolated loopback-only by default (`validate_bind_scope` rejects non-loopback unless `allow_lab_network=true`).
- Strictly accepts only `RUSTRICT_LAB_*` synthetic tokens and never connects to third-party services.
- Disabled until explicitly triggered via `POST /api/lab/run` (`Insecure` vs `Hardened` profile) and stopped via `POST /api/lab/stop`.

## 5. Phase 7 — Future TLS Proxy Extension Point (Not Implemented)

A general TLS interception proxy is **explicitly deferred** and **not implemented** in this milestone. A future isolated laboratory-only integration would require:

1. **Explicit Opt-In Scope**: A per-device `LabTlsInspect` flag restricted to managed test devices with an operator-installed Lab Root CA—never global LAN interception.
2. **WinDivert Redirection**: `WINDIVERT_LAYER_NETWORK_FORWARD` / `LOCAL_REDIRECT` forwarding TCP/443 for enrolled test IPs into a `tokio-rustls` + `rcgen` proxy module (`src/proxy/`).
3. **Compatibility & Hard Limitations**: Mobile/desktop apps with Certificate Pinning, mTLS, or E2EE (e.g., Instagram E2EE DMs) will still fail or remain opaque at the transport boundary.
