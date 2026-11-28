# Architectural & Product Decisions (ADR)

## D1: Disposition of Experimental / Unverified CLI Commands
- **Decision:** Delete fabricated security results (`lab-sim`) and synthetic data generators (`attack-graph` mock data, fake flow injection).
- **Rationale:** Fabricated security results (e.g., claiming detection by blue team when no traffic was generated or analyzed) constitute a severe credibility and safety defect. Real capabilities must produce observable side-effects or return explicit status.
- **Implementation:**
  - `lab-sim`: Removed from CLI.
  - `attack-graph`: Generated only from real active scan inventory; synthetic placeholder graphs removed.
  - `resilience`: Real Windows `netsh` static ARP pinning executed via `apply_windows_neighbor_lock`. Fails closed if privileges or commands fail.
  - `tunnel`: Clearly designated as experimental UDP heartbeat probe rather than a virtual network tunnel adapter, or removed.
  - `flows`: Sourced strictly from live WinDivert 5-tuple observations.
  - `alerts`: Sourced strictly from active scan findings and real intrusion sensor evaluations.
  - Dispatch-only tests asserting non-behavior in `test_cli_expansion.rs` removed or replaced with real behavioral assertions.

## D2: Fate of the REST & WebSocket API Server
- **Decision:** Retain the server, but contain and harden it: bind strictly to loopback (`127.0.0.1`), enforce mandatory bearer token authentication on all HTTP endpoints and WebSocket upgrades, validate `Origin`, enforce `DefaultBodyLimit` (64 KiB), reject arbitrary JSON injection, and link `AppState` directly to the live engine host inventory.
- **Rationale:** An unauthenticated API listening on `0.0.0.0` allows remote network peers to manipulate or inject telemetry into local dashboards.

## D3: Fate of Wireless and Dead Modules
- **Decision:** Deprecate unguardrailed offensive raw 802.11 deauth/handshake routines from public command surface. Wire active defense sensors (`DnsAnomalyEngine`, `ArpSpoofDetector`) into the live `alerts` command.

## D4: License & Third-Party Notices
- **Decision:** Preserve repository license terms while adding comprehensive `THIRD_PARTY_NOTICES.md` covering the LGPL-3.0 WinDivert binary distribution requirements and Npcap terms.

## D5: Router Emulation Matrix & Single-Machine Emulation Boundary
- **Decision:** All router provider unit and integration tests run against hermetic, deterministic in-memory mock emulators (`tests/support/router_emulator`). Real physical production router hardware tests (Fritz!Box, MikroTik, UniFi, OpenWrt) require explicit network access and authentication. In router-lab mode, `mock` provider is strictly prohibited from recording simulated results as physical validation.
- **Rationale:** Ensures hermetic, zero-side-effect testability in CI and air-gapped environments while preventing simulated artifacts from being falsely presented as hardware-verified evidence.

## D6: IPv4 and IPv6 Traffic Boundary
- **Decision:** Rustrict's traffic shaping, rate-limiting, and packet diversion engines strictly target IPv4 layer 2/3 traffic. IPv6 traffic (`version != 4`) and short raw frames (< 20 bytes) are explicitly passed through unchanged without packet drops or corruption.
- **Rationale:** Prevents unintended disruption to dual-stack host communications while scoping enforcement strictly to the IPv4 address space managed by the local operator. Dual-stack networks must deploy router-level IPv6 policies for complete network-wide enforcement.

## Target Platform & Privilege Model
- **Platform:** Windows 10 and Windows 11 (x86_64).
- **MSRV:** Rust 1.88.0.
- **Privilege Model:** Elevated Administrator context is required for packet capture/injection, WinDivert driver management, and Netsh interface neighbor pinning.
