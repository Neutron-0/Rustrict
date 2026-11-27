//! 802.11 Wireless Frame Parsing & Dissection Modules
//!
//! Under Architectural Decision D3 (see `docs/DECISIONS.md`), active offensive 802.11 transmission
//! (raw deauth injection, PMKID attacks) is deprecated and completely decoupled from the production
//! runtime and CLI REPL to avoid legal liabilities and ensure focus on defensive traffic control.
//!
//! The parser types and frame inspection routines here are retained strictly for passive
//! blue-team intrusion detection, sensor telemetry, and offline hermetic tests.

pub mod deauth;
pub mod frame;
pub mod handshake;
pub mod radiotap;

pub use deauth::{craft_bidirectional_deauth, craft_deauth_frame};
pub use frame::{Dot11Frame, FrameType, ManagementSubtype};
pub use handshake::{inspect_eapol_key, is_eapol_frame, WpaHandshakeEvent};
pub use radiotap::RadiotapHeader;
