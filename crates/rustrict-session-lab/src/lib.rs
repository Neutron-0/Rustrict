pub mod auditor;
pub mod replay;
pub mod target;
pub mod tls_cert;

pub use auditor::{audit_lab_interaction, redact_synthetic_tokens, LabFinding, LabSeverity};
pub use replay::{run_lab_simulation, LabLifecycleEvent, LabRunReport};
pub use target::{
    validate_bind_scope, LabBindConfig, LabProfile, SyntheticTargetHandle, SYNTHETIC_TOKEN_PREFIX,
};
