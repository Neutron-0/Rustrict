pub mod auditor;
pub mod proxy;
pub mod replay;
pub mod target;
pub mod tls_cert;

pub use auditor::{audit_lab_interaction, redact_synthetic_tokens, LabFinding, LabSeverity};
pub use proxy::{
    redact_header_pair, start_lab_inspection_proxy, LabInspectedExchange, LabInspectionProxyConfig,
    LabInspectionProxyHandle, LabProxyCapabilities,
};
pub use replay::{run_lab_simulation, LabLifecycleEvent, LabRunReport};
pub use target::{
    start_synthetic_target, start_synthetic_target_with_config, validate_bind_scope, LabBindConfig,
    LabProfile, LabTargetConfig, SyntheticTargetHandle, SYNTHETIC_TOKEN_PREFIX,
};
