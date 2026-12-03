use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Detailed metadata describing the detected router hardware and software identity
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterIdentity {
    pub ip: Ipv4Addr,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub firmware_version: Option<String>,
    pub hardware_version: Option<String>,
    pub serial_number: Option<String>,
    pub interface_name: Option<String>,
}

impl RouterIdentity {
    pub fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            manufacturer: None,
            model_name: None,
            model_number: None,
            firmware_version: None,
            hardware_version: None,
            serial_number: None,
            interface_name: None,
        }
    }

    pub fn display_summary(&self) -> String {
        let mfg = self.manufacturer.as_deref().unwrap_or("Unknown Vendor");
        let model = self.model_name.as_deref().unwrap_or("Unknown Model");
        let fw = self.firmware_version.as_deref().unwrap_or("Unknown FW");
        format!("{} {} (FW: {}) at {}", mfg, model, fw, self.ip)
    }
}

/// Target scope for an administrative policy
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyScope {
    /// Enforces policy globally across all devices on the network
    NetworkWide,
    /// Enforces policy selectively targeting specific client IPv4 addresses
    SpecificTargets(Vec<Ipv4Addr>),
}

impl fmt::Display for PolicyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkWide => write!(f, "Network-Wide (All Connected Devices)"),
            Self::SpecificTargets(targets) => {
                write!(f, "Selective ({} Device(s): {:?})", targets.len(), targets)
            }
        }
    }
}

impl PolicyScope {
    /// Determines whether two policy scopes overlap or conflict
    pub fn conflicts_with(&self, other: &PolicyScope) -> bool {
        match (self, other) {
            (PolicyScope::NetworkWide, _) | (_, PolicyScope::NetworkWide) => true,
            (PolicyScope::SpecificTargets(a), PolicyScope::SpecificTargets(b)) => {
                a.iter().any(|target_a| b.contains(target_a))
            }
        }
    }
}

/// Where a provider's rules sit in the packet path. This is what a provider can actually prove
/// about the router's own management plane; it is not an operator-selectable preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementScope {
    /// Rules live in the forward path (LAN→WAN transit) only. Packets addressed to the router
    /// itself — HTTP/HTTPS/SSH/REST management — are never matched, so the management plane
    /// survives by construction.
    ForwardPathOnly,
    /// Rules can also match traffic addressed to the router (input/management path), so
    /// management safety cannot be proven from the rule shape.
    IncludesManagementPath,
}

/// Derives `management_plane_safe` from the rule shape a provider applies and the target set,
/// instead of trusting a hardcoded constant.
///
/// Safety requires the provider's rules to live entirely in the forward path; a provider whose
/// rules can also match traffic addressed to the router itself can never prove management-plane
/// safety for any scope. Given that:
///
/// - Network-wide scope is safe (forward-path rules never match router-addressed traffic).
/// - Per-device scope is safe only when the target list is non-empty, the router's management
///   address is known (so it can be excluded) and no target names the router or an unspecified
///   ("any") address. An empty list is rejected rather than treated as vacuously safe.
pub fn management_plane_safe_for(
    enforcement: EnforcementScope,
    scope: &PolicyScope,
    router_management_ip: Ipv4Addr,
) -> bool {
    if enforcement != EnforcementScope::ForwardPathOnly {
        return false;
    }
    match scope {
        PolicyScope::NetworkWide => true,
        PolicyScope::SpecificTargets(targets) => {
            !router_management_ip.is_unspecified()
                && !targets.is_empty()
                && targets
                    .iter()
                    .all(|ip| !ip.is_unspecified() && *ip != router_management_ip)
        }
    }
}

/// Temporal duration for an administrative policy
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDuration {
    /// Temporary policy with a definitive duration before auto-recovery
    Temporary(Duration),
    /// Indefinite policy running until explicitly revoked by an administrator
    Indefinite,
}

impl fmt::Display for PolicyDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Temporary(d) => write!(f, "Temporary ({:.1} minutes)", d.as_secs_f64() / 60.0),
            Self::Indefinite => write!(f, "Indefinite (Manual Revocation Required)"),
        }
    }
}

/// Persistence requirement for an administrative policy
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyPersistence {
    /// Volatile policy discarded when the controller exits or router reboots
    VolatileSession,
    /// Persistent policy stored in router configuration (surviving reboots and controller shutdown)
    RouterPersistent,
}

impl fmt::Display for PolicyPersistence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VolatileSession => write!(
                f,
                "Volatile Session (Discarded on Controller Exit / Reboot)"
            ),
            Self::RouterPersistent => {
                write!(f, "Router Persistent (Committed to Router NVRAM / Storage)")
            }
        }
    }
}

/// Request parameters for computing an administrative dry-run operation plan or executing policy
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPlanRequest {
    pub scope: PolicyScope,
    pub duration: PolicyDuration,
    pub persistence: PolicyPersistence,
    #[serde(default)]
    pub target_macs: Vec<crate::types::MacAddress>,
}

impl OperationPlanRequest {
    pub fn new(
        scope: PolicyScope,
        duration: PolicyDuration,
        persistence: PolicyPersistence,
    ) -> Self {
        Self {
            scope,
            duration,
            persistence,
            target_macs: Vec::new(),
        }
    }

    pub fn with_macs(mut self, macs: Vec<crate::types::MacAddress>) -> Self {
        self.target_macs = macs;
        self
    }
}

/// Detailed dry-run operational plan outlining expected network effects without executing mutations
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPlan {
    pub provider_name: String,
    pub router_identity: RouterIdentity,
    pub target_scope: PolicyScope,
    pub target_count: usize,
    pub duration: PolicyDuration,
    pub persistence: PolicyPersistence,
    pub discovered_services: Vec<String>,
    pub supported_capabilities: Vec<String>,
    pub unsupported_capabilities: Vec<String>,
    pub required_auth: String,
    pub auth_established: bool,
    pub expected_wan_impact: String,
    pub expected_lan_impact: String,
    pub management_plane_safe: bool,
    pub recovery_mechanism: String,
    pub uncertainties_and_risks: Vec<String>,
    pub is_dry_run: bool,
}

/// Detailed lifecycle state of a router-enforced administrative policy
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PolicyLifecycleState {
    Planned,
    PendingApplication,
    #[default]
    Active,
    ExpiredPendingRecovery,
    RecoveryInProgress,
    Recovered,
    Failed(String),
    PartialFailure {
        applied_targets: Vec<String>,
        failed_target: String,
        rollback_errors: Vec<String>,
    },
    Unknown,
}

impl fmt::Display for PolicyLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Planned => write!(f, "PLANNED"),
            Self::PendingApplication => write!(f, "PENDING APPLICATION"),
            Self::Active => write!(f, "ACTIVE"),
            Self::ExpiredPendingRecovery => write!(f, "EXPIRED (Pending Recovery)"),
            Self::RecoveryInProgress => write!(f, "RECOVERY IN PROGRESS"),
            Self::Recovered => write!(f, "RECOVERED"),
            Self::Failed(err) => write!(f, "FAILED: {}", err),
            Self::PartialFailure {
                applied_targets,
                failed_target,
                rollback_errors,
            } => {
                if rollback_errors.is_empty() {
                    write!(
                        f,
                        "PARTIAL FAILURE (Rolled back): target {} failed, {} prior targets rolled back",
                        failed_target,
                        applied_targets.len()
                    )
                } else {
                    write!(
                        f,
                        "CRITICAL PARTIAL FAILURE: target {} failed; ROLLBACK FAILED for {} target(s): {:?}",
                        failed_target,
                        rollback_errors.len(),
                        rollback_errors
                    )
                }
            }
            Self::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Status of an active policy currently registered on the router
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePolicyStatus {
    pub policy_id: String,
    pub scope: PolicyScope,
    pub applied_at_unix: u64,
    pub expires_at_unix: Option<u64>,
    pub is_persistent: bool,
    pub enforcement_point: String,
    #[serde(default)]
    pub autonomous_recovery: bool,
    #[serde(default)]
    pub lifecycle_state: PolicyLifecycleState,
    #[serde(default)]
    pub provider_name: Option<String>,
    #[serde(default)]
    pub router_identity: Option<String>,
    #[serde(default)]
    pub recovery_mechanism: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl ActivePolicyStatus {
    pub fn new(
        policy_id: impl Into<String>,
        scope: PolicyScope,
        applied_at_unix: u64,
        expires_at_unix: Option<u64>,
        is_persistent: bool,
        enforcement_point: impl Into<String>,
        autonomous_recovery: bool,
    ) -> Self {
        Self {
            policy_id: policy_id.into(),
            scope,
            applied_at_unix,
            expires_at_unix,
            is_persistent,
            enforcement_point: enforcement_point.into(),
            autonomous_recovery,
            lifecycle_state: PolicyLifecycleState::Active,
            provider_name: None,
            router_identity: None,
            recovery_mechanism: None,
            last_error: None,
        }
    }

    pub fn with_provider(mut self, name: impl Into<String>) -> Self {
        self.provider_name = Some(name.into());
        self
    }

    pub fn with_router_identity(mut self, identity: impl Into<String>) -> Self {
        self.router_identity = Some(identity.into());
        self
    }

    pub fn with_recovery_mechanism(mut self, mechanism: impl Into<String>) -> Self {
        self.recovery_mechanism = Some(mechanism.into());
        self
    }

    pub fn with_state(mut self, state: PolicyLifecycleState) -> Self {
        self.lifecycle_state = state;
        self
    }

    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.last_error = Some(error.into());
        self
    }

    pub fn is_expired(&self, current_unix: u64) -> bool {
        if let Some(exp) = self.expires_at_unix {
            current_unix >= exp
        } else {
            false
        }
    }
}

/// Strongly typed errors encountered during router administrative discovery or operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    UnsupportedOperation(String),
    AuthenticationFailed(String),
    SessionExpired(String),
    IdentityMismatch(String),
    Timeout(String),
    CommunicationError(String),
    ScopeViolation(String),
    LockoutPrevented(String),
    DuplicatePolicy(String),
    PolicyNotFound(String),
    TransactionFailed(String),
    RollbackFailed {
        applied_targets: Vec<String>,
        failed_target: String,
        original_error: String,
        rollback_errors: Vec<String>,
    },
    SecurityViolation(String),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedOperation(msg) => write!(f, "Unsupported Operation: {}", msg),
            Self::AuthenticationFailed(msg) => write!(f, "Authentication Failed: {}", msg),
            Self::SessionExpired(msg) => write!(f, "Session Expired: {}", msg),
            Self::IdentityMismatch(msg) => write!(f, "Router Identity Mismatch: {}", msg),
            Self::Timeout(msg) => write!(f, "Operation Timed Out: {}", msg),
            Self::CommunicationError(msg) => write!(f, "Communication Error: {}", msg),
            Self::ScopeViolation(msg) => write!(f, "Scope Violation: {}", msg),
            Self::LockoutPrevented(msg) => write!(f, "Lockout Prevented: {}", msg),
            Self::DuplicatePolicy(msg) => write!(f, "Duplicate Policy: {}", msg),
            Self::PolicyNotFound(msg) => write!(f, "Policy Not Found: {}", msg),
            Self::TransactionFailed(msg) => write!(f, "Transaction Failed: {}", msg),
            Self::RollbackFailed {
                applied_targets,
                failed_target,
                original_error,
                rollback_errors,
            } => {
                write!(
                    f,
                    "CRITICAL: Transaction failed for target '{}' ({}) AND rollback failed for {} target(s): {:?}. Manual verification required on physical router for applied targets: {:?}",
                    failed_target,
                    original_error,
                    rollback_errors.len(),
                    rollback_errors,
                    applied_targets
                )
            }
            Self::SecurityViolation(msg) => write!(f, "Security Violation: {}", msg),
        }
    }
}

impl std::error::Error for AdminError {}

impl AdminError {
    /// Determines whether this error represents an ambiguous mutation outcome
    /// where the request may have reached the router but completion evidence was lost.
    pub fn is_ambiguous_outcome(&self) -> bool {
        match self {
            Self::Timeout(_) | Self::CommunicationError(_) => true,
            Self::TransactionFailed(msg) => {
                let lower = msg.to_ascii_lowercase();
                (lower.contains("timeout")
                    || lower.contains("timed out")
                    || lower.contains("communication error")
                    || lower.contains("recv failure")
                    || lower.contains("connection was aborted")
                    || lower.contains("connection reset")
                    || lower.contains("empty reply")
                    || lower.contains("uncertain")
                    || lower.contains("unknown outcome"))
                    && !lower.contains("curl not found")
                    && !lower.contains("temporary payload file")
            }
            _ => false,
        }
    }
}

/// Semantic classification of administrative operations to control retry safety and outcome uncertainty
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperationSemantics {
    /// Safe, repeatable read-only query or status check
    ReadOnly,
    /// State-changing mutation that alters firewall rules, access lists, or router settings
    StateChanging,
    /// Unclassified or ambiguous operation; fails closed with zero retries
    Unknown,
}

impl OperationSemantics {
    /// Maximum allowed execution attempts for this operation type.
    /// Mutations and unknown operations are strictly single-attempt (zero automatic retries).
    pub fn max_attempts(&self) -> usize {
        match self {
            Self::ReadOnly => 2,
            Self::StateChanging | Self::Unknown => 1,
        }
    }

    /// Whether this operation is permitted to retry on transient connection failure.
    pub fn allows_retry(&self) -> bool {
        self.max_attempts() > 1
    }
}

impl fmt::Display for OperationSemantics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnly => write!(f, "ReadOnly"),
            Self::StateChanging => write!(f, "StateChanging"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

#[cfg(test)]
mod management_plane_safety_tests {
    use super::*;

    #[test]
    fn empty_target_list_is_not_vacuously_safe() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let empty = PolicyScope::SpecificTargets(Vec::new());
        assert!(!management_plane_safe_for(
            EnforcementScope::ForwardPathOnly,
            &empty,
            router
        ));
    }

    #[test]
    fn unspecified_target_is_not_safe() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let any = PolicyScope::SpecificTargets(vec![Ipv4Addr::UNSPECIFIED]);
        assert!(!management_plane_safe_for(
            EnforcementScope::ForwardPathOnly,
            &any,
            router
        ));
    }

    #[test]
    fn ordinary_target_with_known_router_is_safe() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let target = PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 50)]);
        assert!(management_plane_safe_for(
            EnforcementScope::ForwardPathOnly,
            &target,
            router
        ));
    }
}
