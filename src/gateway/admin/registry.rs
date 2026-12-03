use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::gateway::admin::capabilities::{CapabilityClassification, RouterCapabilityMatrix};
use crate::gateway::admin::plan::{
    ActivePolicyStatus, AdminError, OperationPlan, OperationPlanRequest, PolicyDuration,
    PolicyLifecycleState, PolicyScope, RouterIdentity,
};
use crate::gateway::admin::provider::RouterAdminProvider;

/// Metadata describing a registered router administration provider
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDescriptor {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub protocols: String,
    pub default_port: u16,
    pub description: String,
    pub autonomous_recovery_support: String,
    pub capabilities: RouterCapabilityMatrix,
}

impl ProviderDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        vendor: impl Into<String>,
        protocols: impl Into<String>,
        default_port: u16,
        description: impl Into<String>,
        autonomous_recovery_support: impl Into<String>,
        capabilities: RouterCapabilityMatrix,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            vendor: vendor.into(),
            protocols: protocols.into(),
            default_port,
            description: description.into(),
            autonomous_recovery_support: autonomous_recovery_support.into(),
            capabilities,
        }
    }
}

/// Currently active router connection details
#[derive(Clone)]
pub struct ActiveConnection {
    pub provider_id: String,
    pub provider: Arc<dyn RouterAdminProvider>,
    pub endpoint: String,
    pub identity: RouterIdentity,
    pub last_contact_unix: u64,
}

/// Status summary of the central router registry connection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryStatus {
    pub is_connected: bool,
    pub provider_id: Option<String>,
    pub provider_name: Option<String>,
    pub endpoint: Option<String>,
    pub verified_identity: Option<RouterIdentity>,
    pub is_authenticated: bool,
    pub last_contact_unix: Option<u64>,
}

/// Centralized registry for router administration providers.
///
/// Dispatches administrative commands to explicitly selected, authenticated
/// providers while enforcing lockout prevention, scope validation, duplicate
/// policy rejection, and safe disconnection semantics.
#[derive(Clone)]
pub struct RouterRegistry {
    gateway_ip: Ipv4Addr,
    controller_ip: Arc<RwLock<Option<Ipv4Addr>>>,
    descriptors: Arc<RwLock<HashMap<String, ProviderDescriptor>>>,
    active_connection: Arc<RwLock<Option<ActiveConnection>>>,
    /// Whether the `mock` provider is registered *and* connectable. Captured once at
    /// construction so the `connect` guard agrees with the registration decision instead of
    /// re-reading the environment, which could contradict an explicit `with_mock_policy` choice.
    mock_allowed: bool,
}

/// Environment variable that explicitly opts into the mock router provider outside of
/// test/lab environments. Values `1`, `true` or `yes` (case-insensitive, trimmed) enable it.
pub const MOCK_PROVIDER_OPT_IN_ENV: &str = "RUSTRICT_ALLOW_MOCK_PROVIDER";

/// Pure decision function for whether the mock router provider may be registered.
///
/// It is allowed in test binaries (`cfg!(test)` or a binary located under
/// `target/<profile>/deps/`) or when the operator explicitly opts in via
/// `RUSTRICT_ALLOW_MOCK_PROVIDER`.
pub fn mock_provider_gate(test_binary: bool, opt_in: Option<&str>) -> bool {
    if test_binary {
        return true;
    }
    match opt_in {
        Some(raw) => {
            let v = raw.trim().to_ascii_lowercase();
            v == "1" || v == "true" || v == "yes"
        }
        None => false,
    }
}

/// Returns whether the mock router provider is permitted in the current environment.
pub fn mock_provider_allowed() -> bool {
    let test_binary = cfg!(test) || crate::gateway::admin::engine::running_under_cargo_test();
    mock_provider_gate(
        test_binary,
        std::env::var(MOCK_PROVIDER_OPT_IN_ENV).ok().as_deref(),
    )
}

impl RouterRegistry {
    /// Creates a new router registry initialized with all supported built-in providers
    pub fn new(gateway_ip: Ipv4Addr) -> Self {
        Self::with_mock_policy(gateway_ip, mock_provider_allowed())
    }

    /// Creates a new router registry, explicitly controlling whether the mock provider is
    /// registered and connectable. Primarily used by tests and lab tooling.
    pub fn with_mock_policy(gateway_ip: Ipv4Addr, allow_mock: bool) -> Self {
        let registry = Self {
            gateway_ip,
            controller_ip: Arc::new(RwLock::new(None)),
            descriptors: Arc::new(RwLock::new(HashMap::new())),
            active_connection: Arc::new(RwLock::new(None)),
            mock_allowed: allow_mock,
        };

        registry.register_builtin_providers(allow_mock);
        registry
    }

    /// Sets the controller host IP for lockout prevention checks
    pub fn set_controller_ip(&self, ip: Ipv4Addr) {
        *self.controller_ip.write().unwrap() = Some(ip);
    }

    /// Registers a provider descriptor
    pub fn register_descriptor(&self, descriptor: ProviderDescriptor) {
        let mut descs = self.descriptors.write().unwrap();
        descs.insert(descriptor.id.clone(), descriptor);
    }

    /// Lists all registered provider descriptors sorted by ID
    pub fn list_providers(&self) -> Vec<ProviderDescriptor> {
        let descs = self.descriptors.read().unwrap();
        let mut list: Vec<ProviderDescriptor> = descs.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Retrieves a provider descriptor by ID
    pub fn get_descriptor(&self, id: &str) -> Option<ProviderDescriptor> {
        let descs = self.descriptors.read().unwrap();
        descs.get(id).cloned()
    }

    /// Returns the currently active connection status
    pub fn get_status(&self) -> RegistryStatus {
        let guard = self.active_connection.read().unwrap();
        if let Some(conn) = guard.as_ref() {
            RegistryStatus {
                is_connected: true,
                provider_id: Some(conn.provider_id.clone()),
                provider_name: Some(conn.provider.name().to_string()),
                endpoint: Some(conn.endpoint.clone()),
                verified_identity: Some(conn.identity.clone()),
                is_authenticated: conn.provider.is_authenticated(),
                last_contact_unix: Some(conn.last_contact_unix),
            }
        } else {
            RegistryStatus {
                is_connected: false,
                provider_id: None,
                provider_name: None,
                endpoint: None,
                verified_identity: None,
                is_authenticated: false,
                last_contact_unix: None,
            }
        }
    }

    /// Updates the last successful contact timestamp on the active connection
    pub fn touch_contact(&self) {
        if let Some(conn) = self.active_connection.write().unwrap().as_mut() {
            conn.last_contact_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
        }
    }

    /// Checks if a router provider is currently connected
    pub fn is_connected(&self) -> bool {
        self.active_connection.read().unwrap().is_some()
    }

    /// Retrieves the ID of the currently active provider
    pub fn active_provider_id(&self) -> Option<String> {
        self.active_connection
            .read()
            .unwrap()
            .as_ref()
            .map(|c| c.provider_id.clone())
    }

    /// Retrieves the active provider reference
    pub fn active_provider(&self) -> Option<Arc<dyn RouterAdminProvider>> {
        self.active_connection
            .read()
            .unwrap()
            .as_ref()
            .map(|c| c.provider.clone())
    }

    /// Connects and verifies an authenticated router provider
    pub fn connect(
        &self,
        provider_id: &str,
        provider: Arc<dyn RouterAdminProvider>,
        endpoint: impl Into<String>,
    ) -> Result<RouterIdentity, AdminError> {
        let ep = endpoint.into();
        // Verify provider descriptor exists
        // Mock provider is never connectable in a registry that did not allow it, even if a
        // descriptor was registered manually. This must use the registry's own decision rather
        // than re-reading the environment: `with_mock_policy(ip, true)` promises a connectable
        // mock provider, and a default registry keeps the environment-wide gate.
        if provider_id == "mock" && !self.mock_allowed {
            return Err(AdminError::UnsupportedOperation(format!(
                "Mock router provider is disabled in this environment. Set {}=1 to enable it for testing/lab use.",
                MOCK_PROVIDER_OPT_IN_ENV
            )));
        }

        let desc = {
            let descs = self.descriptors.read().unwrap();
            descs.get(provider_id).cloned().ok_or_else(|| {
                AdminError::UnsupportedOperation(format!(
                    "Unrecognized provider ID '{}'. Use 'router providers' to list supported providers.",
                    provider_id
                ))
            })?
        };

        if provider_id != "mock" && provider.name().contains("Mock") {
            return Err(AdminError::UnsupportedOperation(format!(
                "Cannot connect mock provider '{}' under non-mock descriptor '{}'",
                provider.name(),
                provider_id
            )));
        }

        // Query and verify router identity
        let identity = provider.detect_identity()?;

        // A provider that can resolve identity but not authenticate must never be registered:
        // every later operation would otherwise run against an unverified administrative session.
        if !provider.is_authenticated() {
            return Err(AdminError::AuthenticationFailed(format!(
                "Router provider '{}' did not establish an authenticated administrative session; refusing to connect. Verify credentials and retry.",
                desc.id
            )));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut guard = self.active_connection.write().unwrap();
        *guard = Some(ActiveConnection {
            provider_id: desc.id,
            provider,
            endpoint: ep,
            identity: identity.clone(),
            last_contact_unix: now,
        });

        Ok(identity)
    }

    /// Cleanly disconnects the active provider without falling back to another provider or ARP poisoning
    pub fn disconnect(&self) {
        let mut guard = self.active_connection.write().unwrap();
        *guard = None;
    }

    /// Rejects a successful read or policy operation when the provider's administrative session
    /// is no longer authenticated, so stale or unauthenticated data cannot drive safety decisions
    /// and a lapsed session cannot report a mutation it did not perform.
    fn require_authenticated_session(conn: &ActiveConnection) -> Result<(), AdminError> {
        if conn.provider.is_authenticated() {
            Ok(())
        } else {
            Err(AdminError::AuthenticationFailed(format!(
                "Active router provider '{}' is not authenticated; reconnect before using this router session.",
                conn.provider_id
            )))
        }
    }

    /// Validates that target scope does not isolate the controller or router management plane
    pub fn validate_scope_safety(&self, scope: &PolicyScope) -> Result<(), AdminError> {
        let controller_ip = *self.controller_ip.read().unwrap();
        // The connected router's verified address is authoritative for lockout prevention:
        // `gateway_ip` comes from the local route table and can be stale or name a different
        // device than the one being administered (secondary management IP, NAT, VLAN).
        let router_management_ip = self
            .active_connection
            .read()
            .unwrap()
            .as_ref()
            .map(|conn| conn.identity.ip)
            // An unspecified identity means "not known", which must not match anything.
            .filter(|ip| !ip.is_unspecified());
        match scope {
            PolicyScope::SpecificTargets(targets) => {
                // An empty target list is not a safe no-op: it reaches the provider with no
                // address to protect, and the derivation cannot prove anything about it.
                if targets.is_empty() {
                    return Err(AdminError::ScopeViolation(
                        "Target list cannot be empty for per-device access policy.".into(),
                    ));
                }
                for target in targets {
                    // 0.0.0.0 expands to "any address" in iptables/ipset rules, which includes
                    // the router's own management plane.
                    if target.is_unspecified() {
                        return Err(AdminError::LockoutPrevented(format!(
                            "Target IP '{}' is unspecified and matches any address, including the router management plane; operation halted to prevent administrative lockout",
                            target
                        )));
                    }
                    if *target == self.gateway_ip {
                        return Err(AdminError::LockoutPrevented(format!(
                            "Target IP '{}' matches the router gateway management interface ({}); operation halted to prevent administrative lockout",
                            target, self.gateway_ip
                        )));
                    }
                    if router_management_ip == Some(*target) {
                        return Err(AdminError::LockoutPrevented(format!(
                            "Target IP '{}' matches the connected router's verified management address; operation halted to prevent administrative lockout",
                            target
                        )));
                    }
                    if let Some(ctrl_ip) = controller_ip {
                        if *target == ctrl_ip {
                            return Err(AdminError::LockoutPrevented(format!(
                                "Target IP '{}' matches the controller host IP ({}); operation halted to prevent controller isolation",
                                target, ctrl_ip
                            )));
                        }
                    }
                }
            }
            PolicyScope::NetworkWide => {
                // Network-wide policies are verified by individual providers to preserve intra-LAN management access
            }
        }
        Ok(())
    }

    /// Checks if a policy for the requested scope is already active, rejecting duplicates
    pub fn check_duplicate_policy(&self, scope: &PolicyScope) -> Result<(), AdminError> {
        if let Some(conn) = self.active_connection.read().unwrap().as_ref() {
            let active_policies = conn.provider.query_active_policies()?;
            // A duplicate verdict is only meaningful if the session that produced the policy list
            // is still authenticated; `apply_policy` relies on this immediately before mutating.
            Self::require_authenticated_session(conn)?;
            for p in active_policies {
                if &p.scope == scope && p.lifecycle_state == PolicyLifecycleState::Active {
                    return Err(AdminError::DuplicatePolicy(format!(
                        "A policy for scope '{}' is already active on the router (policy ID: '{}'); duplicate operation rejected to avoid redundant rules",
                        scope, p.policy_id
                    )));
                }
            }
        }
        Ok(())
    }

    fn register_builtin_providers(&self, allow_mock: bool) {
        // 1. OpenWrt HTTP JSON-RPC
        self.register_descriptor(ProviderDescriptor::new(
            "openwrt-http",
            "OpenWrt (HTTP/HTTPS JSON-RPC ubus)",
            "OpenWrt",
            "JSON-RPC 2.0 over HTTP/HTTPS (uhttpd / rpcd)",
            80,
            "Administrative integration for OpenWrt via ubus JSON-RPC API. Controls iptables/nftables firewall chains.",
            "Full (crond watchdog script autonomous recovery)",
            RouterCapabilityMatrix {
                read_only_discovery: CapabilityClassification::Implemented,
                host_inventory: CapabilityClassification::Implemented,
                device_identification_interface_type: CapabilityClassification::Implemented,
                ipv4_policy_enforcement: CapabilityClassification::Implemented,
                ipv6_policy_enforcement: CapabilityClassification::Implemented,
                per_device_access_policy: CapabilityClassification::Implemented,
                network_wide_access_policy: CapabilityClassification::Implemented,
                authenticated_admin_interfaces: CapabilityClassification::Implemented,
                timed_policy_auto_recovery: CapabilityClassification::Implemented,
                persistence_after_app_exit: CapabilityClassification::Implemented,
                persistence_after_host_shutdown: CapabilityClassification::Implemented,
            },
        ));

        // 2. OpenWrt SSH CLI
        self.register_descriptor(ProviderDescriptor::new(
            "openwrt-ssh",
            "OpenWrt (SSH CLI Transport)",
            "OpenWrt",
            "SSH over TCP",
            22,
            "Administrative integration for OpenWrt using secure shell commands. Manages uci firewall rules and crond watchdog directly.",
            "Full (crond watchdog script autonomous recovery)",
            RouterCapabilityMatrix {
                read_only_discovery: CapabilityClassification::Implemented,
                host_inventory: CapabilityClassification::Implemented,
                device_identification_interface_type: CapabilityClassification::Implemented,
                ipv4_policy_enforcement: CapabilityClassification::Implemented,
                ipv6_policy_enforcement: CapabilityClassification::Implemented,
                per_device_access_policy: CapabilityClassification::Implemented,
                network_wide_access_policy: CapabilityClassification::Implemented,
                authenticated_admin_interfaces: CapabilityClassification::Implemented,
                timed_policy_auto_recovery: CapabilityClassification::Implemented,
                persistence_after_app_exit: CapabilityClassification::Implemented,
                persistence_after_host_shutdown: CapabilityClassification::Implemented,
            },
        ));

        // 3. MikroTik RouterOS REST
        self.register_descriptor(ProviderDescriptor::new(
            "mikrotik-rest",
            "MikroTik RouterOS (REST API)",
            "MikroTik",
            "HTTPS REST API (RouterOS v7.1+)",
            443,
            "Administrative integration for MikroTik RouterOS v7 via native REST interface. Manages /ip/firewall/filter.",
            "Full (/system/scheduler and /system/script autonomous watchdog)",
            RouterCapabilityMatrix {
                read_only_discovery: CapabilityClassification::Implemented,
                host_inventory: CapabilityClassification::Implemented,
                device_identification_interface_type: CapabilityClassification::Implemented,
                ipv4_policy_enforcement: CapabilityClassification::Implemented,
                ipv6_policy_enforcement: CapabilityClassification::NotImplemented,
                per_device_access_policy: CapabilityClassification::Implemented,
                network_wide_access_policy: CapabilityClassification::Implemented,
                authenticated_admin_interfaces: CapabilityClassification::Implemented,
                timed_policy_auto_recovery: CapabilityClassification::Implemented,
                persistence_after_app_exit: CapabilityClassification::Implemented,
                persistence_after_host_shutdown: CapabilityClassification::Implemented,
            },
        ));

        // 4. AVM FRITZ!Box TR-064
        self.register_descriptor(ProviderDescriptor::new(
            "avm-tr064",
            "AVM FRITZ!Box (TR-064 SOAP)",
            "AVM",
            "TR-064 SOAP over HTTP/HTTPS",
            49000,
            "Administrative integration for AVM FRITZ!Box routers via standardized TR-064 services (X_AVM-DE_HostFilter). IPv4 only.",
            "Unsupported (FRITZ!OS lacks router-resident autonomous scheduler)",
            RouterCapabilityMatrix {
                read_only_discovery: CapabilityClassification::Implemented,
                host_inventory: CapabilityClassification::Implemented,
                device_identification_interface_type: CapabilityClassification::Implemented,
                ipv4_policy_enforcement: CapabilityClassification::Implemented,
                ipv6_policy_enforcement: CapabilityClassification::NotImplemented,
                per_device_access_policy: CapabilityClassification::Implemented,
                network_wide_access_policy: CapabilityClassification::Implemented,
                authenticated_admin_interfaces: CapabilityClassification::Implemented,
                timed_policy_auto_recovery: CapabilityClassification::NotImplemented,
                persistence_after_app_exit: CapabilityClassification::Implemented,
                persistence_after_host_shutdown: CapabilityClassification::Implemented,
            },
        ));

        // 5. Ubiquiti UniFi Network REST
        self.register_descriptor(ProviderDescriptor::new(
            "unifi-rest",
            "Ubiquiti UniFi Network (REST API)",
            "Ubiquiti",
            "HTTPS REST API (UniFi Controller / Cloud Gateway v7+ / v8+)",
            8443,
            "Administrative integration for Ubiquiti UniFi Network application via Traffic Rules engine. Controls wired and wireless LAN devices.",
            "Unsupported (UniFi Controller lacks router-resident autonomous scheduler; requires controller-driven recovery)",
            RouterCapabilityMatrix {
                read_only_discovery: CapabilityClassification::Implemented,
                host_inventory: CapabilityClassification::Implemented,
                device_identification_interface_type: CapabilityClassification::Implemented,
                ipv4_policy_enforcement: CapabilityClassification::Implemented,
                ipv6_policy_enforcement: CapabilityClassification::Implemented,
                per_device_access_policy: CapabilityClassification::Implemented,
                network_wide_access_policy: CapabilityClassification::Implemented,
                authenticated_admin_interfaces: CapabilityClassification::Implemented,
                timed_policy_auto_recovery: CapabilityClassification::NotImplemented,
                persistence_after_app_exit: CapabilityClassification::Implemented,
                persistence_after_host_shutdown: CapabilityClassification::Implemented,
            },
        ));

        // 6. Mock In-Memory Provider (test/lab only)
        if allow_mock {
            self.register_descriptor(ProviderDescriptor::new(
                "mock",
                "Mock Router Provider",
                "Rustrict Mock",
                "Internal In-Memory Simulation",
                0,
                "Deterministic test provider simulating router state, firewall rules, and autonomous expiry without live hardware.",
                "Simulated (In-memory clock expiry)",
                RouterCapabilityMatrix {
                    read_only_discovery: CapabilityClassification::Implemented,
                    host_inventory: CapabilityClassification::Implemented,
                    device_identification_interface_type: CapabilityClassification::Implemented,
                    ipv4_policy_enforcement: CapabilityClassification::Implemented,
                    ipv6_policy_enforcement: CapabilityClassification::Implemented,
                    per_device_access_policy: CapabilityClassification::Implemented,
                    network_wide_access_policy: CapabilityClassification::Implemented,
                    authenticated_admin_interfaces: CapabilityClassification::Implemented,
                    timed_policy_auto_recovery: CapabilityClassification::Implemented,
                    persistence_after_app_exit: CapabilityClassification::Implemented,
                    persistence_after_host_shutdown: CapabilityClassification::Implemented,
                },
            ));
        }
    }
}

impl RouterAdminProvider for RouterRegistry {
    fn name(&self) -> &'static str {
        "RouterRegistry"
    }

    fn detect_identity(&self) -> Result<RouterIdentity, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        let identity = conn.provider.detect_identity()?;
        Self::require_authenticated_session(conn)?;
        Ok(identity)
    }

    fn inspect_capabilities(&self) -> RouterCapabilityMatrix {
        let guard = self.active_connection.read().unwrap();
        if let Some(conn) = guard.as_ref() {
            conn.provider.inspect_capabilities()
        } else {
            RouterCapabilityMatrix::unsupported()
        }
    }

    fn plan_operation(&self, req: &OperationPlanRequest) -> Result<OperationPlan, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        self.validate_scope_safety(&req.scope)?;
        conn.provider.plan_operation(req)
    }

    fn query_active_policies(&self) -> Result<Vec<ActivePolicyStatus>, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        let policies = conn.provider.query_active_policies()?;
        Self::require_authenticated_session(conn)?;
        let enriched = policies
            .into_iter()
            .map(|mut p| {
                if p.provider_name.is_none() {
                    p.provider_name = Some(conn.provider.name().to_string());
                }
                if p.router_identity.is_none() {
                    p.router_identity = Some(conn.identity.display_summary());
                }
                p
            })
            .collect();
        Ok(enriched)
    }

    fn is_authenticated(&self) -> bool {
        let guard = self.active_connection.read().unwrap();
        if let Some(conn) = guard.as_ref() {
            conn.provider.is_authenticated()
        } else {
            false
        }
    }

    fn apply_policy(&self, req: &OperationPlanRequest) -> Result<ActivePolicyStatus, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        self.validate_scope_safety(&req.scope)?;

        // Capability pre-validation
        let caps = conn.provider.inspect_capabilities();
        if let PolicyDuration::Temporary(dur) = &req.duration {
            if !caps.timed_policy_auto_recovery.is_operational() {
                return Err(AdminError::UnsupportedOperation(format!(
                    "Selected router provider '{}' does not support autonomous router-side timed recovery (capability status: {}). Temporary policy of {} seconds rejected to prevent unrecoverable network restrictions.",
                    conn.provider_id, caps.timed_policy_auto_recovery, dur.as_secs()
                )));
            }
        }

        // Derive management-plane safety from the rule shape the provider actually applies
        // and the target set, refusing any scope whose rules could cut off the router's own
        // management plane. This mirrors `PolicyExecutionEngine::apply_policy`; the registry
        // must not be a less-safe path just because it also implements `RouterAdminProvider`.
        let plan = conn.provider.plan_operation(req)?;
        if !plan.management_plane_safe {
            return Err(AdminError::LockoutPrevented(match &req.scope {
                PolicyScope::NetworkWide => format!(
                    "Network-wide policy rejected for provider '{}': management plane safety could not be proven (lockout risk). Use per-device scope (SpecificTargets) instead.",
                    conn.provider_id
                ),
                PolicyScope::SpecificTargets(_) => format!(
                    "Per-device policy rejected for provider '{}': management plane safety could not be proven for the target set (lockout risk). Check that no target is the router's management address.",
                    conn.provider_id
                ),
            }));
        }

        self.check_duplicate_policy(&req.scope)?;
        let mut status = conn.provider.apply_policy(req)?;
        if status.provider_name.is_none() {
            status.provider_name = Some(conn.provider.name().to_string());
        }
        if status.router_identity.is_none() {
            status.router_identity = Some(conn.identity.display_summary());
        }
        Ok(status)
    }

    fn resume_policy(&self, scope: &PolicyScope) -> Result<Vec<String>, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        let resumed = conn.provider.resume_policy(scope)?;
        Self::require_authenticated_session(conn)?;
        Ok(resumed)
    }

    fn reconcile_policies(&self) -> Result<Vec<ActivePolicyStatus>, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        let policies = conn.provider.reconcile_policies()?;
        Self::require_authenticated_session(conn)?;
        Ok(policies)
    }

    fn adjust_policy_duration(
        &self,
        scope: &PolicyScope,
        new_duration: &PolicyDuration,
    ) -> Result<ActivePolicyStatus, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;

        // Capability pre-validation
        let caps = conn.provider.inspect_capabilities();
        if let PolicyDuration::Temporary(dur) = new_duration {
            if !caps.timed_policy_auto_recovery.is_operational() {
                return Err(AdminError::UnsupportedOperation(format!(
                    "Selected router provider '{}' does not support autonomous router-side timed recovery (capability status: {}). Cannot adjust policy to temporary duration of {} seconds.",
                    conn.provider_id, caps.timed_policy_auto_recovery, dur.as_secs()
                )));
            }
        }

        Self::require_authenticated_session(conn)?;
        let mut status = conn.provider.adjust_policy_duration(scope, new_duration)?;
        Self::require_authenticated_session(conn)?;
        if status.provider_name.is_none() {
            status.provider_name = Some(conn.provider.name().to_string());
        }
        if status.router_identity.is_none() {
            status.router_identity = Some(conn.identity.display_summary());
        }
        Ok(status)
    }

    fn resume_all(&self) -> Result<Vec<String>, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        Self::require_authenticated_session(conn)?;
        let resumed = conn.provider.resume_all()?;
        Self::require_authenticated_session(conn)?;
        Ok(resumed)
    }

    fn list_devices(
        &self,
    ) -> Result<Vec<crate::gateway::admin::diagnostics::RouterDeviceEntry>, AdminError> {
        let guard = self.active_connection.read().unwrap();
        let conn = guard.as_ref().ok_or_else(|| {
            AdminError::UnsupportedOperation(
                "No router provider is currently connected. Connect a provider first using 'router connect <provider>'."
                    .into(),
            )
        })?;
        let res = conn.provider.list_devices();
        if res.is_ok() {
            Self::require_authenticated_session(conn)?;
            drop(guard);
            self.touch_contact();
        }
        res
    }
}

#[cfg(test)]
mod mock_gate_tests {
    use super::*;
    use crate::gateway::admin::{AdminError, MockRouterAdminProvider};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    #[test]
    fn mock_provider_gate_truth_table() {
        assert!(mock_provider_gate(true, None));
        assert!(mock_provider_gate(true, Some("no")));
        assert!(mock_provider_gate(false, Some("1")));
        assert!(mock_provider_gate(false, Some("true")));
        assert!(mock_provider_gate(false, Some("  Yes  ")));
        assert!(!mock_provider_gate(false, None));
        assert!(!mock_provider_gate(false, Some("0")));
        assert!(!mock_provider_gate(false, Some("false")));
        assert!(!mock_provider_gate(false, Some("maybe")));
    }

    #[test]
    fn mock_provider_closed_gate_not_registered() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        let reg = RouterRegistry::with_mock_policy(ip, false);
        assert!(!reg.list_providers().iter().any(|p| p.id == "mock"));
        assert!(reg.get_descriptor("mock").is_none());
        let provider = Arc::new(MockRouterAdminProvider::new(ip));
        let err = reg
            .connect("mock", provider, "internal://mock")
            .unwrap_err();
        match err {
            AdminError::UnsupportedOperation(msg) => {
                assert!(msg.contains("RUSTRICT_ALLOW_MOCK_PROVIDER"));
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn mock_provider_registry_gate_is_not_bypassed_by_manual_descriptor() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        // The environment-wide gate is open inside a cargo test binary. The registry's own
        // closed decision must still win, otherwise `with_mock_policy(ip, false)` is meaningless.
        let open = RouterRegistry::with_mock_policy(ip, true);
        let desc = open.get_descriptor("mock").expect("mock descriptor");
        let closed = RouterRegistry::with_mock_policy(ip, false);
        closed.register_descriptor(desc);

        let provider = Arc::new(MockRouterAdminProvider::new(ip));
        let err = closed
            .connect("mock", provider, "internal://mock")
            .unwrap_err();
        assert!(matches!(err, AdminError::UnsupportedOperation(_)));
        assert!(!closed.is_connected());
    }

    #[test]
    fn mock_provider_open_gate_registered_and_connectable() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        let reg = RouterRegistry::with_mock_policy(ip, true);
        assert!(reg.list_providers().iter().any(|p| p.id == "mock"));
        let provider = Arc::new(MockRouterAdminProvider::new(ip));
        let id = reg.connect("mock", provider, "internal://mock").unwrap();
        assert_eq!(id.ip, ip);
    }

    #[test]
    fn non_mock_descriptor_rejects_mock_provider_instance() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        let reg = RouterRegistry::with_mock_policy(ip, false);
        let provider = Arc::new(MockRouterAdminProvider::new(ip));
        let err = reg
            .connect("openwrt-http", provider, "https://192.168.1.1:443/ubus")
            .unwrap_err();
        assert!(matches!(err, AdminError::UnsupportedOperation(_)));
        assert!(!reg.is_connected());
    }
}
