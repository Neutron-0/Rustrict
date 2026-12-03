use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use rustrict::gateway::admin::{
    AdminError, CapabilityClassification, MockRouterAdminProvider, OperationPlanRequest,
    PolicyDuration, PolicyLifecycleState, PolicyPersistence, PolicyScope, RouterAdminProvider,
    RouterRegistry,
};

#[test]
fn test_registry_rejects_empty_and_unspecified_target_scope() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::with_mock_policy(gateway_ip, true);

    // An empty list is not a safe no-op: there is no target to protect.
    let empty = PolicyScope::SpecificTargets(Vec::new());
    let err = registry.validate_scope_safety(&empty).unwrap_err();
    assert!(
        matches!(err, AdminError::ScopeViolation(_)),
        "expected ScopeViolation, got {:?}",
        err
    );

    // 0.0.0.0 means "any address" in the rules the providers build.
    let any = PolicyScope::SpecificTargets(vec![Ipv4Addr::UNSPECIFIED]);
    let err = registry.validate_scope_safety(&any).unwrap_err();
    assert!(
        matches!(err, AdminError::LockoutPrevented(_)),
        "expected LockoutPrevented, got {:?}",
        err
    );
}

#[test]
fn test_registry_registration_and_inventory() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let providers = registry.list_providers();
    assert_eq!(
        providers.len(),
        6,
        "Must register all 6 supported router providers"
    );

    let ids: Vec<&str> = providers.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"openwrt-http"));
    assert!(ids.contains(&"openwrt-ssh"));
    assert!(ids.contains(&"mikrotik-rest"));
    assert!(ids.contains(&"avm-tr064"));
    assert!(ids.contains(&"unifi-rest"));
    assert!(ids.contains(&"mock"));

    // 1. OpenWrt HTTP
    let owrt = registry
        .get_descriptor("openwrt-http")
        .expect("openwrt-http must exist");
    assert_eq!(owrt.vendor, "OpenWrt");
    assert_eq!(owrt.default_port, 80);
    assert_eq!(
        owrt.capabilities.timed_policy_auto_recovery,
        CapabilityClassification::Implemented
    );
    assert_eq!(
        owrt.capabilities.ipv6_policy_enforcement,
        CapabilityClassification::Implemented
    );

    // 2. OpenWrt SSH
    let owrt_ssh = registry
        .get_descriptor("openwrt-ssh")
        .expect("openwrt-ssh must exist");
    assert_eq!(owrt_ssh.vendor, "OpenWrt");
    assert_eq!(owrt_ssh.default_port, 22);
    assert_eq!(
        owrt_ssh.capabilities.timed_policy_auto_recovery,
        CapabilityClassification::Implemented
    );

    // 3. MikroTik RouterOS REST
    let mt = registry
        .get_descriptor("mikrotik-rest")
        .expect("mikrotik-rest must exist");
    assert_eq!(mt.vendor, "MikroTik");
    assert_eq!(mt.default_port, 443);
    assert_eq!(
        mt.capabilities.timed_policy_auto_recovery,
        CapabilityClassification::Implemented
    );
    assert_eq!(
        mt.capabilities.ipv6_policy_enforcement,
        CapabilityClassification::NotImplemented
    );

    // 4. AVM FRITZ!Box TR-064
    let avm = registry
        .get_descriptor("avm-tr064")
        .expect("avm-tr064 must exist");
    assert_eq!(avm.vendor, "AVM");
    assert_eq!(avm.default_port, 49000);
    assert_eq!(
        avm.capabilities.timed_policy_auto_recovery,
        CapabilityClassification::NotImplemented
    );
    assert_eq!(
        avm.capabilities.ipv6_policy_enforcement,
        CapabilityClassification::NotImplemented
    );

    // 5. Ubiquiti UniFi REST
    let unifi = registry
        .get_descriptor("unifi-rest")
        .expect("unifi-rest must exist");
    assert_eq!(unifi.vendor, "Ubiquiti");
    assert_eq!(unifi.default_port, 8443);
    assert_eq!(
        unifi.capabilities.timed_policy_auto_recovery,
        CapabilityClassification::NotImplemented
    );
    assert_eq!(
        unifi.capabilities.ipv6_policy_enforcement,
        CapabilityClassification::Implemented
    );

    // 6. Mock In-Memory
    let mock = registry.get_descriptor("mock").expect("mock must exist");
    assert_eq!(mock.vendor, "Rustrict Mock");
    assert_eq!(mock.default_port, 0);
}

#[test]
fn test_registry_explicit_provider_selection_and_status() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    // Initial state: not connected
    assert!(!registry.is_connected());
    assert_eq!(registry.active_provider_id(), None);
    let status_before = registry.get_status();
    assert!(!status_before.is_connected);
    assert_eq!(status_before.provider_id, None);

    // Explicit connect
    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    let identity = registry
        .connect("mock", mock_provider.clone(), "internal://mock-test")
        .expect("Connect to mock should succeed");

    assert_eq!(identity.ip, gateway_ip);
    assert!(registry.is_connected());
    assert_eq!(registry.active_provider_id(), Some("mock".to_string()));

    let status_after = registry.get_status();
    assert!(status_after.is_connected);
    assert_eq!(status_after.provider_id, Some("mock".to_string()));
    assert_eq!(
        status_after.endpoint,
        Some("internal://mock-test".to_string())
    );
    assert!(status_after.is_authenticated);

    // Query through RouterAdminProvider interface of registry
    let queried_id = registry
        .detect_identity()
        .expect("Detect identity should succeed");
    assert_eq!(queried_id.ip, gateway_ip);

    let caps = registry.inspect_capabilities();
    assert!(caps.ipv4_policy_enforcement.is_operational());
}

#[test]
fn test_registry_disconnect_behavior_fails_closed() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider, "internal://mock-test")
        .expect("Connect should succeed");
    assert!(registry.is_connected());

    // Disconnect
    registry.disconnect();

    // Verify completely disconnected without falling back
    assert!(!registry.is_connected());
    assert_eq!(registry.active_provider_id(), None);
    assert!(!registry.is_authenticated());

    let status = registry.get_status();
    assert!(!status.is_connected);
    assert_eq!(status.endpoint, None);

    // All queries and operations must fail closed with UnsupportedOperation
    match registry.detect_identity() {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );

    match registry.plan_operation(&req) {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    match registry.apply_policy(&req) {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    match registry.resume_policy(&req.scope) {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    match registry.reconcile_policies() {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    match registry.adjust_policy_duration(&req.scope, &PolicyDuration::Indefinite) {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    match registry.resume_all() {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    // Capability inspection returns unconfigured matrix
    let caps = registry.inspect_capabilities();
    assert!(!caps.ipv4_policy_enforcement.is_operational());
    assert!(!caps.read_only_discovery.is_operational());
}

#[test]
fn test_registry_lockout_prevention_for_gateway_and_controller() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let controller_ip = Ipv4Addr::new(192, 168, 1, 50);

    let registry = RouterRegistry::new(gateway_ip);
    registry.set_controller_ip(controller_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider, "internal://mock-test")
        .expect("Connect should succeed");

    // 1. Attempting to target router gateway IP directly
    let gateway_req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![gateway_ip]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&gateway_req) {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(msg.contains("router gateway management interface"));
        }
        other => panic!("Expected LockoutPrevented for gateway, got {:?}", other),
    }

    // 2. Attempting to target controller host IP directly
    let controller_req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![controller_ip]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&controller_req) {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(msg.contains("controller host IP"));
        }
        other => panic!("Expected LockoutPrevented for controller, got {:?}", other),
    }

    // 3. Mixed list containing controller IP among client IPs
    let mixed_req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![
            Ipv4Addr::new(192, 168, 1, 100),
            controller_ip,
            Ipv4Addr::new(192, 168, 1, 101),
        ]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&mixed_req) {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(msg.contains("controller host IP"));
        }
        other => panic!("Expected LockoutPrevented for mixed list, got {:?}", other),
    }

    // 4. Safe target succeeds
    let safe_req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    assert!(registry.apply_policy(&safe_req).is_ok());
}

#[test]
fn test_registry_lockout_prevention_for_verified_router_address() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    // The router's real management address differs from the route-table gateway (secondary
    // management IP / NAT / VLAN), so only the verified identity can protect it.
    let router_mgmt_ip = Ipv4Addr::new(192, 168, 1, 254);

    let registry = RouterRegistry::new(gateway_ip);
    registry.set_controller_ip(Ipv4Addr::new(192, 168, 1, 50));

    let mock_provider = Arc::new(MockRouterAdminProvider::new(router_mgmt_ip));
    registry
        .connect("mock", mock_provider, "internal://mock-verified-address")
        .expect("Connect should succeed");

    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![router_mgmt_ip]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&req) {
        Err(AdminError::LockoutPrevented(msg)) => assert!(
            msg.contains("verified management address"),
            "Expected the verified-address lockout message, got: {}",
            msg
        ),
        other => panic!(
            "Expected LockoutPrevented for the verified router address, got {:?}",
            other
        ),
    }

    // A client address is still allowed, so the check did not become a blanket refusal.
    let safe_req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    assert!(registry.apply_policy(&safe_req).is_ok());
}

#[test]
fn test_management_plane_safety_is_derived_from_rule_shape_and_targets() {
    use rustrict::gateway::admin::plan::{management_plane_safe_for, EnforcementScope};

    let router = Ipv4Addr::new(192, 168, 1, 1);

    // Forward-path-only rules cannot match the router's own management traffic.
    assert!(management_plane_safe_for(
        EnforcementScope::ForwardPathOnly,
        &PolicyScope::NetworkWide,
        router
    ));

    // A provider whose rules can hit the management path cannot prove network-wide safety.
    assert!(!management_plane_safe_for(
        EnforcementScope::IncludesManagementPath,
        &PolicyScope::NetworkWide,
        router
    ));

    // Per-device rules are safe unless they name the router or an unspecified address.
    assert!(management_plane_safe_for(
        EnforcementScope::ForwardPathOnly,
        &PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        router
    ));
    assert!(!management_plane_safe_for(
        EnforcementScope::ForwardPathOnly,
        &PolicyScope::SpecificTargets(vec![router]),
        router
    ));
    assert!(!management_plane_safe_for(
        EnforcementScope::ForwardPathOnly,
        &PolicyScope::SpecificTargets(vec![Ipv4Addr::UNSPECIFIED]),
        router
    ));
    assert!(!management_plane_safe_for(
        EnforcementScope::IncludesManagementPath,
        &PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100), router]),
        router
    ));

    // A provider whose rules can hit the management path cannot prove safety even for a
    // client-only target set.
    assert!(!management_plane_safe_for(
        EnforcementScope::IncludesManagementPath,
        &PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        router
    ));

    // An unknown router management address cannot be excluded, so per-device scope is unsafe.
    assert!(!management_plane_safe_for(
        EnforcementScope::ForwardPathOnly,
        &PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        Ipv4Addr::UNSPECIFIED
    ));
}

#[test]
fn test_registry_duplicate_policy_rejection() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider, "internal://mock-test")
        .expect("Connect should succeed");

    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );

    // Initial application succeeds
    let status = registry
        .apply_policy(&req)
        .expect("First apply should succeed");
    assert_eq!(status.scope, req.scope);

    // Attempting duplicate apply for the same active scope must be rejected
    match registry.apply_policy(&req) {
        Err(AdminError::DuplicatePolicy(msg)) => {
            assert!(msg.contains("already active on the router"));
        }
        other => panic!("Expected DuplicatePolicy, got {:?}", other),
    }

    // After resuming, re-applying succeeds
    registry
        .resume_policy(&req.scope)
        .expect("Resume should succeed");
    assert!(registry.apply_policy(&req).is_ok());
}

#[test]
fn test_registry_connect_requires_authenticated_provider() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    mock_provider.set_authenticated(false);
    match registry.connect("mock", mock_provider, "internal://mock-test") {
        Err(AdminError::AuthenticationFailed(msg)) => {
            assert!(msg.contains("refusing to connect"), "{msg}");
        }
        other => panic!("Expected AuthenticationFailed, got {other:?}"),
    }
    assert!(!registry.is_connected());
    assert_eq!(registry.active_provider_id(), None);
}

#[test]
fn test_registry_read_only_operations_reject_lapsed_session() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider.clone(), "internal://mock-test")
        .expect("Connect should succeed");
    assert!(registry.query_active_policies().is_ok());

    // Session drops after the connection was registered.
    mock_provider.set_authenticated(false);

    assert!(matches!(
        registry.detect_identity(),
        Err(AdminError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        registry.query_active_policies(),
        Err(AdminError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        registry.list_devices(),
        Err(AdminError::AuthenticationFailed(_))
    ));
}

#[test]
fn test_registry_policy_helpers_reject_lapsed_session() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider.clone(), "internal://mock-test")
        .expect("Connect should succeed");

    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    registry
        .apply_policy(&req)
        .expect("Apply should succeed while authenticated");

    // Session drops after the connection was registered. The mock provider still answers the
    // duplicate query, resume and reconcile calls, so only the registry re-check can stop them.
    mock_provider.set_authenticated(false);

    assert!(matches!(
        registry.check_duplicate_policy(&req.scope),
        Err(AdminError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        registry.resume_policy(&req.scope),
        Err(AdminError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        registry.reconcile_policies(),
        Err(AdminError::AuthenticationFailed(_))
    ));
}

#[test]
fn test_registry_apply_rejects_unsafe_management_plane() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    // Simulate a provider whose rule shape cannot prove management-plane safety.
    mock_provider
        .management_plane_safe
        .store(false, std::sync::atomic::Ordering::SeqCst);
    registry
        .connect("mock", mock_provider.clone(), "internal://mock-test")
        .expect("Connect should succeed");

    let per_device = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&per_device) {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(msg.contains("Per-device policy rejected"), "{msg}");
        }
        other => panic!("Expected LockoutPrevented for per-device policy, got {other:?}"),
    }

    let network_wide = OperationPlanRequest::new(
        PolicyScope::NetworkWide,
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&network_wide) {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(msg.contains("Network-wide policy rejected"), "{msg}");
        }
        other => panic!("Expected LockoutPrevented for network-wide policy, got {other:?}"),
    }

    // Both rejected calls must have mutated nothing on the router.
    assert!(registry
        .query_active_policies()
        .expect("Query should succeed")
        .is_empty());
}

#[test]
fn test_registry_policy_lifecycle_metadata_enrichment() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock_provider, "internal://mock-test")
        .expect("Connect should succeed");

    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Temporary(Duration::from_secs(300)),
        PolicyPersistence::RouterPersistent,
    );

    let applied = registry.apply_policy(&req).expect("Apply should succeed");
    assert_eq!(
        applied.provider_name.as_deref(),
        Some("MockRouterAdminProvider")
    );
    assert!(applied.router_identity.is_some());

    // Query active policies via registry
    let policies = registry
        .query_active_policies()
        .expect("Query active should succeed");
    assert_eq!(policies.len(), 1);
    assert_eq!(
        policies[0].provider_name.as_deref(),
        Some("MockRouterAdminProvider")
    );
    assert!(policies[0].router_identity.is_some());
    assert_eq!(policies[0].lifecycle_state, PolicyLifecycleState::Active);

    // Test all standardized lifecycle states formatting and representation
    let states = vec![
        (PolicyLifecycleState::Planned, "PLANNED"),
        (
            PolicyLifecycleState::PendingApplication,
            "PENDING APPLICATION",
        ),
        (PolicyLifecycleState::Active, "ACTIVE"),
        (
            PolicyLifecycleState::ExpiredPendingRecovery,
            "EXPIRED (Pending Recovery)",
        ),
        (
            PolicyLifecycleState::RecoveryInProgress,
            "RECOVERY IN PROGRESS",
        ),
        (PolicyLifecycleState::Recovered, "RECOVERED"),
        (
            PolicyLifecycleState::Failed("Connection dropped".into()),
            "FAILED: Connection dropped",
        ),
        (PolicyLifecycleState::Unknown, "UNKNOWN"),
    ];

    for (state, expected_display) in states {
        assert_eq!(format!("{}", state), expected_display);
    }
}

#[test]
fn test_registry_unrecognized_provider_rejected() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    let mock_provider = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    let err = registry
        .connect("cisco-ios-xe", mock_provider, "https://192.168.1.1")
        .expect_err("Unrecognized provider ID must be rejected");

    match err {
        AdminError::UnsupportedOperation(msg) => {
            assert!(msg.contains("Unrecognized provider ID 'cisco-ios-xe'"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }
}

#[test]
fn test_real_provider_failure_never_triggers_mock_or_arp_fallback() {
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    // Initial state: not connected
    assert!(!registry.is_connected());
    assert_eq!(registry.active_provider_id(), None);

    // Attempting to connect with an invalid/unreachable real provider endpoint
    let unifi_provider = Arc::new(rustrict::gateway::admin::UnifiAdminProvider::new(
        gateway_ip,
        "https://127.0.0.1:65534",
    ));

    // Connect attempt fails because no transport or mock was injected and port is closed
    let connect_res = registry.connect("unifi-rest", unifi_provider, "https://127.0.0.1:65534");
    assert!(
        connect_res.is_err(),
        "Real provider connection to unreachable endpoint must fail"
    );

    // CRITICAL: Registry must remain disconnected and MUST NOT fall back to mock or ARP spoofing!
    assert!(
        !registry.is_connected(),
        "Registry must not be marked connected on failure"
    );
    assert_eq!(
        registry.active_provider_id(),
        None,
        "Active provider ID must remain None"
    );
    assert!(!registry.is_authenticated(), "Must not be authenticated");

    let status = registry.get_status();
    assert!(!status.is_connected);
    assert_eq!(status.provider_id, None);
    assert_ne!(
        status.provider_id,
        Some("mock".to_string()),
        "Must NEVER fall back to mock provider"
    );

    // Mutation calls must fail closed with UnsupportedOperation
    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 99)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );
    match registry.apply_policy(&req) {
        Err(AdminError::UnsupportedOperation(msg)) => {
            assert!(msg.contains("No router provider is currently connected"));
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }
}

#[test]
fn test_capability_preflight_fails_closed_before_mutation() {
    use rustrict::gateway::admin::{AvmAdminProvider, MockAvmTransport, RouterCredentials};

    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = RouterRegistry::new(gateway_ip);

    // Connect AVM provider with mock transport
    let mock_avm_transport = Box::new(MockAvmTransport::default());
    let avm_provider = Arc::new(
        AvmAdminProvider::new(gateway_ip, "https://192.168.1.1:49443/tr64desc.xml")
            .with_transport(mock_avm_transport),
    );
    avm_provider.set_credentials(RouterCredentials::new("admin", "admin_password"));

    registry
        .connect(
            "avm-tr064",
            avm_provider.clone(),
            "https://192.168.1.1:49443",
        )
        .expect("Connect to AVM succeeds");

    // Inspect capabilities: AVM does not support autonomous recovery (it has no on-router cron/timer)
    let caps = registry.inspect_capabilities();
    assert_eq!(
        caps.timed_policy_auto_recovery,
        CapabilityClassification::NotImplemented
    );

    // Planning or applying a temporary policy requiring autonomous recovery must fail closed
    let req = OperationPlanRequest::new(
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 178, 20)]),
        PolicyDuration::Temporary(Duration::from_secs(600)),
        PolicyPersistence::VolatileSession,
    );

    // Dry-run planning informs operator that autonomous recovery is unsupported
    let plan = registry
        .plan_operation(&req)
        .expect("Planning dry-run succeeds");
    assert!(
        plan.recovery_mechanism.contains("UNSUPPORTED"),
        "Dry-run plan must explicitly flag unsupported autonomous recovery: {:?}",
        plan.recovery_mechanism
    );

    // Applying temporary policy must fail closed because AVM lacks on-router autonomous recovery
    let apply_err = registry
        .apply_policy(&req)
        .expect_err("Applying must fail closed");
    match apply_err {
        AdminError::UnsupportedOperation(msg) => {
            assert!(
                msg.contains("autonomous") || msg.contains("recovery") || msg.contains("temporary")
            );
        }
        other => panic!("Expected UnsupportedOperation, got {:?}", other),
    }

    // Router must have zero active policies
    let active = registry
        .query_active_policies()
        .expect("query active succeeds");
    assert!(
        active.is_empty(),
        "Failed preflight must leave zero active policies"
    );
}

#[test]
fn test_read_only_diagnostics_and_inventory_perform_zero_mutations() {
    use rustrict::gateway::admin::{PolicyExecutionEngine, PolicyStore};

    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = Arc::new(RouterRegistry::new(gateway_ip));
    let mock = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    registry
        .connect("mock", mock.clone(), "internal://mock-safety")
        .expect("Connect mock succeeds");

    let store = Arc::new(PolicyStore::in_memory());
    let engine = PolicyExecutionEngine::with_store(registry.clone(), store.clone());

    // Initial state: 0 active policies
    let before_policies = registry.query_active_policies().expect("query before");
    assert_eq!(before_policies.len(), 0);

    // Run diagnostics multiple times
    let diag_report = engine.run_diagnostics();
    assert_eq!(diag_report.provider_id, "mock");

    // Retrieve inventory
    let inventory = engine.get_inventory();
    assert!(!inventory.is_empty(), "Inventory items should be returned");

    // After all diagnostics and inventory queries, verify active policies and store remain completely empty
    let after_policies = registry.query_active_policies().expect("query after");
    assert_eq!(
        after_policies.len(),
        0,
        "Read-only diagnostics and inventory must perform zero mutations"
    );
    assert_eq!(
        store.records().len(),
        0,
        "No records should be written by read-only operations"
    );
    assert_eq!(
        store.historical_policies().len(),
        0,
        "No active policies should be persisted by read-only operations"
    );
}

#[test]
fn test_lockout_prevention_for_per_device_scope_when_plane_not_proven() {
    use rustrict::gateway::admin::{PolicyExecutionEngine, PolicyStore};

    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = Arc::new(RouterRegistry::new(gateway_ip));
    let mock = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    // Provider cannot prove its rule shape leaves management traffic alone.
    mock.management_plane_safe
        .store(false, std::sync::atomic::Ordering::SeqCst);
    registry
        .connect("mock", mock.clone(), "internal://mock-safety")
        .expect("Connect mock succeeds");

    let store = Arc::new(PolicyStore::in_memory());
    let engine = PolicyExecutionEngine::with_store(registry.clone(), store.clone());

    let req = OperationPlanRequest::new(
        // A client address, so the registry's own lockout check passes: only the provider's
        // management-plane proof can stop this policy.
        PolicyScope::SpecificTargets(vec![Ipv4Addr::new(192, 168, 1, 100)]),
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );

    // The dry run is still produced, but it must say that apply would refuse it.
    let plan = engine
        .plan_policy(&req)
        .expect("plan should still be produced for review");
    assert!(!plan.management_plane_safe);
    assert!(
        plan.uncertainties_and_risks
            .iter()
            .any(|risk| risk.contains("WILL BE REJECTED")),
        "dry-run risks should warn the policy will be rejected: {:?}",
        plan.uncertainties_and_risks
    );

    match engine.apply_policy(&req) {
        Err(AdminError::LockoutPrevented(msg)) => assert!(
            msg.contains("management plane safety could not be proven"),
            "Lockout message expected: {}",
            msg
        ),
        other => panic!("Expected LockoutPrevented error, got {:?}", other),
    }
}

#[test]
fn test_lockout_prevention_when_management_plane_not_safe() {
    use rustrict::gateway::admin::{PolicyExecutionEngine, PolicyStore};

    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    let registry = Arc::new(RouterRegistry::new(gateway_ip));
    let mock = Arc::new(MockRouterAdminProvider::new(gateway_ip));
    // Simulate provider where management plane safety cannot be verified
    mock.management_plane_safe
        .store(false, std::sync::atomic::Ordering::SeqCst);
    registry
        .connect("mock", mock.clone(), "internal://mock-safety")
        .expect("Connect mock succeeds");

    let store = Arc::new(PolicyStore::in_memory());
    let engine = PolicyExecutionEngine::with_store(registry.clone(), store.clone());

    let req = OperationPlanRequest::new(
        PolicyScope::NetworkWide,
        PolicyDuration::Indefinite,
        PolicyPersistence::VolatileSession,
    );

    let result = engine.apply_policy(&req);
    match result {
        Err(AdminError::LockoutPrevented(msg)) => {
            assert!(
                msg.contains("management plane safety could not be proven"),
                "Lockout message expected: {}",
                msg
            );
        }
        other => panic!("Expected LockoutPrevented error, got {:?}", other),
    }
}
