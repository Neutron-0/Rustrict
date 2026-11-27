use parking_lot::RwLock;
use rustrict::cli::RustrictCli;
use rustrict::server::{EngineEvent, EventBus};
use rustrict::types::{Host, MacAddress};
use std::net::Ipv4Addr;
use std::sync::Arc;

#[tokio::test]
async fn test_cli_syncs_hosts_and_events_to_server_bridge() {
    let mut cli = RustrictCli::new_for_testing();
    let shared_hosts = Arc::new(RwLock::new(Vec::<Host>::new()));
    let bus = EventBus::new(16);
    let mut rx = bus.subscribe();

    cli.attach_server_bridge(Arc::clone(&shared_hosts), bus);

    cli.register_host(Host::new(
        0,
        Ipv4Addr::new(192, 168, 1, 55),
        MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x55]),
        "TestNode".into(),
        "TestVendor".into(),
    ));

    {
        let guard = shared_hosts.read();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].ip, Ipv4Addr::new(192, 168, 1, 55));
    }

    let evt = rx
        .try_recv()
        .expect("Expected HostDiscovered/Updated event on EventBus");
    assert!(matches!(
        evt,
        EngineEvent::HostDiscovered(_) | EngineEvent::HostUpdated(_)
    ));
}
