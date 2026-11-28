use rustrict::limiter::divert::{build_target_filter, last_opened_filter, TrafficLimiter};
use rustrict::types::Direction;
use std::net::Ipv4Addr;

#[test]
fn test_build_target_filter_spec() {
    // 1. Empty slice yields no-match "false" (prevents intercepting unrelated host traffic)
    assert_eq!(build_target_filter(&[]), "false");

    // 2. Single target yields scoped bidirectional filter
    let ip1 = Ipv4Addr::new(192, 168, 1, 10);
    assert_eq!(
        build_target_filter(&[ip1]),
        "(ip.SrcAddr == 192.168.1.10 or ip.DstAddr == 192.168.1.10)"
    );

    // 3. Multi-target yields disjunctive scoped filter
    let ip2 = Ipv4Addr::new(192, 168, 1, 20);
    let filter = build_target_filter(&[ip1, ip2]);
    assert!(filter.contains("(ip.SrcAddr == 192.168.1.10 or ip.DstAddr == 192.168.1.10)"));
    assert!(filter.contains("(ip.SrcAddr == 192.168.1.20 or ip.DstAddr == 192.168.1.20)"));
    assert!(filter.contains(" or "));
}

#[test]
fn test_limiter_dynamic_filter_reloading_and_scoping() {
    let limiter = TrafficLimiter::new();
    limiter.set_dry_run_for_testing(true);

    let ip1 = Ipv4Addr::new(192, 168, 1, 10);
    let ip2 = Ipv4Addr::new(192, 168, 1, 20);

    // Activate Target 1
    limiter.block(ip1, Direction::Both).expect("Block target 1");
    let f1 = last_opened_filter().expect("Filter 1 recorded");
    assert!(
        f1.contains("192.168.1.10"),
        "Filter 1 must contain Target 1: {}",
        f1
    );
    assert!(
        !f1.contains("192.168.1.20"),
        "Filter 1 must NOT contain unmanaged Target 2: {}",
        f1
    );

    // Dynamically activate Target 2
    limiter.block(ip2, Direction::Both).expect("Block target 2");
    let f2 = last_opened_filter().expect("Filter 2 recorded");
    assert!(
        f2.contains("192.168.1.10"),
        "Reloaded filter must retain Target 1: {}",
        f2
    );
    assert!(
        f2.contains("192.168.1.20"),
        "Reloaded filter must now include Target 2: {}",
        f2
    );

    // Unlimit Target 1
    limiter.unlimit(&ip1);
    let f3 = last_opened_filter().expect("Filter 3 recorded");
    assert!(
        !f3.contains("192.168.1.10"),
        "Filter 3 must NOT contain removed Target 1: {}",
        f3
    );
    assert!(
        f3.contains("192.168.1.20"),
        "Filter 3 must retain Target 2: {}",
        f3
    );

    // Unlimit Target 2
    limiter.unlimit(&ip2);
    let f4 = last_opened_filter().expect("Filter 4 recorded");
    assert_eq!(f4, "false", "Empty targets must revert to no-match 'false'");
}
