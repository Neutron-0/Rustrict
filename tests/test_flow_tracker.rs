use rustrict::cli::prompt::format_flows_table;
use rustrict::monitor::flow_tracker::{FlowDirection, FlowKey, FlowTracker};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn test_bidirectional_flow_tracking_and_reaping() {
    let mut tracker = FlowTracker::new(60);

    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
    let server_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let client_port = 54321;
    let server_port = 443;
    let proto_tcp = 6u8;

    let forward_key = FlowKey {
        src_ip: client_ip,
        dst_ip: server_ip,
        src_port: client_port,
        dst_port: server_port,
        proto: proto_tcp,
    };

    let now = 1000u64;
    tracker.record_packet(&forward_key, 120, FlowDirection::Outbound, now);

    let stats = tracker.get_flow(&forward_key).expect("Flow should exist");
    assert_eq!(stats.bytes_sent, 120);
    assert_eq!(stats.packets_sent, 1);
    assert_eq!(stats.bytes_recv, 0);

    let reverse_key = FlowKey {
        src_ip: server_ip,
        dst_ip: client_ip,
        src_port: server_port,
        dst_port: client_port,
        proto: proto_tcp,
    };
    tracker.record_packet(&reverse_key, 1400, FlowDirection::Inbound, now + 5);

    let updated_stats = tracker.get_flow(&forward_key).expect("Flow should exist");
    assert_eq!(updated_stats.bytes_sent, 120);
    assert_eq!(updated_stats.packets_sent, 1);
    assert_eq!(updated_stats.bytes_recv, 1400);
    assert_eq!(updated_stats.packets_recv, 1);

    assert_eq!(tracker.active_flows().len(), 1);

    tracker.reap_idle_flows(now + 100);
    assert_eq!(tracker.active_flows().len(), 0);
}

#[test]
fn test_ipv4_and_ipv6_tcp_udp_non_collision_bounds_and_cli_rendering() {
    let mut tracker = FlowTracker::new(60);
    let v4_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let v4_b = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let v6_a = IpAddr::V6("fd00::50".parse::<Ipv6Addr>().unwrap());
    let v6_b = IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap());

    // IPv4 UDP
    let k_v4_udp = FlowKey {
        src_ip: v4_a,
        dst_ip: v4_b,
        src_port: 50000,
        dst_port: 53,
        proto: 17,
    };
    // IPv6 TCP + IPv6 UDP
    let k_v6_tcp = FlowKey {
        src_ip: v6_a,
        dst_ip: v6_b,
        src_port: 50000,
        dst_port: 443,
        proto: 6,
    };
    let k_v6_udp = FlowKey {
        src_ip: v6_a,
        dst_ip: v6_b,
        src_port: 50000,
        dst_port: 443,
        proto: 17,
    };

    tracker.record_packet(&k_v4_udp, 64, FlowDirection::Outbound, 100);
    tracker.record_packet(&k_v6_tcp, 1200, FlowDirection::Outbound, 101);
    tracker.record_packet(
        &FlowKey {
            src_ip: v6_b,
            dst_ip: v6_a,
            src_port: 443,
            dst_port: 50000,
            proto: 6,
        },
        2400,
        FlowDirection::Inbound,
        102,
    );
    tracker.record_packet(&k_v6_udp, 512, FlowDirection::Outbound, 103);

    assert_eq!(tracker.active_flows().len(), 3);
    let v6_tcp_stats = tracker.get_flow(&k_v6_tcp).unwrap();
    assert_eq!(v6_tcp_stats.bytes_sent, 1200);
    assert_eq!(v6_tcp_stats.bytes_recv, 2400);

    // CLI rendering formats IPv6 as [addr]:port
    let rendered = format_flows_table(&tracker.active_flows());
    assert!(rendered.contains("[fd00::50]:50000"), "{}", rendered);
    assert!(
        rendered.contains("[2606:4700:4700::1111]:443"),
        "{}",
        rendered
    );
    assert!(rendered.contains("192.168.1.50:50000"), "{}", rendered);

    // Memory bound (4096 cap)
    for i in 0..4200u32 {
        let k = FlowKey {
            src_ip: v6_a,
            dst_ip: v6_b,
            src_port: 10000 + (i % 50000) as u16,
            dst_port: 443,
            proto: 6,
        };
        tracker.record_packet(&k, 60, FlowDirection::Outbound, 200 + i as u64);
    }
    assert!(tracker.active_flows().len() <= 4096);
}
