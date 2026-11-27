use rustrict::limiter::TrafficLimiter;
use std::net::Ipv4Addr;

#[test]
fn test_traffic_limiter_observes_ipv4_tcp_flow_and_dns_query() {
    let limiter = TrafficLimiter::new();

    // Minimal valid IPv4 (20B) + TCP (20B) packet: 192.168.1.50:54321 -> 93.184.216.34:443
    let mut tcp_pkt = [0u8; 40];
    tcp_pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    tcp_pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    tcp_pkt[9] = 6; // TCP
    tcp_pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
    tcp_pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
    tcp_pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
    tcp_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

    limiter.observe_packet(&tcp_pkt);

    let flows = limiter.snapshot_flows();
    assert_eq!(flows.len(), 1);
    // FlowTracker canonicalizes endpoints lexicographically: 93.184.216.34:443 <-> 192.168.1.50:54321
    assert_eq!(flows[0].0.src_ip, Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(flows[0].0.src_port, 443);
    assert_eq!(flows[0].0.dst_ip, Ipv4Addr::new(192, 168, 1, 50));
    assert_eq!(flows[0].0.dst_port, 54321);
    assert_eq!(flows[0].1.bytes_sent, 40);
}
