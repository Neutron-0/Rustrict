use std::net::Ipv4Addr;
use std::str::FromStr;

use rustrict::limiter::TokenBucket;
use rustrict::resolver::oui;
use rustrict::spoofer::craft_arp_reply;
use rustrict::types::{BitRate, MacAddress};
use rustrict::wireless::{craft_deauth_frame, is_eapol_frame};

#[test]
fn test_mac_address_formatting() {
    let mac = MacAddress([0xec, 0x02, 0x73, 0xcb, 0x84, 0x00]);
    assert_eq!(mac.to_string(), "ec:02:73:cb:84:00");

    let parsed = MacAddress::from_str("ec:02:73:cb:84:00").unwrap();
    assert_eq!(mac, parsed);

    let parsed_dash = MacAddress::from_str("EC-02-73-CB-84-00").unwrap();
    assert_eq!(mac, parsed_dash);
}

#[test]
fn test_oui_vendor_lookup() {
    let tplink_mac = MacAddress([0xec, 0x02, 0x73, 0x11, 0x22, 0x33]);
    assert_eq!(oui::lookup_vendor(&tplink_mac), "TP-Link");

    let apple_mac = MacAddress([0xa4, 0x83, 0xe7, 0x11, 0x22, 0x33]);
    assert_eq!(oui::lookup_vendor(&apple_mac), "Apple");

    let samsung_mac = MacAddress([0x50, 0x56, 0xbf, 0x11, 0x22, 0x33]);
    assert_eq!(oui::lookup_vendor(&samsung_mac), "Samsung");

    let generic_mac = MacAddress([0x00, 0x00, 0x01, 0x11, 0x22, 0x33]);
    assert_eq!(oui::lookup_vendor(&generic_mac), "Generic Network Device");

    let randomized_mac = MacAddress([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
    assert_eq!(
        oui::lookup_vendor(&randomized_mac),
        "Private/Randomized MAC"
    );
}

#[test]
fn test_bitrate_parsing() {
    let rate_k = BitRate::from_str_custom("250kbit").unwrap();
    assert_eq!(rate_k.0, 250_000);
    assert_eq!(rate_k.to_string(), "250.0kbit");

    let rate_m = BitRate::from_str_custom("10mbit").unwrap();
    assert_eq!(rate_m.0, 10_000_000);
    assert_eq!(rate_m.to_string(), "10.0mbit");

    let rate_g = BitRate::from_str_custom("1gbit").unwrap();
    assert_eq!(rate_g.0, 1_000_000_000);
    assert_eq!(rate_g.to_string(), "1.0gbit");

    assert!(BitRate::from_str_custom("0").is_err());
    assert!(BitRate::from_str_custom("0kbit").is_err());
}

#[test]
fn test_token_bucket_low_rates_no_packet_loss() {
    use rustrict::limiter::TokenResult;

    // Full 1500-byte Ethernet frame with 38 bytes framing overhead = 12,304 bits
    let frame_bits = (1500 + 38) * 8; // 12,304 bits

    // Rates: 50kbit, 100kbit, 200kbit
    for &rate in &[50_000u64, 100_000u64, 200_000u64] {
        // 1. Verify default capacity (burst_capacity_bits: None) allows at least one full MTU frame immediately
        let mut default_bucket = TokenBucket::new(rate, None);
        assert_eq!(
            default_bucket.consume_or_wait(frame_bits),
            TokenResult::Immediate,
            "Default capacity must allow at least one full 1500-byte MTU frame immediately"
        );
        // Exhaust any remaining burst capacity
        while default_bucket.consume_or_wait(frame_bits) == TokenResult::Immediate {}
        // Once burst capacity is exhausted, the next frame must be PACED/DELAYED, NEVER DROPPED!
        let res = default_bucket.consume_or_wait(frame_bits);
        match res {
            TokenResult::Delay(d) => {
                assert!(d.as_secs_f64() > 0.0, "Wait duration must be positive");
            }
            other => panic!(
                "Rate {} dropped packet instead of pacing after burst exhausted: {:?}",
                rate, other
            ),
        }

        // 2. Verify custom burst capacity allows multiple frames
        let mut custom_bucket = TokenBucket::new(rate, Some(frame_bits * 2));
        assert_eq!(
            custom_bucket.consume_or_wait(frame_bits),
            TokenResult::Immediate
        );
        assert_eq!(
            custom_bucket.consume_or_wait(frame_bits),
            TokenResult::Immediate
        );
        let res = custom_bucket.consume_or_wait(frame_bits);
        match res {
            TokenResult::Delay(d) => {
                let expected_wait = (frame_bits as f64) / (rate as f64);
                let actual_wait = d.as_secs_f64();
                assert!(
                    (actual_wait - expected_wait).abs() < 0.05,
                    "Custom burst wait time mismatch: expected {}, got {}",
                    expected_wait,
                    actual_wait
                );
            }
            other => panic!("Rate {} dropped packet: {:?}", rate, other),
        }
    }
}

#[test]
fn test_token_bucket() {
    let mut bucket = TokenBucket::new(100_000, Some(100_000));
    assert!(bucket.try_consume(50_000));
    assert!(bucket.try_consume(50_000));
    assert!(!bucket.try_consume(10_000)); // Out of tokens

    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(bucket.try_consume(10_000)); // Refilled
}

#[test]
fn test_craft_arp_reply() {
    let dst_mac = MacAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let src_mac = MacAddress([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    let sender_ip = Ipv4Addr::new(192, 168, 1, 1);
    let target_ip = Ipv4Addr::new(192, 168, 1, 50);

    let pkt = craft_arp_reply(dst_mac, src_mac, sender_ip, src_mac, target_ip, dst_mac);
    assert_eq!(pkt.len(), 42);

    // Check Ethernet EtherType = ARP (0x0806)
    assert_eq!(pkt[12], 0x08);
    assert_eq!(pkt[13], 0x06);

    // Check ARP Opcode = Reply (2)
    assert_eq!(pkt[20], 0x00);
    assert_eq!(pkt[21], 0x02);
}

#[test]
fn test_craft_deauth_frame() {
    let client = MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let ap = MacAddress([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

    let frame = craft_deauth_frame(client, ap, 7);
    assert_eq!(frame.len(), 26);

    // Check Frame Control (Management / Deauth)
    assert_eq!(frame[0], 0xc0);
    assert_eq!(frame[1], 0x00);

    // Check Reason Code (7)
    assert_eq!(frame[24], 0x07);
    assert_eq!(frame[25], 0x00);
}

#[test]
fn test_eapol_frame_detection() {
    let dummy_data = vec![0xaa, 0xbb, 0x88, 0x8e, 0x01, 0x02];
    assert!(is_eapol_frame(&dummy_data));

    let normal_ip_data = vec![0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00];
    assert!(!is_eapol_frame(&normal_ip_data));
}
