use rustrict::limiter::divert::LAST_OPENED_FILTER;
use rustrict::limiter::TrafficLimiter;
use rustrict::monitor::quic::build_test_quic_v1_initial;
use rustrict::monitor::{
    AppClassifier, ClassificationInput, ConfidenceLevel, DnsDissector, DnsMessageKind,
    InspectionPipeline, QuicCryptoStatus, QuicDissector, QuicVersionKind, SniStatus, TcpFlowId,
    TcpHandshakeReassembler, TlsParseResult, TlsSniDissector,
};
use rustrict::server::{
    create_app, AppState, ConnectionTupleKey, CorrelationEngine, DeviceRegistry, EventBus,
};
use rustrict::types::Direction;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn build_client_hello_handshake(
    sni: Option<&str>,
    alpn: Option<&[&str]>,
    include_ech: bool,
) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let entry_len = 1 + 2 + host_bytes.len();
        let list_len = entry_len as u16;
        let ext_len = (2 + entry_len) as u16;
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&ext_len.to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }
    if let Some(protos) = alpn {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let ext_len = (2 + list.len()) as u16;
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        extensions.extend_from_slice(&ext_len.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }
    // supported_versions = TLS 1.3 (0x0304)
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    if include_ech {
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2 legacy client_version
    body.extend_from_slice(&[0xaa; 32]); // Random
    body.push(0); // Session ID len
    body.extend_from_slice(&4u16.to_be_bytes()); // Cipher suites len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&0x1302u16.to_be_bytes()); // TLS_AES_256_GCM_SHA384
    body.push(1); // Compression len
    body.push(0); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let hs_len = body.len();
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_tls_record(hs: &[u8]) -> Vec<u8> {
    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(hs);
    rec
}

#[test]
fn test_inspect_policy_selection_and_scope_filter() {
    let limiter = TrafficLimiter::new();
    limiter.set_dry_run_for_testing(true);

    let ip1 = Ipv4Addr::new(192, 168, 1, 50);
    let ip2 = Ipv4Addr::new(192, 168, 1, 51);

    limiter.inspect(ip1).unwrap();
    assert!(limiter.is_inspected(&ip1));
    assert!(!limiter.is_inspected(&ip2));

    let filter = LAST_OPENED_FILTER.lock().clone().unwrap();
    assert!(filter.contains("192.168.1.50"));
    assert!(!filter.contains("192.168.1.51"));

    // Uninspecting removes ip1 and resets filter when no rules remain
    limiter.uninspect(&ip1);
    assert!(!limiter.is_inspected(&ip1));
    let filter_after = LAST_OPENED_FILTER.lock().clone().unwrap();
    assert_eq!(filter_after, "false");
}

#[test]
fn test_inspection_pipeline_bounded_drop_and_panic_resilience() {
    let pipeline = InspectionPipeline::new(16, |pkt, metrics| {
        if pkt.data == b"PANIC" {
            panic!("simulated malformed panic");
        }
        if pkt.data.len() < 4 {
            metrics.record_malformed();
        }
        std::thread::sleep(Duration::from_millis(5));
    });

    assert!(pipeline.try_enqueue(b"PANIC"));
    assert!(pipeline.try_enqueue(b"bad"));
    for _ in 0..64 {
        let _ = pipeline.try_enqueue(b"valid-packet-payload");
    }

    std::thread::sleep(Duration::from_millis(150));
    let snap = pipeline.snapshot_metrics();
    assert!(snap.enqueued >= 1);
    assert!(
        snap.dropped_queue_full > 0,
        "Expected bounded queue drops under burst"
    );
    assert_eq!(snap.panics_recovered, 1);
    assert!(snap.malformed_packets >= 1);
    pipeline.shutdown();
}

#[test]
fn test_dns_response_with_compression_and_loop_guard() {
    // DNS Response for "youtube.com" -> A 142.250.190.78 using 0xC0 0x0C pointer
    let mut pkt = vec![
        0x12, 0x34, // tx_id
        0x81, 0x80, // flags: standard response, NOERROR
        0x00, 0x01, // qdcount = 1
        0x00, 0x01, // ancount = 1
        0x00, 0x00, 0x00, 0x00, // nscount, arcount
    ];
    // Question: youtube.com
    pkt.extend_from_slice(&[7]);
    pkt.extend_from_slice(b"youtube");
    pkt.extend_from_slice(&[3]);
    pkt.extend_from_slice(b"com");
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

    // Answer: pointer to offset 12 (0xC00C)
    pkt.extend_from_slice(&[0xC0, 0x0C]);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
    pkt.extend_from_slice(&[142, 250, 190, 78]);

    let obs = DnsDissector::parse_message(&pkt).expect("Should parse DNS response");
    assert_eq!(obs.kind, DnsMessageKind::Response);
    assert_eq!(obs.qname, "youtube.com");
    assert_eq!(obs.answers.len(), 1);
    assert_eq!(obs.answers[0].rdata, "142.250.190.78");

    // Pointer loop guard
    let loop_pkt = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
    ];
    assert!(DnsDissector::parse_message(&loop_pkt).is_none());
}

#[test]
fn test_tls_sni_alpn_ja3_ja4_and_fragmented_reassembly() {
    let hs = build_client_hello_handshake(Some("chatgpt.com"), Some(&["h2", "http/1.1"]), false);
    let rec = wrap_tls_record(&hs);

    // Direct parse
    let parsed = TlsSniDissector::parse_tls_record(&rec);
    match parsed {
        TlsParseResult::Parsed(meta) => {
            assert_eq!(meta.sni.as_deref(), Some("chatgpt.com"));
            assert_eq!(meta.sni_status, SniStatus::Extracted);
            assert_eq!(meta.alpn, vec!["h2", "http/1.1"]);
            assert_eq!(meta.effective_tls_version, "TLS 1.3");
            assert_eq!(meta.ja3_hash.len(), 32);
            assert!(meta.ja4_fingerprint.starts_with("t13d"));
        }
        other => panic!("Expected Parsed, got {:?}", other),
    }

    // Fragmented TCP reassembly + duplicate suppression
    let mut reassembler = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(5));
    let flow = TcpFlowId {
        src_ip: std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        src_port: 51000,
        dst_ip: std::net::IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47)),
        dst_port: 443,
    };
    let now = Instant::now();
    let mid = rec.len() / 2;
    assert!(reassembler.feed_segment(flow, &rec[..mid], now).is_none());
    let meta = reassembler
        .feed_segment(flow, &rec[mid..], now)
        .expect("Second segment should complete ClientHello");
    assert_eq!(meta.sni.as_deref(), Some("chatgpt.com"));

    // Duplicate suppression on same flow
    assert!(reassembler.feed_segment(flow, &rec, now).is_none());

    // ECH outer SNI flagged honestly
    let ech_hs = build_client_hello_handshake(Some("cloudflare-ech.com"), Some(&["h2"]), true);
    if let TlsParseResult::Parsed(ech_meta) =
        TlsSniDissector::parse_tls_record(&wrap_tls_record(&ech_hs))
    {
        assert_eq!(ech_meta.sni_status, SniStatus::EncryptedEch);
        assert!(ech_meta.has_ech);
    } else {
        panic!("Expected ECH ClientHello to parse");
    }
}

#[test]
fn test_quic_v1_initial_decryption_and_unsupported_version_honesty() {
    let hs = build_client_hello_handshake(Some("www.youtube.com"), Some(&["h3"]), false);
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let quic_pkt = build_test_quic_v1_initial(&dcid, &hs);

    let meta = QuicDissector::parse_packet(&quic_pkt).expect("Should detect QUIC Long Header");
    assert_eq!(meta.version, QuicVersionKind::V1);
    assert_eq!(meta.crypto_status, QuicCryptoStatus::DecryptedClientHello);
    let hello = meta.client_hello.expect("Should extract QUIC ClientHello");
    assert_eq!(hello.sni.as_deref(), Some("www.youtube.com"));
    assert_eq!(hello.alpn, vec!["h3"]);
    assert!(hello.ja4_fingerprint.starts_with("q13d"));

    // Unsupported QUIC version must be reported honestly as UnsupportedVersion with no fabricated SNI
    let unsupported = vec![0xc0, 0xaa, 0xbb, 0xcc, 0xdd, 4, 1, 2, 3, 4, 0, 0, 0, 0];
    let unsup_meta = QuicDissector::parse_packet(&unsupported).unwrap();
    assert_eq!(
        unsup_meta.crypto_status,
        QuicCryptoStatus::UnsupportedVersion
    );
    assert!(unsup_meta.client_hello.is_none());
}

#[test]
fn test_app_classifier_and_correlation_engine() {
    let classifier = AppClassifier::new();
    let yt = classifier.classify(&ClassificationInput {
        dst_port: 443,
        protocol: 17,
        dns_qname: Some("youtubei.googleapis.com".into()),
        tls_sni: Some("www.youtube.com".into()),
        alpn: vec!["h3".into()],
        bytes_in: 500_000,
        bytes_out: 10_000,
        packets: 400,
        ..Default::default()
    });
    assert_eq!(yt.service_id, "youtube");
    assert_eq!(yt.confidence, ConfidenceLevel::High);

    let unknown_ip_only = classifier.classify(&ClassificationInput {
        dst_ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
        dst_port: 443,
        protocol: 6,
        ..Default::default()
    });
    assert_eq!(unknown_ip_only.service_id, "unclassified");
    assert_eq!(unknown_ip_only.confidence, ConfidenceLevel::Unknown);

    // CorrelationEngine integration
    let bus = EventBus::new(32);
    let corr = CorrelationEngine::new(Default::default(), Some(bus));
    let tuple = ConnectionTupleKey {
        managed_ip: std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        managed_port: 55123,
        remote_ip: std::net::IpAddr::V4(Ipv4Addr::new(157, 240, 22, 174)),
        remote_port: 443,
        protocol: 6,
    };
    corr.record_packet_flow(tuple.clone(), 1200);
    let snap = corr.snapshot();
    assert_eq!(snap.flows.len(), 1);
    let _ = Direction::Both;
}

#[tokio::test]
async fn test_device_registry_and_lab_api_endpoints() {
    let reg = DeviceRegistry::in_memory_for_testing();
    let (_view, tok1) = reg.enroll("win11-lab".into(), "Lab PC".into()).unwrap();
    assert!(reg.authenticate("win11-lab", &tok1));
    assert!(!reg.authenticate("win11-lab", "wrong-token"));

    let (_view2, tok2) = reg.rotate("win11-lab").unwrap();
    assert!(!reg.authenticate("win11-lab", &tok1));
    assert!(reg.authenticate("win11-lab", &tok2));

    reg.revoke("win11-lab").unwrap();
    assert!(!reg.authenticate("win11-lab", &tok2));

    let bus = EventBus::new(32);
    let hosts = Arc::new(parking_lot::RwLock::new(Vec::new()));
    let state = Arc::new(AppState::new_for_testing(
        bus,
        hosts,
        Some("op-secret".into()),
        None,
    ));
    let app = create_app(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{}", addr);
    let lab_resp: serde_json::Value = client
        .post(format!("{}/api/lab/run", base))
        .bearer_auth("op-secret")
        .json(&serde_json::json!({"profile": "Hardened"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lab_resp["ok"], true);
    assert_eq!(
        lab_resp["report"]["passed_checks"],
        lab_resp["report"]["total_checks"]
    );
}

#[test]
fn test_sequence_aware_tcp_reassembly_ooo_retransmit_gap_overlap_and_timeout() {
    let hs = build_client_hello_handshake(Some("instagram.com"), Some(&["h2"]), false);
    let rec = wrap_tls_record(&hs);
    let mid = rec.len() / 2;

    let mut reassembler = TcpHandshakeReassembler::new(16, 4096, Duration::from_secs(5));
    let flow = TcpFlowId {
        src_ip: "192.168.1.50".parse().unwrap(),
        src_port: 52000,
        dst_ip: "157.240.22.174".parse().unwrap(),
        dst_port: 443,
    };
    let now = Instant::now();
    assert!(reassembler
        .feed_segment_with_seq(flow, 1000 + mid as u32, &rec[mid..], now)
        .is_none());
    let meta = reassembler
        .feed_segment_with_seq(flow, 1000, &rec[..mid], now)
        .expect("Out-of-order segments should reassemble cleanly");
    assert_eq!(meta.sni.as_deref(), Some("instagram.com"));
    assert!(reassembler
        .feed_segment_with_seq(flow, 1000, &rec[..mid], now)
        .is_none());

    let flow_gap = TcpFlowId {
        src_port: 52001,
        ..flow
    };
    assert!(reassembler
        .feed_segment_with_seq(flow_gap, 2000, &rec[..10], now)
        .is_none());
    assert!(reassembler
        .feed_segment_with_seq(flow_gap, 2020, &rec[20..], now)
        .is_none());

    let flow_overlap = TcpFlowId {
        src_port: 52002,
        ..flow
    };
    assert!(reassembler
        .feed_segment_with_seq(flow_overlap, 3000, &rec[..20], now)
        .is_none());
    let mut conflicting = rec[10..30].to_vec();
    conflicting[0] ^= 0xff;
    assert!(reassembler
        .feed_segment_with_seq(flow_overlap, 3010, &conflicting, now)
        .is_none());

    let flow_timeout = TcpFlowId {
        src_port: 52003,
        ..flow
    };
    assert!(reassembler
        .feed_segment_with_seq(flow_timeout, 4000, &rec[..10], now)
        .is_none());
    assert_eq!(reassembler.active_pending_flows(), 2);
    let later = now + Duration::from_secs(10);
    let _ = reassembler.feed_segment_with_seq(
        TcpFlowId {
            src_port: 52004,
            ..flow
        },
        5000,
        b"GET / HTTP/1.1\r\n",
        later,
    );
    assert_eq!(reassembler.active_pending_flows(), 0);
}

#[test]
fn test_ipv6_inspect_filter_and_packet_parsing_with_extension_headers() {
    use rustrict::limiter::divert::build_target_filter_dual;
    use std::net::Ipv6Addr;

    let limiter = TrafficLimiter::new();
    limiter.set_dry_run_for_testing(true);
    let v6: Ipv6Addr = "2001:db8::50".parse().unwrap();
    limiter.inspect_v6(v6).unwrap();

    let filter = LAST_OPENED_FILTER.lock().clone().unwrap();
    assert!(filter.contains("ipv6.SrcAddr == 2001:db8::50"));
    assert_eq!(build_target_filter_dual(&[], &[]), "false");

    let hs = build_client_hello_handshake(Some("www.youtube.com"), Some(&["h2"]), false);
    let rec = wrap_tls_record(&hs);
    let tcp_len = 20 + rec.len();
    let hbh_len = 8usize;
    let payload_len = (hbh_len + tcp_len) as u16;

    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(0);
    pkt.push(64);
    pkt.extend_from_slice(&v6.octets());
    pkt.extend_from_slice(
        &"2607:f8b0:4005:80b::200e"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    pkt.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    pkt.extend_from_slice(&55000u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.push(0x50);
    pkt.push(0x18);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&rec);

    limiter.observe_packet(&pkt);
    let snap = limiter.correlation_engine().unwrap().snapshot();
    assert_eq!(snap.flows.len(), 1);
    assert_eq!(snap.flows[0].tls_sni.as_deref(), Some("www.youtube.com"));

    limiter.uninspect_v6(&v6);
    assert_eq!(LAST_OPENED_FILTER.lock().clone().unwrap(), "false");
}
