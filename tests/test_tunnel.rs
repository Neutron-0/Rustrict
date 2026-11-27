use rustrict::resilience::tunnel::{ResilientTunnel, ResilientTunnelConfig};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn test_tunnel_handshake_and_heartbeat() {
    let psk = [0x42u8; 32];
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 51820);
    let config = ResilientTunnelConfig {
        endpoint,
        psk,
        keepalive_secs: 25,
    };

    let tunnel = ResilientTunnel::new(config);
    let nonce = 123456789u64;

    // 1. Handshake frame crafting and verification
    let handshake_packet = tunnel.craft_handshake(nonce);
    assert!(handshake_packet.len() >= 40); // 8-byte type/magic + 8-byte nonce + 32-byte HMAC/tag
    let verified_nonce = ResilientTunnel::verify_handshake(&handshake_packet, &psk)
        .expect("Handshake should verify");
    assert_eq!(verified_nonce, nonce);

    // Tampered handshake should fail
    let mut bad_packet = handshake_packet.clone();
    bad_packet[10] ^= 0xFF;
    assert!(ResilientTunnel::verify_handshake(&bad_packet, &psk).is_err());

    // 2. Heartbeat frame crafting and verification
    let seq = 42u64;
    let heartbeat_packet = tunnel.craft_heartbeat(seq);
    let verified_seq = ResilientTunnel::verify_heartbeat(&heartbeat_packet, &psk)
        .expect("Heartbeat should verify");
    assert_eq!(verified_seq, seq);

    // 3. Roaming update
    let roaming_endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 51820);
    tunnel.update_roaming_endpoint(roaming_endpoint);
    assert_eq!(tunnel.current_endpoint(), roaming_endpoint);
}

#[test]
fn test_hmac_sha256_rfc4231_vector_and_replay_protection() {
    use rustrict::resilience::tunnel::{hmac_sha256, ReplayWindow, TunnelError};

    // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let expected: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];
    assert_eq!(mac, expected);

    // Replay window rejects duplicate or older sequences
    let mut window = ReplayWindow::new();
    assert!(window.accept(1).is_ok());
    assert!(window.accept(5).is_ok());
    assert_eq!(window.accept(5), Err(TunnelError::ReplayDetected));
    assert_eq!(window.accept(1), Err(TunnelError::ReplayDetected));
    assert!(window.accept(3).is_ok()); // out-of-order within window
    assert_eq!(window.accept(3), Err(TunnelError::ReplayDetected));
}

#[tokio::test]
async fn test_tunnel_live_udp_heartbeat_loopback() {
    let psk = [0x99u8; 32];
    let peer_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_socket.local_addr().unwrap();

    let tunnel = ResilientTunnel::new(ResilientTunnelConfig {
        endpoint: peer_addr,
        psk,
        keepalive_secs: 5,
    });

    let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sent = tunnel.send_heartbeat_udp(&client_socket, 77).await.unwrap();
    assert_eq!(sent, 48);

    let mut buf = [0u8; 128];
    let (n, _from) = peer_socket.recv_from(&mut buf).await.unwrap();
    let seq = ResilientTunnel::verify_heartbeat(&buf[..n], &psk).unwrap();
    assert_eq!(seq, 77);
}

#[test]
fn test_tunnel_daemon_live_udp_send_and_stop() {
    use rustrict::resilience::TunnelDaemon;

    let psk = [0x42u8; 32];
    let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let peer_addr = peer_socket.local_addr().unwrap();

    let mut daemon = TunnelDaemon::start(ResilientTunnelConfig {
        endpoint: peer_addr,
        psk,
        keepalive_secs: 1,
    })
    .unwrap();

    let mut buf = [0u8; 128];
    let (n, _) = peer_socket.recv_from(&mut buf).unwrap();
    let nonce = ResilientTunnel::verify_handshake(&buf[..n], &psk).unwrap();
    assert_eq!(nonce, 1);
    assert!(daemon.packets_sent() >= 1);

    daemon.stop();
}

#[test]
fn test_tunnel_data_packet_encrypt_decrypt_and_replay() {
    use rustrict::resilience::tunnel::{
        decrypt_and_verify_ip_packet, encrypt_and_frame_ip_packet, ReplayWindow, TunnelError,
    };

    let psk = [0x77u8; 32];
    let sample_ip_payload =
        b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\xc0\xa8\x01\x32\x08\x08\x08\x08";
    let frame = encrypt_and_frame_ip_packet(10, sample_ip_payload, &psk);
    assert_eq!(&frame[..8], b"RSTUN_DT");
    assert_ne!(&frame[16..16 + sample_ip_payload.len()], sample_ip_payload);

    let mut window = ReplayWindow::new();
    let (seq, decrypted) = decrypt_and_verify_ip_packet(&frame, &psk, &mut window).unwrap();
    assert_eq!(seq, 10);
    assert_eq!(decrypted, sample_ip_payload);

    // Replaying the same encrypted frame must fail
    assert_eq!(
        decrypt_and_verify_ip_packet(&frame, &psk, &mut window),
        Err(TunnelError::ReplayDetected)
    );
}
