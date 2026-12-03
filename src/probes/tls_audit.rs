use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use crate::core::assessment::{AuditFinding, AuditSeverity};

/// Audits TLS security posture on a target port
pub fn audit_tls_posture(ip: Ipv4Addr, port: u16) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let host_str = ip.to_string();

    // 1. Probe Modern TLS (TLS 1.2 / 1.3 ClientHello with SNI, supported versions, groups and signatures)
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

        let modern_hello = craft_tls_client_hello(0x03, 0x03, &host_str);
        if stream.write_all(&modern_hello).is_ok() {
            if let Some(buf) = read_full_tls_record(&mut stream, Duration::from_millis(1500)) {
                if buf.len() >= 11 && buf[0] == 22 && buf.len() > 5 && buf[5] == 2 {
                    let (server_version, negotiated_cipher) = parse_server_hello(&buf);
                    if server_version >= 0x0303 {
                        let ver_desc = if server_version == 0x0304 {
                            "TLS 1.3"
                        } else {
                            "TLS 1.2"
                        };
                        findings.push(AuditFinding::new(
                            "SEC-TLS-MODERN",
                            "Modern TLS Protocol Supported",
                            ip,
                            Some(port),
                            AuditSeverity::Info,
                            &format!(
                                "The server successfully negotiated modern {} (0x{:04x}).",
                                ver_desc, server_version
                            ),
                            "Maintain current protocol configurations.",
                        ));
                    }

                    if let Some(cipher) = negotiated_cipher {
                        if is_weak_cipher(cipher) {
                            findings.push(AuditFinding::new(
                                "SEC-TLS-WEAK-CIPHER",
                                "Insecure / Weak Cipher Suite Accepted",
                                ip,
                                Some(port),
                                AuditSeverity::High,
                                &format!("Server selected weak cipher suite (0x{:04x}) susceptible to known cryptanalytic attacks.", cipher),
                                "Disable RC4, 3DES (Sweet32), and CBC-mode ciphers in favor of AES-GCM or CHACHA20-POLY1305.",
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. Probe Legacy Deprecated Protocols via Discrete Targeted Handshakes
    for &(major, minor, rule_id, title, sev, desc, rec) in &[
        (
            0x03,
            0x00,
            "SEC-TLS-SSL3",
            "SSL 3.0 Deprecated Protocol Supported",
            AuditSeverity::Critical,
            "The server accepted legacy SSL 3.0, vulnerable to POODLE and known cryptographic breaks.",
            "Disable SSL 3.0 in server configurations. Enforce TLS 1.2 or TLS 1.3.",
        ),
        (
            0x03,
            0x01,
            "SEC-TLS-1.0",
            "TLS 1.0 Deprecated Protocol Supported",
            AuditSeverity::High,
            "The server accepted deprecated TLS 1.0, which lacks modern AEAD cipher suites and is prohibited by PCI-DSS.",
            "Disable TLS 1.0 and require TLS 1.2 or TLS 1.3.",
        ),
        (
            0x03,
            0x02,
            "SEC-TLS-1.1",
            "TLS 1.1 Deprecated Protocol Supported",
            AuditSeverity::Medium,
            "The server accepted deprecated TLS 1.1.",
            "Migrate to TLS 1.2 or TLS 1.3.",
        ),
    ] {
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

            let probe_hello = craft_tls_client_hello(major, minor, &host_str);
            if stream.write_all(&probe_hello).is_ok() {
                if let Some(buf) = read_full_tls_record(&mut stream, Duration::from_millis(1500)) {
                    if buf.len() >= 11 && buf[0] == 22 && buf.len() > 5 && buf[5] == 2 {
                        let (server_version, _) = parse_server_hello(&buf);
                        let matched = match (major, minor) {
                            (3, 0) => server_version == 0x0300,
                            (3, 1) => server_version == 0x0301,
                            (3, 2) => server_version == 0x0302,
                            _ => false,
                        };
                        if matched {
                            findings.push(AuditFinding::new(
                                rule_id,
                                title,
                                ip,
                                Some(port),
                                sev,
                                desc,
                                rec,
                            ));
                        }
                    }
                }
            }
        }
    }

    findings
}

pub fn is_weak_cipher(cipher: u16) -> bool {
    matches!(
        cipher,
        0x0004 | 0x0005 // RC4
        | 0x000A | 0x0013 | 0x0016 // 3DES
        | 0x0001 | 0x0002 // NULL
        | 0x0003 | 0x0006 | 0x0007 // DES / Export
        // CBC-mode suites that the probe itself offers in its ClientHello.
        // A server selecting one of these must be reported as weak, otherwise
        // detection contradicts the report's own remediation advice.
        | 0x002F | 0x0035 | 0x0032 | 0x0033 | 0x0038 | 0x0039
        | 0x003C | 0x003D | 0x009C | 0x009D
        | 0xC009 | 0xC00A | 0xC013 | 0xC014
        | 0xC023 | 0xC024 | 0xC027 | 0xC028
    )
}

/// Reads a complete TLS record from a stream, handling record header and fragmented reads.
pub fn read_full_tls_record<R: Read>(stream: &mut R, timeout: Duration) -> Option<Vec<u8>> {
    let mut header = [0u8; 5];
    let start = std::time::Instant::now();
    let mut header_read = 0;
    while header_read < 5 {
        if start.elapsed() >= timeout {
            return None;
        }
        match stream.read(&mut header[header_read..]) {
            Ok(0) => return None,
            Ok(n) => header_read += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }

    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if payload_len > 16384 + 2048 {
        return None;
    }

    let mut record = Vec::with_capacity(5 + payload_len);
    record.extend_from_slice(&header);
    record.resize(5 + payload_len, 0);

    let mut body_read = 0;
    while body_read < payload_len {
        if start.elapsed() >= timeout {
            return None;
        }
        match stream.read(&mut record[5 + body_read..]) {
            Ok(0) => break,
            Ok(n) => body_read += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }

    if body_read == payload_len {
        Some(record)
    } else {
        None
    }
}

/// Parses a ServerHello message, returning the negotiated protocol version and cipher suite.
/// Checks the TLS 1.3 `supported_versions` extension (0x002b).
pub fn parse_server_hello(record: &[u8]) -> (u16, Option<u16>) {
    if record.len() < 11 || record[0] != 22 || record[5] != 2 {
        return (0, None);
    }

    let mut version = u16::from_be_bytes([record[9], record[10]]);
    let mut cipher = None;

    if record.len() > 43 {
        let session_id_len = record[43] as usize;
        let cipher_offset = 44 + session_id_len;
        if cipher_offset + 2 <= record.len() {
            cipher = Some(u16::from_be_bytes([
                record[cipher_offset],
                record[cipher_offset + 1],
            ]));

            let comp_offset = cipher_offset + 2;
            if comp_offset < record.len() {
                let ext_start = comp_offset + 1;
                if ext_start + 2 <= record.len() {
                    let ext_total_len =
                        u16::from_be_bytes([record[ext_start], record[ext_start + 1]]) as usize;
                    let mut curr = ext_start + 2;
                    let ext_end = (curr + ext_total_len).min(record.len());

                    while curr + 4 <= ext_end {
                        let ext_type = u16::from_be_bytes([record[curr], record[curr + 1]]);
                        let ext_len =
                            u16::from_be_bytes([record[curr + 2], record[curr + 3]]) as usize;
                        curr += 4;

                        if ext_type == 0x002b && ext_len >= 2 && curr + 2 <= ext_end {
                            // supported_versions extension in TLS 1.3 ServerHello
                            let selected_ver = u16::from_be_bytes([record[curr], record[curr + 1]]);
                            if selected_ver == 0x0304 {
                                version = 0x0304;
                            }
                        }
                        curr += ext_len;
                    }
                }
            }
        }
    }

    (version, cipher)
}

pub fn craft_tls_client_hello(major: u8, minor: u8, host: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(256);

    // TLS Plaintext Record
    packet.push(22); // ContentType: Handshake
    packet.extend_from_slice(&[major, minor]); // Record Version

    // Record length placeholder at [3..5]
    let record_len_pos = packet.len();
    packet.extend_from_slice(&[0x00, 0x00]);

    // Handshake Type: ClientHello (1)
    packet.push(1);
    // Handshake length (3 bytes) placeholder
    let body_len_pos = packet.len();
    packet.extend_from_slice(&[0x00, 0x00, 0x00]);

    let body_start = packet.len();
    // Client Version
    packet.extend_from_slice(&[major, minor]);
    // Random (32 bytes) populated using CSPRNG + Unix timestamp
    let mut random_bytes = [0u8; 32];
    let _ = getrandom::getrandom(&mut random_bytes);
    let now_secs = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32)
        .to_be_bytes();
    random_bytes[0..4].copy_from_slice(&now_secs);
    packet.extend_from_slice(&random_bytes);
    // Session ID Length (0)
    packet.push(0);

    // Cipher Suites
    let ciphers: &[u16] = &[
        0x1301, // TLS_AES_128_GCM_SHA256 (TLS 1.3)
        0x1302, // TLS_AES_256_GCM_SHA384 (TLS 1.3)
        0x1303, // TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3)
        0xC02F, // ECDHE-RSA-AES128-GCM-SHA256
        0xC030, // ECDHE-RSA-AES256-GCM-SHA384
        0xC013, // ECDHE-RSA-AES128-SHA
        0xC014, // ECDHE-RSA-AES256-SHA
        0x009C, // RSA-AES128-GCM-SHA256
        0x002F, // RSA-AES128-SHA
        0x0035, // RSA-AES256-SHA
        0x000A, // 3DES-EDE-CBC-SHA
        0x0005, // RC4-SHA
        0x0004, // RC4-MD5
    ];
    packet.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        packet.extend_from_slice(&c.to_be_bytes());
    }

    // Compression Methods: 1 method, 0 (null)
    packet.push(1);
    packet.push(0);

    // Extensions for ClientHello
    let mut extensions = Vec::new();

    // 1. SNI Extension (0x0000) for virtual hosting
    if !host.is_empty() {
        let mut sni_data = Vec::new();
        let host_bytes = host.as_bytes();
        let list_len = (host_bytes.len() + 3) as u16;
        sni_data.extend_from_slice(&list_len.to_be_bytes());
        sni_data.push(0); // NameType: host_name
        sni_data.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(host_bytes);

        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);
    }

    if major == 3 && minor >= 3 {
        // 2. Supported Versions extension (0x002b)
        let versions: &[u16] = &[0x0304, 0x0303];
        let mut ver_data = Vec::new();
        ver_data.push((versions.len() * 2) as u8);
        for &v in versions {
            ver_data.extend_from_slice(&v.to_be_bytes());
        }
        extensions.extend_from_slice(&0x002bu16.to_be_bytes());
        extensions.extend_from_slice(&(ver_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ver_data);

        // 3. Supported Groups extension (0x000a)
        let groups: &[u16] = &[0x001d, 0x0017, 0x0018];
        let mut group_data = Vec::new();
        group_data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for &g in groups {
            group_data.extend_from_slice(&g.to_be_bytes());
        }
        extensions.extend_from_slice(&0x000au16.to_be_bytes());
        extensions.extend_from_slice(&(group_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&group_data);

        // 4. Signature Algorithms extension (0x000d)
        let sig_algs: &[u16] = &[0x0403, 0x0804, 0x0401, 0x0501];
        let mut sig_data = Vec::new();
        sig_data.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
        for &s in sig_algs {
            sig_data.extend_from_slice(&s.to_be_bytes());
        }
        extensions.extend_from_slice(&0x000du16.to_be_bytes());
        extensions.extend_from_slice(&(sig_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sig_data);

        packet.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        packet.extend_from_slice(&extensions);
    }

    let body_len = (packet.len() - body_start) as u32;
    packet[body_len_pos..body_len_pos + 3].copy_from_slice(&body_len.to_be_bytes()[1..4]);

    let record_len = (packet.len() - (record_len_pos + 2)) as u16;
    packet[record_len_pos..record_len_pos + 2].copy_from_slice(&record_len.to_be_bytes());

    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_craft_tls_client_hello_includes_extensions() {
        let hello = craft_tls_client_hello(0x03, 0x03, "example.com");
        assert!(hello.len() > 100);
        assert_eq!(hello[0], 22); // Handshake
        assert_eq!(hello[1], 3);
        assert_eq!(hello[2], 3);
        assert_eq!(hello[5], 1); // ClientHello
                                 // Verify SNI host string is present in bytes
        assert!(hello
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"));
    }

    #[test]
    fn test_parse_server_hello_tls13_supported_versions() {
        // Construct a ServerHello record with 0x0303 in header but 0x0304 in supported_versions extension
        let mut record = vec![
            22, 0x03, 0x03, 0x00, 0x38, // Record header (type=22, ver=3.3, len=56)
            2, 0x00, 0x00, 0x34, // Handshake (type=2 ServerHello, len=52)
            0x03, 0x03, // Legacy version in ServerHello body
        ];
        record.extend_from_slice(&[0x99; 32]); // Random
        record.push(0); // Session ID len = 0
        record.extend_from_slice(&[0x13, 0x01]); // Cipher: TLS_AES_128_GCM_SHA256
        record.push(0); // Compression = 0
                        // Extensions
        record.extend_from_slice(&[0x00, 0x06]); // Extensions total len = 6
        record.extend_from_slice(&[0x00, 0x2b]); // Ext type 0x002b (supported_versions)
        record.extend_from_slice(&[0x00, 0x02]); // Ext len = 2
        record.extend_from_slice(&[0x03, 0x04]); // Selected version = TLS 1.3

        let (ver, cipher) = parse_server_hello(&record);
        assert_eq!(
            ver, 0x0304,
            "Must identify TLS 1.3 via supported_versions extension"
        );
        assert_eq!(cipher, Some(0x1301));
    }

    #[test]
    fn test_read_full_tls_record_handles_split_reads() {
        struct ChunkedReader {
            data: Vec<u8>,
            pos: usize,
            chunk_size: usize,
        }
        impl Read for ChunkedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let to_take = self
                    .chunk_size
                    .min(self.data.len() - self.pos)
                    .min(buf.len());
                buf[..to_take].copy_from_slice(&self.data[self.pos..self.pos + to_take]);
                self.pos += to_take;
                Ok(to_take)
            }
        }

        let payload = vec![22, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut reader = ChunkedReader {
            data: payload.clone(),
            pos: 0,
            chunk_size: 3, // Delivers only 3 bytes per read
        };

        let result = read_full_tls_record(&mut reader, Duration::from_millis(500))
            .expect("Read complete record");
        assert_eq!(result, payload);
    }
}
