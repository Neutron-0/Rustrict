use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SniStatus {
    Extracted,
    EncryptedEch,
    Absent,
    Incomplete,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsClientHelloMetadata {
    pub sni: Option<String>,
    pub sni_status: SniStatus,
    pub alpn: Vec<String>,
    pub record_version: u16,
    pub client_version: u16,
    pub supported_versions: Vec<u16>,
    pub effective_tls_version: String,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub elliptic_curves: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub has_ech: bool,
    pub ja3_string: String,
    pub ja3_hash: String,
    pub ja4_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsParseResult {
    Parsed(Box<TlsClientHelloMetadata>),
    Incomplete { expected_record_len: Option<usize> },
    NotClientHello,
    Malformed,
}

/// Dissector for extracting Server Name Indication (SNI), ALPN, TLS metadata,
/// and JA3/JA4 fingerprints from TLS ClientHello records and raw handshake frames.
pub struct TlsSniDissector;

impl TlsSniDissector {
    /// Inspects raw TCP payload bytes, verifies TLS record framing, and parses ClientHello extensions for SNI.
    pub fn extract_sni(payload: &[u8]) -> Option<String> {
        match Self::parse_tls_record(payload) {
            TlsParseResult::Parsed(meta) => meta.sni,
            _ => None,
        }
    }

    /// Parses a TLS record-framed ClientHello (`0x16` Handshake record).
    pub fn parse_tls_record(payload: &[u8]) -> TlsParseResult {
        if payload.is_empty() {
            return TlsParseResult::Incomplete {
                expected_record_len: None,
            };
        }
        if payload[0] != 0x16 {
            return TlsParseResult::NotClientHello;
        }
        if payload.len() < 5 {
            return TlsParseResult::Incomplete {
                expected_record_len: None,
            };
        }
        let record_version = u16::from_be_bytes([payload[1], payload[2]]);
        if !matches!(record_version, 0x0300..=0x0304) {
            return TlsParseResult::NotClientHello;
        }
        let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if record_len == 0 || record_len > 16_384 + 2048 {
            return TlsParseResult::Malformed;
        }
        let record_end = 5 + record_len;
        if payload.len() < record_end {
            return TlsParseResult::Incomplete {
                expected_record_len: Some(record_end),
            };
        }
        Self::parse_client_hello_handshake(&payload[5..record_end], record_version, false)
    }

    /// Parses a raw TLS Handshake ClientHello (`0x01 || len(3) || body`), used by both
    /// TCP TLS records and decrypted QUIC Initial CRYPTO frames.
    pub fn parse_client_hello_handshake(
        handshake: &[u8],
        record_version: u16,
        is_quic: bool,
    ) -> TlsParseResult {
        if handshake.is_empty() {
            return TlsParseResult::Incomplete {
                expected_record_len: None,
            };
        }
        if handshake[0] != 0x01 {
            return TlsParseResult::NotClientHello;
        }
        if handshake.len() < 4 {
            return TlsParseResult::Incomplete {
                expected_record_len: None,
            };
        }

        let hs_len = ((handshake[1] as usize) << 16)
            | ((handshake[2] as usize) << 8)
            | (handshake[3] as usize);
        let hs_end = 4 + hs_len;
        if handshake.len() < hs_end {
            return TlsParseResult::Incomplete {
                expected_record_len: Some(hs_end),
            };
        }

        let mut offset = 4;
        // ClientHello body: client_version (2) + random (32) = 34 bytes
        if offset + 34 > hs_end {
            return TlsParseResult::Malformed;
        }
        let client_version = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]);
        offset += 34;

        // Session ID length (1 byte) + Session ID
        if offset >= hs_end {
            return TlsParseResult::Malformed;
        }
        let session_id_len = handshake[offset] as usize;
        offset += 1;
        if offset + session_id_len > hs_end {
            return TlsParseResult::Malformed;
        }
        offset += session_id_len;

        // Cipher suites
        if offset + 2 > hs_end {
            return TlsParseResult::Malformed;
        }
        let cipher_suites_len =
            u16::from_be_bytes([handshake[offset], handshake[offset + 1]]) as usize;
        offset += 2;
        if !cipher_suites_len.is_multiple_of(2) || offset + cipher_suites_len > hs_end {
            return TlsParseResult::Malformed;
        }
        let mut cipher_suites = Vec::with_capacity(cipher_suites_len / 2);
        for chunk in handshake[offset..offset + cipher_suites_len]
            .as_chunks::<2>()
            .0
        {
            cipher_suites.push(u16::from_be_bytes(*chunk));
        }
        offset += cipher_suites_len;

        // Compression methods
        if offset >= hs_end {
            return TlsParseResult::Malformed;
        }
        let comp_len = handshake[offset] as usize;
        offset += 1;
        if offset + comp_len > hs_end {
            return TlsParseResult::Malformed;
        }
        offset += comp_len;

        // Extensions (optional in older SSLv3/TLS, standard in modern TLS)
        let mut sni: Option<String> = None;
        let mut alpn: Vec<String> = Vec::new();
        let mut supported_versions: Vec<u16> = Vec::new();
        let mut extensions: Vec<u16> = Vec::new();
        let mut elliptic_curves: Vec<u16> = Vec::new();
        let mut ec_point_formats: Vec<u8> = Vec::new();
        let mut has_ech = false;

        if offset + 2 <= hs_end {
            let extensions_len =
                u16::from_be_bytes([handshake[offset], handshake[offset + 1]]) as usize;
            offset += 2;
            let ext_end = offset + extensions_len;
            if ext_end > hs_end {
                return TlsParseResult::Malformed;
            }

            while offset + 4 <= ext_end {
                let ext_type = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]);
                let ext_len =
                    u16::from_be_bytes([handshake[offset + 2], handshake[offset + 3]]) as usize;
                offset += 4;
                if offset + ext_len > ext_end {
                    return TlsParseResult::Malformed;
                }
                let ext_data = &handshake[offset..offset + ext_len];
                extensions.push(ext_type);

                match ext_type {
                    0x0000 => {
                        // server_name
                        if ext_data.len() >= 2 {
                            let mut sn_off = 2;
                            while sn_off + 3 <= ext_data.len() {
                                let name_type = ext_data[sn_off];
                                let name_len = u16::from_be_bytes([
                                    ext_data[sn_off + 1],
                                    ext_data[sn_off + 2],
                                ]) as usize;
                                sn_off += 3;
                                if sn_off + name_len > ext_data.len() {
                                    break;
                                }
                                if name_type == 0x00 {
                                    if let Ok(host) =
                                        std::str::from_utf8(&ext_data[sn_off..sn_off + name_len])
                                    {
                                        sni = Some(host.to_string());
                                    }
                                }
                                sn_off += name_len;
                            }
                        }
                    }
                    0x0010 => {
                        // application_layer_protocol_negotiation (ALPN)
                        if ext_data.len() >= 2 {
                            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                            let mut alpn_off = 2;
                            let alpn_end = (2 + list_len).min(ext_data.len());
                            while alpn_off < alpn_end {
                                let proto_len = ext_data[alpn_off] as usize;
                                alpn_off += 1;
                                if alpn_off + proto_len > alpn_end {
                                    break;
                                }
                                if let Ok(proto) =
                                    std::str::from_utf8(&ext_data[alpn_off..alpn_off + proto_len])
                                {
                                    alpn.push(proto.to_string());
                                }
                                alpn_off += proto_len;
                            }
                        }
                    }
                    0x000a => {
                        // supported_groups (elliptic curves)
                        if ext_data.len() >= 2 {
                            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                            let end = (2 + list_len).min(ext_data.len());
                            for chunk in ext_data[2..end].as_chunks::<2>().0 {
                                elliptic_curves.push(u16::from_be_bytes(*chunk));
                            }
                        }
                    }
                    0x000b => {
                        // ec_point_formats
                        if !ext_data.is_empty() {
                            let list_len = ext_data[0] as usize;
                            let end = (1 + list_len).min(ext_data.len());
                            ec_point_formats.extend_from_slice(&ext_data[1..end]);
                        }
                    }
                    0x002b => {
                        // supported_versions
                        if !ext_data.is_empty() {
                            let list_len = ext_data[0] as usize;
                            let end = (1 + list_len).min(ext_data.len());
                            for chunk in ext_data[1..end].as_chunks::<2>().0 {
                                supported_versions.push(u16::from_be_bytes(*chunk));
                            }
                        }
                    }
                    0xfe0d => {
                        // encrypted_client_hello (ECH)
                        has_ech = true;
                    }
                    _ => {}
                }

                offset += ext_len;
            }
        }

        let effective_tls_version =
            resolve_tls_version(client_version, &supported_versions, is_quic);
        let sni_status = if has_ech
            && sni
                .as_deref()
                .map(is_generic_ech_cover_name)
                .unwrap_or(true)
        {
            SniStatus::EncryptedEch
        } else if sni.is_some() {
            SniStatus::Extracted
        } else if has_ech {
            SniStatus::EncryptedEch
        } else {
            SniStatus::Absent
        };

        let ja3_string = build_ja3_string(
            client_version,
            &cipher_suites,
            &extensions,
            &elliptic_curves,
            &ec_point_formats,
        );
        let ja3_hash = md5_hex(ja3_string.as_bytes());
        let ja4_fingerprint = build_ja4_fingerprint(
            is_quic,
            &effective_tls_version,
            sni.is_some(),
            &cipher_suites,
            &extensions,
            &alpn,
        );

        TlsParseResult::Parsed(Box::new(TlsClientHelloMetadata {
            sni,
            sni_status,
            alpn,
            record_version,
            client_version,
            supported_versions,
            effective_tls_version,
            cipher_suites,
            extensions,
            elliptic_curves,
            ec_point_formats,
            has_ech,
            ja3_string,
            ja3_hash,
            ja4_fingerprint,
        }))
    }
}

fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) as u8 == (val & 0xff) as u8)
}

fn is_generic_ech_cover_name(sni: &str) -> bool {
    // ECH outer SNI is often a CDN cover name like cloudflare-ech.com; keep real SNI if present,
    // but mark EncryptedEch when a known public ECH cover name is used.
    sni.eq_ignore_ascii_case("cloudflare-ech.com")
        || sni.eq_ignore_ascii_case("public.tls.ech")
        || sni.starts_with("ech-")
}

fn resolve_tls_version(client_version: u16, supported_versions: &[u16], is_quic: bool) -> String {
    let best = supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(client_version);
    let label = match best {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => "Unknown",
    };
    if is_quic {
        format!("QUIC/{}", label)
    } else {
        label.to_string()
    }
}

fn build_ja3_string(
    client_version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    curves: &[u16],
    ec_formats: &[u8],
) -> String {
    let c = ciphers
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let e = extensions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let g = curves
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let f = ec_formats
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");
    format!("{},{},{},{},{}", client_version, c, e, g, f)
}

fn build_ja4_fingerprint(
    is_quic: bool,
    effective_version: &str,
    has_sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    alpn: &[String],
) -> String {
    let proto = if is_quic { 'q' } else { 't' };
    let ver = if effective_version.contains("1.3") {
        "13"
    } else if effective_version.contains("1.2") {
        "12"
    } else if effective_version.contains("1.1") {
        "11"
    } else if effective_version.contains("1.0") {
        "10"
    } else {
        "00"
    };
    let sni_flag = if has_sni { 'd' } else { 'i' };

    let mut clean_ciphers: Vec<u16> = ciphers.iter().copied().filter(|v| !is_grease(*v)).collect();
    let cipher_count = clean_ciphers.len().min(99);
    clean_ciphers.sort_unstable();

    let mut clean_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let ext_count = clean_exts.len().min(99);
    // JA4_c excludes SNI (0x0000) and ALPN (0x0010) from sorted extension list
    let mut ja4_exts: Vec<u16> = clean_exts
        .drain(..)
        .filter(|v| *v != 0x0000 && *v != 0x0010)
        .collect();
    ja4_exts.sort_unstable();

    let alpn_tag = alpn
        .first()
        .map(|a| {
            let b = a.as_bytes();
            if b.len() >= 2 {
                format!("{}{}", b[0] as char, b[b.len() - 1] as char)
            } else if b.len() == 1 {
                format!("{}{}", b[0] as char, b[0] as char)
            } else {
                "00".to_string()
            }
        })
        .unwrap_or_else(|| "00".to_string());

    let cipher_csv = clean_ciphers
        .iter()
        .map(|c| format!("{:04x}", c))
        .collect::<Vec<_>>()
        .join(",");
    let ext_csv = ja4_exts
        .iter()
        .map(|e| format!("{:04x}", e))
        .collect::<Vec<_>>()
        .join(",");

    let cipher_hash = sha256_prefix12(cipher_csv.as_bytes());
    let ext_hash = sha256_prefix12(ext_csv.as_bytes());

    format!(
        "{}{}{}{:02}{:02}{}_{}_{}",
        proto, ver, sni_flag, cipher_count, ext_count, alpn_tag, cipher_hash, ext_hash
    )
}

fn sha256_prefix12(data: &[u8]) -> String {
    if data.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(data);
    digest
        .iter()
        .take(6)
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Compact RFC 1321 MD5 implementation solely for standard JA3 fingerprint digests.
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*w);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{:02x}", byte));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowId {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug)]
struct PendingHandshakeBuffer {
    base_seq: Option<u32>,
    /// Offset-keyed segments once `base_seq` is known.
    segments: BTreeMap<u32, Vec<u8>>,
    /// Raw-seq segments received before the initial `0x16` segment arrived (out-of-order).
    early_segments: Vec<(u32, Vec<u8>)>,
    total_bytes: usize,
    sequential_cursor: u32,
    last_updated: Instant,
}

impl PendingHandshakeBuffer {
    fn new(now: Instant) -> Self {
        Self {
            base_seq: None,
            segments: BTreeMap::new(),
            early_segments: Vec::new(),
            total_bytes: 0,
            sequential_cursor: 0,
            last_updated: now,
        }
    }

    fn insert_segment(&mut self, rel: u32, payload: &[u8], max_bytes: usize) -> Result<bool, ()> {
        let rel_usize = rel as usize;
        if rel_usize >= max_bytes || rel_usize.saturating_add(payload.len()) > max_bytes {
            return Err(());
        }
        if let Some(existing) = self.segments.get(&rel) {
            if existing.len() >= payload.len() {
                if &existing[..payload.len()] == payload {
                    return Ok(false);
                }
                return Err(());
            } else {
                if &payload[..existing.len()] != existing.as_slice() {
                    return Err(());
                }
                let growth = payload.len() - existing.len();
                if self.total_bytes.saturating_add(growth) > max_bytes {
                    return Err(());
                }
                self.total_bytes += growth;
                self.segments.insert(rel, payload.to_vec());
                return Ok(true);
            }
        }
        if self.total_bytes.saturating_add(payload.len()) > max_bytes {
            return Err(());
        }
        self.total_bytes += payload.len();
        self.segments.insert(rel, payload.to_vec());
        Ok(true)
    }

    fn promote_early(&mut self, base: u32, max_bytes: usize) -> bool {
        let early = std::mem::take(&mut self.early_segments);
        self.total_bytes = self.segments.values().map(|v| v.len()).sum();
        for (raw_seq, data) in early {
            let rel = raw_seq.wrapping_sub(base);
            if self.insert_segment(rel, &data, max_bytes).is_err() {
                return false;
            }
        }
        true
    }

    /// Reconstructs the contiguous gap-free prefix starting at offset 0.
    /// Returns `Err(())` if conflicting overlapping bytes are detected.
    fn assemble_contiguous(&self) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        for (&off, data) in &self.segments {
            let off_usize = off as usize;
            if off_usize > out.len() {
                // Missing sequence range (gap): stop assembly here
                break;
            }
            let overlap = out.len() - off_usize;
            if overlap > 0 {
                let cmp_len = overlap.min(data.len());
                if out[off_usize..off_usize + cmp_len] != data[..cmp_len] {
                    // Conflicting overlap: reject as ambiguous/malformed
                    return Err(());
                }
            }
            if data.len() > overlap {
                out.extend_from_slice(&data[overlap..]);
            }
        }
        Ok(out)
    }
}

/// Bounded, sequence-aware per-flow TCP ClientHello reassembler with memory/timeout limits,
/// out-of-order & retransmission handling, overlap conflict detection, and duplicate-event suppression.
pub struct TcpHandshakeReassembler {
    pending: HashMap<TcpFlowId, PendingHandshakeBuffer>,
    completed: HashMap<TcpFlowId, Instant>,
    suppressed_non_tls: HashSet<TcpFlowId>,
    max_flows: usize,
    max_bytes_per_flow: usize,
    idle_timeout: Duration,
}

impl TcpHandshakeReassembler {
    pub fn new(max_flows: usize, max_bytes_per_flow: usize, idle_timeout: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            completed: HashMap::new(),
            suppressed_non_tls: HashSet::new(),
            max_flows: max_flows.max(16),
            max_bytes_per_flow: max_bytes_per_flow.max(512),
            idle_timeout,
        }
    }

    pub fn active_pending_flows(&self) -> usize {
        self.pending.len()
    }

    /// Convenience wrapper for sequential callers without explicit TCP sequence numbers.
    pub fn feed_segment(
        &mut self,
        flow: TcpFlowId,
        tcp_payload: &[u8],
        now: Instant,
    ) -> Option<TlsClientHelloMetadata> {
        let seq = self
            .pending
            .get(&flow)
            .map(|p| p.sequential_cursor)
            .unwrap_or(1);
        let res = self.feed_segment_with_seq(flow, seq, tcp_payload, now);
        if let Some(p) = self.pending.get_mut(&flow) {
            p.sequential_cursor = seq.wrapping_add(tcp_payload.len() as u32);
        }
        res
    }

    /// Sequence-aware TCP segment ingestion for client->server flows.
    /// Handles out-of-order delivery, duplicate retransmissions, missing gaps, and overlapping ambiguities.
    pub fn feed_segment_with_seq(
        &mut self,
        flow: TcpFlowId,
        seq: u32,
        tcp_payload: &[u8],
        now: Instant,
    ) -> Option<TlsClientHelloMetadata> {
        if tcp_payload.is_empty()
            || self.completed.contains_key(&flow)
            || self.suppressed_non_tls.contains(&flow)
        {
            return None;
        }

        self.evict_expired(now);

        if !self.pending.contains_key(&flow) {
            if tcp_payload.starts_with(b"GET ")
                || tcp_payload.starts_with(b"POST ")
                || tcp_payload.starts_with(b"HEAD ")
                || tcp_payload.starts_with(b"HTTP/")
            {
                self.suppressed_non_tls.insert(flow);
                if self.suppressed_non_tls.len() > self.max_flows * 2 {
                    self.suppressed_non_tls.clear();
                }
                return None;
            }
            if self.pending.len() >= self.max_flows {
                if let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, v)| v.last_updated)
                    .map(|(k, _)| *k)
                {
                    self.pending.remove(&oldest_key);
                }
            }
            self.pending.insert(flow, PendingHandshakeBuffer::new(now));
        }

        let entry = self.pending.get_mut(&flow)?;
        entry.last_updated = now;

        let looks_like_tls_handshake_start = tcp_payload.len() >= 3
            && tcp_payload[0] == 0x16
            && matches!(
                u16::from_be_bytes([tcp_payload[1], tcp_payload[2]]),
                0x0300..=0x0304
            );

        if entry.base_seq.is_none() {
            if looks_like_tls_handshake_start {
                entry.base_seq = Some(seq);
                entry.sequential_cursor = seq;
                if !entry.promote_early(seq, self.max_bytes_per_flow) {
                    self.pending.remove(&flow);
                    self.suppressed_non_tls.insert(flow);
                    return None;
                }
            } else {
                // Might be an out-of-order segment arriving before segment 1; buffer boundedly.
                for (existing_seq, existing_data) in &mut entry.early_segments {
                    if *existing_seq == seq {
                        if existing_data.len() >= tcp_payload.len() {
                            if &existing_data[..tcp_payload.len()] == tcp_payload {
                                return None;
                            }
                            self.pending.remove(&flow);
                            self.suppressed_non_tls.insert(flow);
                            return None;
                        } else if &tcp_payload[..existing_data.len()] == existing_data.as_slice() {
                            let growth = tcp_payload.len() - existing_data.len();
                            if entry.total_bytes.saturating_add(growth) > self.max_bytes_per_flow {
                                self.pending.remove(&flow);
                                self.suppressed_non_tls.insert(flow);
                                return None;
                            }
                            entry.total_bytes += growth;
                            *existing_data = tcp_payload.to_vec();
                            return None;
                        } else {
                            self.pending.remove(&flow);
                            self.suppressed_non_tls.insert(flow);
                            return None;
                        }
                    }
                }
                if entry.early_segments.len() >= 4
                    || entry.total_bytes.saturating_add(tcp_payload.len()) > self.max_bytes_per_flow
                {
                    self.pending.remove(&flow);
                    self.suppressed_non_tls.insert(flow);
                    return None;
                }
                entry.total_bytes += tcp_payload.len();
                entry.early_segments.push((seq, tcp_payload.to_vec()));
                return None;
            }
        }

        let base = entry.base_seq?;
        let rel_off = seq.wrapping_sub(base);
        match entry.insert_segment(rel_off, tcp_payload, self.max_bytes_per_flow) {
            Ok(false) => return None,
            Ok(true) => {}
            Err(()) => {
                self.pending.remove(&flow);
                self.suppressed_non_tls.insert(flow);
                return None;
            }
        }

        let assembled = match entry.assemble_contiguous() {
            Ok(buf) => buf,
            Err(()) => {
                self.pending.remove(&flow);
                self.suppressed_non_tls.insert(flow);
                return None;
            }
        };

        if assembled.is_empty() || assembled[0] != 0x16 {
            return None;
        }

        match TlsSniDissector::parse_tls_record(&assembled) {
            TlsParseResult::Parsed(meta) => {
                self.pending.remove(&flow);
                self.completed.insert(flow, now);
                Some(*meta)
            }
            TlsParseResult::Incomplete { .. } => None,
            TlsParseResult::NotClientHello | TlsParseResult::Malformed => {
                self.pending.remove(&flow);
                self.suppressed_non_tls.insert(flow);
                None
            }
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        let ttl = self.idle_timeout;
        self.pending
            .retain(|_, v| now.saturating_duration_since(v.last_updated) <= ttl);
        self.completed
            .retain(|_, ts| now.saturating_duration_since(*ts) <= Duration::from_secs(300));
    }
}

#[cfg(test)]
mod reassembler_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_flow(port: u16) -> TcpFlowId {
        TcpFlowId {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            src_port: port,
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
        }
    }

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let server_name_entry_len = 1 + 2 + sni_bytes.len();
        let server_name_list_len = server_name_entry_len;
        let sni_ext_data_len = 2 + server_name_list_len;
        let sni_ext_len = 4 + sni_ext_data_len;

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // Session ID len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // Compression methods
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]); // server_name ext
        body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        body.extend_from_slice(&(server_name_list_len as u16).to_be_bytes());
        body.push(0x00); // host_name
        body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_bytes);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn shorter_then_longer_identical_overlap_succeeds() {
        let mut r = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("example.com");
        let flow = test_flow(50001);
        assert!(r
            .feed_segment_with_seq(flow, 1000, &ch[..10], now)
            .is_none());
        assert!(r
            .feed_segment_with_seq(flow, 1000, &ch[..25], now)
            .is_none());
        let parsed = r
            .feed_segment_with_seq(flow, 1025, &ch[25..], now)
            .expect("should parse");
        assert_eq!(parsed.sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn shorter_then_longer_conflicting_overlap_rejects() {
        let mut r = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("conflict.example");
        let flow = test_flow(50002);
        assert!(r
            .feed_segment_with_seq(flow, 1000, &ch[..10], now)
            .is_none());
        let mut mutated = ch[..25].to_vec();
        mutated[7] ^= 0xff;
        assert!(r.feed_segment_with_seq(flow, 1000, &mutated, now).is_none());
        assert!(r.suppressed_non_tls.contains(&flow));
    }

    #[test]
    fn longer_then_shorter_identical_and_conflicting() {
        let mut r = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("shorter.example");
        let f1 = test_flow(50003);
        assert!(r.feed_segment_with_seq(f1, 2000, &ch[..25], now).is_none());
        assert!(r.feed_segment_with_seq(f1, 2000, &ch[..10], now).is_none());
        let parsed = r
            .feed_segment_with_seq(f1, 2025, &ch[25..], now)
            .expect("should parse");
        assert_eq!(parsed.sni.as_deref(), Some("shorter.example"));

        let f2 = test_flow(50004);
        assert!(r.feed_segment_with_seq(f2, 2000, &ch[..25], now).is_none());
        let mut bad = ch[..10].to_vec();
        bad[8] ^= 0xff;
        assert!(r.feed_segment_with_seq(f2, 2000, &bad, now).is_none());
        assert!(r.suppressed_non_tls.contains(&f2));
    }

    #[test]
    fn duplicate_retransmissions_do_not_inflate_total_bytes() {
        let mut r = TcpHandshakeReassembler::new(32, 512, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("dup.example");
        assert!(ch.len() < 512);
        let flow = test_flow(50005);
        assert!(r
            .feed_segment_with_seq(flow, 3000, &ch[..30], now)
            .is_none());
        for _ in 0..30 {
            assert!(r
                .feed_segment_with_seq(flow, 3000, &ch[..30], now)
                .is_none());
        }
        let parsed = r
            .feed_segment_with_seq(flow, 3030, &ch[30..], now)
            .expect("should parse");
        assert_eq!(parsed.sni.as_deref(), Some("dup.example"));
    }

    #[test]
    fn early_out_of_order_duplicate_and_conflict() {
        let mut r = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("ooo.example");
        let flow = test_flow(50006);
        assert!(r
            .feed_segment_with_seq(flow, 4020, &ch[20..], now)
            .is_none());
        assert!(r
            .feed_segment_with_seq(flow, 4020, &ch[20..], now)
            .is_none());
        let parsed = r
            .feed_segment_with_seq(flow, 4000, &ch[..20], now)
            .expect("should assemble");
        assert_eq!(parsed.sni.as_deref(), Some("ooo.example"));

        let f_bad = test_flow(50007);
        assert!(r
            .feed_segment_with_seq(f_bad, 4020, &ch[20..30], now)
            .is_none());
        let mut bad = ch[20..35].to_vec();
        bad[2] ^= 0xff;
        assert!(r.feed_segment_with_seq(f_bad, 4020, &bad, now).is_none());
        assert!(r.suppressed_non_tls.contains(&f_bad));
    }

    #[test]
    fn seq_wraparound_and_duplicate_completion_suppression() {
        let mut r = TcpHandshakeReassembler::new(32, 4096, Duration::from_secs(10));
        let now = Instant::now();
        let ch = build_client_hello("wrap.example");
        let flow = test_flow(50008);
        let base = u32::MAX - 10;
        assert!(r
            .feed_segment_with_seq(flow, base, &ch[..20], now)
            .is_none());
        let parsed = r
            .feed_segment_with_seq(flow, base.wrapping_add(20), &ch[20..], now)
            .expect("should parse across wrap");
        assert_eq!(parsed.sni.as_deref(), Some("wrap.example"));
        assert!(r.feed_segment_with_seq(flow, base, &ch, now).is_none());
    }
}
