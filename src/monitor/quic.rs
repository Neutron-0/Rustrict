use ring::aead::{self, quic as ring_quic, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf;
use serde::{Deserialize, Serialize};

use crate::monitor::tls_sni::{TlsClientHelloMetadata, TlsParseResult, TlsSniDissector};

/// RFC 9001 Section 5.2 Initial Salt for QUIC v1 (0x00000001).
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuicVersionKind {
    V1,
    V2,
    VersionNegotiation,
    Unsupported(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuicCryptoStatus {
    DecryptedClientHello,
    EncryptedOrIntegrityFailed,
    UnsupportedVersion,
    NonInitialPacket,
    Incomplete,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicInitialMetadata {
    pub version_raw: u32,
    pub version: QuicVersionKind,
    pub dcid_hex: String,
    pub scid_hex: String,
    pub packet_type_raw: u8,
    pub crypto_status: QuicCryptoStatus,
    pub client_hello: Option<TlsClientHelloMetadata>,
}

pub struct QuicDissector;

impl QuicDissector {
    /// Inspects a UDP payload (typically port 443) for a QUIC Long Header Initial packet.
    /// Returns `None` if the packet is not a QUIC Long Header packet.
    pub fn parse_packet(payload: &[u8]) -> Option<QuicInitialMetadata> {
        if payload.len() < 7 {
            return None;
        }
        let first_byte = payload[0];
        // Long Header: bit 7 (0x80) must be 1. Fixed bit 6 (0x40) is 1 for QUIC v1/v2.
        if (first_byte & 0x80) == 0 {
            return None;
        }
        let version_raw = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let version = match version_raw {
            0x0000_0001 => QuicVersionKind::V1,
            0x6b33_43cf => QuicVersionKind::V2,
            0x0000_0000 => QuicVersionKind::VersionNegotiation,
            other => QuicVersionKind::Unsupported(other),
        };

        let mut offset = 5;
        let dcid_len = payload[offset] as usize;
        offset += 1;
        if dcid_len > 20 || offset + dcid_len >= payload.len() {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex: String::new(),
                scid_hex: String::new(),
                packet_type_raw: (first_byte >> 4) & 0x03,
                crypto_status: QuicCryptoStatus::Malformed,
                client_hello: None,
            });
        }
        let dcid = &payload[offset..offset + dcid_len];
        offset += dcid_len;

        if offset >= payload.len() {
            return None;
        }
        let scid_len = payload[offset] as usize;
        offset += 1;
        if scid_len > 20 || offset + scid_len > payload.len() {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex: to_hex(dcid),
                scid_hex: String::new(),
                packet_type_raw: (first_byte >> 4) & 0x03,
                crypto_status: QuicCryptoStatus::Malformed,
                client_hello: None,
            });
        }
        let scid = &payload[offset..offset + scid_len];
        offset += scid_len;

        let packet_type_raw = (first_byte >> 4) & 0x03;
        let dcid_hex = to_hex(dcid);
        let scid_hex = to_hex(scid);

        if version == QuicVersionKind::VersionNegotiation || (first_byte & 0x40) == 0 {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: QuicCryptoStatus::UnsupportedVersion,
                client_hello: None,
            });
        }

        let is_initial = match version {
            QuicVersionKind::V1 => packet_type_raw == 0,
            QuicVersionKind::V2 => packet_type_raw == 1,
            _ => false,
        };

        if !matches!(version, QuicVersionKind::V1) {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: if matches!(version, QuicVersionKind::V2) && !is_initial {
                    QuicCryptoStatus::NonInitialPacket
                } else {
                    QuicCryptoStatus::UnsupportedVersion
                },
                client_hello: None,
            });
        }

        if !is_initial {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: QuicCryptoStatus::NonInitialPacket,
                client_hello: None,
            });
        }

        // Token length (varint) + Token
        let (token_len, next_off) = match read_varint(payload, offset) {
            Some(v) => v,
            None => {
                return Some(QuicInitialMetadata {
                    version_raw,
                    version,
                    dcid_hex,
                    scid_hex,
                    packet_type_raw,
                    crypto_status: QuicCryptoStatus::Incomplete,
                    client_hello: None,
                });
            }
        };
        offset = next_off;
        if offset + (token_len as usize) > payload.len() {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: QuicCryptoStatus::Incomplete,
                client_hello: None,
            });
        }
        offset += token_len as usize;

        // Remaining payload Length (varint)
        let (quic_len, pn_offset) = match read_varint(payload, offset) {
            Some(v) => v,
            None => {
                return Some(QuicInitialMetadata {
                    version_raw,
                    version,
                    dcid_hex,
                    scid_hex,
                    packet_type_raw,
                    crypto_status: QuicCryptoStatus::Incomplete,
                    client_hello: None,
                });
            }
        };

        let packet_end = pn_offset.saturating_add(quic_len as usize);
        if packet_end > payload.len() || pn_offset + 4 + 16 > packet_end {
            return Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: QuicCryptoStatus::Incomplete,
                client_hello: None,
            });
        }

        // Decrypt QUIC v1 Initial packet using RFC 9001 Section 5.2
        match decrypt_quic_v1_initial(payload, pn_offset, packet_end, dcid) {
            Some(plaintext) => {
                let crypto_bytes = extract_crypto_stream(&plaintext);
                if crypto_bytes.is_empty() {
                    return Some(QuicInitialMetadata {
                        version_raw,
                        version,
                        dcid_hex,
                        scid_hex,
                        packet_type_raw,
                        crypto_status: QuicCryptoStatus::Incomplete,
                        client_hello: None,
                    });
                }
                match TlsSniDissector::parse_client_hello_handshake(&crypto_bytes, 0x0303, true) {
                    TlsParseResult::Parsed(meta) => Some(QuicInitialMetadata {
                        version_raw,
                        version,
                        dcid_hex,
                        scid_hex,
                        packet_type_raw,
                        crypto_status: QuicCryptoStatus::DecryptedClientHello,
                        client_hello: Some(*meta),
                    }),
                    TlsParseResult::Incomplete { .. } => Some(QuicInitialMetadata {
                        version_raw,
                        version,
                        dcid_hex,
                        scid_hex,
                        packet_type_raw,
                        crypto_status: QuicCryptoStatus::Incomplete,
                        client_hello: None,
                    }),
                    _ => Some(QuicInitialMetadata {
                        version_raw,
                        version,
                        dcid_hex,
                        scid_hex,
                        packet_type_raw,
                        crypto_status: QuicCryptoStatus::Malformed,
                        client_hello: None,
                    }),
                }
            }
            None => Some(QuicInitialMetadata {
                version_raw,
                version,
                dcid_hex,
                scid_hex,
                packet_type_raw,
                crypto_status: QuicCryptoStatus::EncryptedOrIntegrityFailed,
                client_hello: None,
            }),
        }
    }
}

fn decrypt_quic_v1_initial(
    packet: &[u8],
    pn_offset: usize,
    packet_end: usize,
    dcid: &[u8],
) -> Option<Vec<u8>> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &QUIC_V1_INITIAL_SALT);
    let initial_secret = salt.extract(dcid);

    let client_initial_secret = hkdf_expand_label_prk(&initial_secret, b"client in", 32)?;
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_initial_secret);

    let key_bytes = hkdf_expand_label_prk(&client_prk, b"quic key", 16)?;
    let iv_bytes = hkdf_expand_label_prk(&client_prk, b"quic iv", 12)?;
    let hp_bytes = hkdf_expand_label_prk(&client_prk, b"quic hp", 16)?;

    // Sample starts 4 bytes after pn_offset
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > packet_end {
        return None;
    }
    let sample: &[u8; 16] = packet[sample_offset..sample_offset + 16].try_into().ok()?;

    let hp_key = ring_quic::HeaderProtectionKey::new(&ring_quic::AES_128, &hp_bytes).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let mut header = packet[..pn_offset + 4].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = ((header[0] & 0x03) as usize) + 1;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
    }

    let mut pn: u64 = 0;
    for i in 0..pn_len {
        pn = (pn << 8) | (header[pn_offset + i] as u64);
    }

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&iv_bytes);
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let aad_slice = &header[..pn_offset + pn_len];
    let ciphertext_start = pn_offset + pn_len;
    if ciphertext_start >= packet_end {
        return None;
    }
    let mut in_out = packet[ciphertext_start..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).ok()?;
    let opening_key = LessSafeKey::new(unbound);
    let plaintext = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_slice),
            &mut in_out,
        )
        .ok()?;
    Some(plaintext.to_vec())
}

fn hkdf_expand_label_prk(prk: &hkdf::Prk, label: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context

    let info_slices = [info.as_slice()];
    let okm = prk.expand(&info_slices, LenKeyType(out_len)).ok()?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).ok()?;
    Some(out)
}

struct LenKeyType(usize);
impl hkdf::KeyType for LenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

fn extract_crypto_stream(plaintext: &[u8]) -> Vec<u8> {
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut offset = 0usize;
    while offset < plaintext.len() {
        let frame_type = plaintext[offset];
        offset += 1;
        match frame_type {
            0x00 | 0x01 => {
                // PADDING / PING
            }
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let (crypto_off, next) = match read_varint(plaintext, offset) {
                    Some(v) => v,
                    None => break,
                };
                offset = next;
                let (crypto_len, next) = match read_varint(plaintext, offset) {
                    Some(v) => v,
                    None => break,
                };
                offset = next;
                let end = offset.saturating_add(crypto_len as usize);
                if end > plaintext.len() {
                    break;
                }
                chunks.push((crypto_off, plaintext[offset..end].to_vec()));
                offset = end;
            }
            _ => break,
        }
    }
    chunks.sort_by_key(|(off, _)| *off);
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for (off, data) in chunks {
        if off == cursor {
            cursor += data.len() as u64;
            out.extend_from_slice(&data);
        }
    }
    out
}

fn read_varint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    if offset >= buf.len() {
        return None;
    }
    let first = buf[offset];
    let len_pow = first >> 6;
    let byte_len = 1usize << len_pow;
    if offset + byte_len > buf.len() {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for b in &buf[offset + 1..offset + byte_len] {
        val = (val << 8) | (*b as u64);
    }
    Some((val, offset + byte_len))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Helper for tests and RFC 9001 vectors: encrypts a QUIC v1 Initial payload.
pub fn build_test_quic_v1_initial(dcid: &[u8], crypto_payload: &[u8]) -> Vec<u8> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &QUIC_V1_INITIAL_SALT);
    let initial_secret = salt.extract(dcid);
    let client_initial_secret = hkdf_expand_label_prk(&initial_secret, b"client in", 32).unwrap();
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_initial_secret);
    let key_bytes = hkdf_expand_label_prk(&client_prk, b"quic key", 16).unwrap();
    let iv_bytes = hkdf_expand_label_prk(&client_prk, b"quic iv", 12).unwrap();
    let hp_bytes = hkdf_expand_label_prk(&client_prk, b"quic hp", 16).unwrap();

    // CRYPTO frame: 0x06, offset=0, len, data, padded to at least 32 bytes
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    plaintext.push(0x00); // offset = 0
    let len = crypto_payload.len();
    if len < 64 {
        plaintext.push(len as u8);
    } else {
        let val = (0x4000u16) | (len as u16);
        plaintext.extend_from_slice(&val.to_be_bytes());
    }
    plaintext.extend_from_slice(crypto_payload);
    while plaintext.len() < 32 {
        plaintext.push(0x00);
    }

    let pn_len = 2usize;
    let pn: u64 = 1;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&iv_bytes);
    nonce_bytes[11] ^= 1;

    let mut packet = Vec::new();
    packet.push(0xc1); // Long header, fixed=1, Initial=0, pn_len-1=1 (2 bytes)
    packet.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(0); // scid len = 0
    packet.push(0); // token len = 0

    let quic_len = pn_len + plaintext.len() + 16;
    let quic_len_var = (0x4000u16) | (quic_len as u16);
    packet.extend_from_slice(&quic_len_var.to_be_bytes());
    let pn_offset = packet.len();
    packet.extend_from_slice(&(pn as u16).to_be_bytes());

    let aad = packet.clone();
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap();
    let sealing_key = LessSafeKey::new(unbound);
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad),
            &mut plaintext,
        )
        .unwrap();
    packet.extend_from_slice(&plaintext);

    // Apply header protection
    let sample_offset = pn_offset + 4;
    let sample: &[u8; 16] = packet[sample_offset..sample_offset + 16]
        .try_into()
        .unwrap();
    let hp_key = ring_quic::HeaderProtectionKey::new(&ring_quic::AES_128, &hp_bytes).unwrap();
    let mask = hp_key.new_mask(sample).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    let _ = aead::AES_128_GCM;
    packet
}
