use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::net::IpAddr;

/// Ephemeral X.509 v3 certificate + PKCS#8 private key generated in-memory for local
/// Session Lab HTTPS verification (never written to OS trust stores).
pub struct EphemeralLabCert {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
}

/// Generates a valid X.509 v3 ECDSA P-256 self-signed certificate with
/// `BasicConstraints(CA=true)` and `SubjectAlternativeName` for `127.0.0.1`, `localhost`,
/// and an optional explicit lab bind IP.
pub fn generate_ephemeral_lab_cert(extra_ip: Option<IpAddr>) -> Result<EphemeralLabCert, String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed to generate ECDSA P-256 keypair".to_string())?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| "Failed to parse generated PKCS#8 key".to_string())?;
    let pub_key_bytes = ring::signature::KeyPair::public_key(&key_pair).as_ref();

    // Build TBSCertificate (RFC 5280)
    let version = der_tagged(0, &der_integer(&[0x02])); // v3
    let mut serial_bytes = [0u8; 8];
    getrandom::getrandom(&mut serial_bytes).map_err(|e| format!("CSPRNG failed: {}", e))?;
    serial_bytes[0] &= 0x7f;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 0x01;
    }
    let serial = der_integer(&serial_bytes);

    // ecdsa-with-SHA256: OID 1.2.840.10045.4.3.2
    let sig_alg = der_sequence(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);

    // CN=Rustrict Session Lab CA
    let cn_attr = der_set(&[der_sequence(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_utf8_string("Rustrict Session Lab"),
    ])]);
    let name = der_sequence(&[cn_attr]);

    // Validity: 2024-01-01 to 2035-01-01 (GeneralizedTime for >= 2050, UTCTime valid here)
    let validity = der_sequence(&[der_utc_time("240101000000Z"), der_utc_time("350101000000Z")]);

    // SubjectPublicKeyInfo: ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let spki_alg = der_sequence(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_sequence(&[spki_alg, der_bit_string(pub_key_bytes)]);

    // Extensions:
    // 1. BasicConstraints (2.5.29.19): CA=true, critical=true
    let bc_val = der_sequence(&[vec![0x01, 0x01, 0xff]]);
    let ext_bc = der_sequence(&[
        der_oid(&[0x55, 0x1d, 0x13]),
        vec![0x01, 0x01, 0xff], // critical
        der_octet_string(&bc_val),
    ]);

    // 2. SubjectAlternativeName (2.5.29.17): DNS:localhost, IP:127.0.0.1, optional extra_ip
    let mut san_entries = vec![
        der_context_primitive(2, b"localhost"),
        der_context_primitive(7, &[127, 0, 0, 1]),
        der_context_primitive(7, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    if let Some(ip) = extra_ip {
        match ip {
            IpAddr::V4(v4) => san_entries.push(der_context_primitive(7, &v4.octets())),
            IpAddr::V6(v6) => san_entries.push(der_context_primitive(7, &v6.octets())),
        }
    }
    let san_seq = der_sequence(&san_entries);
    let ext_san = der_sequence(&[der_oid(&[0x55, 0x1d, 0x11]), der_octet_string(&san_seq)]);

    // 3. ExtendedKeyUsage (2.5.29.37): serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_seq = der_sequence(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let ext_eku = der_sequence(&[der_oid(&[0x55, 0x1d, 0x25]), der_octet_string(&eku_seq)]);

    let exts = der_tagged(3, &der_sequence(&[ext_bc, ext_san, ext_eku]));

    let tbs = der_sequence(&[
        version,
        serial,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        exts,
    ]);

    let sig = key_pair
        .sign(&rng, &tbs)
        .map_err(|_| "Failed to sign ephemeral lab certificate".to_string())?;
    let cert_der = der_sequence(&[tbs, sig_alg, der_bit_string(sig.as_ref())]);

    Ok(EphemeralLabCert {
        cert_der,
        key_pkcs8_der: pkcs8.as_ref().to_vec(),
    })
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + val.len());
    out.push(tag);
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flatten().copied().collect();
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flatten().copied().collect();
    der_tlv(0x31, &body)
}

fn der_tagged(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_context_primitive(tag_num: u8, val: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | tag_num, val)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_utc_time(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}
