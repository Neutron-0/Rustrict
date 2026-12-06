use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Represents a parsed DNS question entry extracted from a UDP DNS packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuery {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsMessageKind {
    Query,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswerRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: String,
}

/// Enriched DNS observation supporting both queries and responses (with RFC 1035 compression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsObservation {
    pub tx_id: u16,
    pub kind: DnsMessageKind,
    pub qname: String,
    pub qtype: u16,
    pub rcode: u8,
    pub answers: Vec<DnsAnswerRecord>,
}

/// Zero-copy / bounded DNS protocol dissector for live packet monitoring.
pub struct DnsDissector;

impl DnsDissector {
    /// Extracts transaction ID, queried domain name, and query type from a DNS payload.
    pub fn parse_query(payload: &[u8]) -> Option<DnsQuery> {
        if payload.len() < 12 {
            return None;
        }

        let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
        if qdcount == 0 {
            return None;
        }

        let mut offset = 12;
        let mut labels = Vec::new();

        while offset < payload.len() {
            let len = payload[offset] as usize;
            if len == 0 {
                offset += 1;
                break;
            }
            // Standard DNS labels are limited to 63 bytes; pointer compression (0xC0) in query is invalid
            if len >= 64 || offset + 1 + len > payload.len() {
                return None;
            }
            offset += 1;
            let label = std::str::from_utf8(&payload[offset..offset + len]).ok()?;
            labels.push(label);
            offset += len;
        }

        if offset + 4 > payload.len() {
            return None;
        }

        let qtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let qname = labels.join(".");

        Some(DnsQuery {
            tx_id,
            qname,
            qtype,
        })
    }

    /// Parses either a DNS query or DNS response (QR bit, RCODE, and Answer RRs).
    pub fn parse_message(payload: &[u8]) -> Option<DnsObservation> {
        if payload.len() < 12 {
            return None;
        }

        let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
        let flags = u16::from_be_bytes([payload[2], payload[3]]);
        let is_response = (flags & 0x8000) != 0;
        let rcode = (flags & 0x000f) as u8;
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
        let ancount = u16::from_be_bytes([payload[6], payload[7]]);

        if qdcount == 0 {
            return None;
        }

        let (qname, mut offset) = decode_dns_name(payload, 12)?;
        if offset + 4 > payload.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        offset += 4; // qtype (2) + qclass (2)

        // Skip any additional questions beyond the first
        for _ in 1..qdcount {
            let (_, next_off) = decode_dns_name(payload, offset)?;
            if next_off + 4 > payload.len() {
                return None;
            }
            offset = next_off + 4;
        }

        let mut answers = Vec::new();
        if is_response {
            let max_answers = ancount.min(32);
            for _ in 0..max_answers {
                let (name, next_off) = match decode_dns_name(payload, offset) {
                    Some(v) => v,
                    None => break,
                };
                if next_off + 10 > payload.len() {
                    break;
                }
                let rtype = u16::from_be_bytes([payload[next_off], payload[next_off + 1]]);
                let ttl = u32::from_be_bytes([
                    payload[next_off + 4],
                    payload[next_off + 5],
                    payload[next_off + 6],
                    payload[next_off + 7],
                ]);
                let rdlength =
                    u16::from_be_bytes([payload[next_off + 8], payload[next_off + 9]]) as usize;
                let rdata_start = next_off + 10;
                if rdata_start + rdlength > payload.len() {
                    break;
                }
                let rdata_slice = &payload[rdata_start..rdata_start + rdlength];
                let rdata = match rtype {
                    1 if rdlength == 4 => Ipv4Addr::new(
                        rdata_slice[0],
                        rdata_slice[1],
                        rdata_slice[2],
                        rdata_slice[3],
                    )
                    .to_string(),
                    28 if rdlength == 16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(rdata_slice);
                        Ipv6Addr::from(octets).to_string()
                    }
                    5 => decode_dns_name(payload, rdata_start)
                        .map(|(cname, _)| cname)
                        .unwrap_or_else(|| "<malformed-cname>".to_string()),
                    _ => format!("{} bytes (type {})", rdlength, rtype),
                };

                answers.push(DnsAnswerRecord {
                    name,
                    rdata,
                    rtype,
                    ttl,
                });
                offset = rdata_start + rdlength;
            }
        }

        Some(DnsObservation {
            tx_id,
            kind: if is_response {
                DnsMessageKind::Response
            } else {
                DnsMessageKind::Query
            },
            qname,
            qtype,
            rcode,
            answers,
        })
    }
}

/// Decodes a DNS domain name starting at `start_offset`, safely resolving RFC 1035
/// compression pointers (`0xC0`) with bounded jump depth to prevent pointer loops.
pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start_offset;
    let mut jumped = false;
    let mut end_offset = start_offset;
    let mut hops = 0usize;

    while offset < packet.len() {
        if hops > 16 {
            return None; // Compression pointer loop protection
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            return Some((labels.join("."), end_offset));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if ptr >= packet.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            hops += 1;
            continue;
        }
        if len >= 64 {
            return None;
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len]).ok()?;
        labels.push(label.to_string());
        offset += label_len;
        if !jumped {
            end_offset = offset;
        }
    }

    None
}
