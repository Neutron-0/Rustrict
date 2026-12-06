use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfidenceLevel {
    Unknown,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassificationEvidence {
    TlsSni(String),
    DnsQuery(String),
    DnsCname(String),
    Alpn(String),
    Ja4(String),
    AsnOrg(String),
    FlowPattern(String),
    EndpointProcess(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppClassification {
    pub service_id: String,
    pub display_name: String,
    pub category: String,
    pub confidence: ConfidenceLevel,
    pub evidence: Vec<ClassificationEvidence>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSignature {
    pub service_id: String,
    pub display_name: String,
    pub category: String,
    pub domain_suffixes: Vec<String>,
    pub optional_asn_hints: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ClassificationInput {
    pub dst_ip: Option<Ipv4Addr>,
    pub dst_port: u16,
    pub protocol: u8,
    pub dns_qname: Option<String>,
    pub dns_cnames: Vec<String>,
    pub tls_sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja4: Option<String>,
    pub asn_org: Option<String>,
    pub process_name: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets: u64,
}

pub struct AppClassifier {
    signatures: Vec<ServiceSignature>,
}

impl Default for AppClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AppClassifier {
    pub fn new() -> Self {
        Self {
            signatures: default_service_signatures(),
        }
    }

    pub fn with_signatures(signatures: Vec<ServiceSignature>) -> Self {
        Self { signatures }
    }

    pub fn add_signature(&mut self, sig: ServiceSignature) {
        self.signatures.push(sig);
    }

    pub fn classify(&self, input: &ClassificationInput) -> AppClassification {
        let mut best: Option<(u32, &ServiceSignature, Vec<ClassificationEvidence>)> = None;

        for sig in &self.signatures {
            let mut score = 0u32;
            let mut evidence = Vec::new();

            if let Some(ref sni) = input.tls_sni {
                if matches_any_domain(sni, &sig.domain_suffixes) {
                    score += 60;
                    evidence.push(ClassificationEvidence::TlsSni(sni.clone()));
                }
            }
            if let Some(ref qname) = input.dns_qname {
                if matches_any_domain(qname, &sig.domain_suffixes) {
                    score += 40;
                    evidence.push(ClassificationEvidence::DnsQuery(qname.clone()));
                }
            }
            for cname in &input.dns_cnames {
                if matches_any_domain(cname, &sig.domain_suffixes) {
                    score += 25;
                    evidence.push(ClassificationEvidence::DnsCname(cname.clone()));
                }
            }

            if score == 0 {
                continue;
            }

            if let Some(ref asn) = input.asn_org {
                if sig
                    .optional_asn_hints
                    .iter()
                    .any(|h| asn.to_ascii_lowercase().contains(&h.to_ascii_lowercase()))
                {
                    score += 10;
                    evidence.push(ClassificationEvidence::AsnOrg(asn.clone()));
                }
            }

            for proto in &input.alpn {
                if proto == "h3" || proto == "h2" {
                    evidence.push(ClassificationEvidence::Alpn(proto.clone()));
                }
            }

            if let Some(ref ja4) = input.ja4 {
                evidence.push(ClassificationEvidence::Ja4(ja4.clone()));
            }

            if let Some(ref proc_name) = input.process_name {
                score += 10;
                evidence.push(ClassificationEvidence::EndpointProcess(proc_name.clone()));
            }

            // Flow behavior enrichment (never used alone to identify a service)
            if input.bytes_in > 250_000 && input.bytes_in > input.bytes_out.saturating_mul(6) {
                evidence.push(ClassificationEvidence::FlowPattern(
                    "asymmetric-downstream-streaming".to_string(),
                ));
            } else if input.packets >= 10
                && input.bytes_out > 500
                && input.bytes_in > input.bytes_out
                && input.bytes_in < input.bytes_out.saturating_mul(10)
            {
                evidence.push(ClassificationEvidence::FlowPattern(
                    "interactive-request-response-stream".to_string(),
                ));
            }

            if best.as_ref().map(|(s, _, _)| score > *s).unwrap_or(true) {
                best = Some((score, sig, evidence));
            }
        }

        if let Some((score, sig, evidence)) = best {
            let confidence = if score >= 80 {
                ConfidenceLevel::High
            } else if score >= 50 {
                ConfidenceLevel::Medium
            } else {
                ConfidenceLevel::Low
            };

            let mut limitations = vec![
                "Derived from network/endpoint metadata; encrypted payloads, prompts, private messages, and media titles are not decrypted.".to_string(),
            ];
            if input.tls_sni.is_none() && input.dns_qname.is_some() {
                limitations.push(
                    "Classified via DNS correlation only; TLS SNI unavailable or encrypted."
                        .to_string(),
                );
            }

            return AppClassification {
                service_id: sig.service_id.clone(),
                display_name: sig.display_name.clone(),
                category: sig.category.clone(),
                confidence,
                evidence,
                limitations,
            };
        }

        // Fallback: Encrypted DNS transport detection without guessing domain
        if input.dst_port == 853 && input.protocol == 6 {
            return AppClassification {
                service_id: "encrypted_dns_dot".to_string(),
                display_name: "Encrypted DNS (DoT)".to_string(),
                category: "Network Infrastructure".to_string(),
                confidence: ConfidenceLevel::Medium,
                evidence: vec![ClassificationEvidence::FlowPattern(
                    "tcp-853-dns-over-tls".to_string(),
                )],
                limitations: vec![
                    "DNS-over-TLS encrypts queried domain names from gateway inspection."
                        .to_string(),
                ],
            };
        }

        let mut evidence = Vec::new();
        if let Some(ref proc_name) = input.process_name {
            evidence.push(ClassificationEvidence::EndpointProcess(proc_name.clone()));
        }
        if let Some(ref asn) = input.asn_org {
            evidence.push(ClassificationEvidence::AsnOrg(asn.clone()));
        }

        AppClassification {
            service_id: "unclassified".to_string(),
            display_name: "Unclassified Traffic".to_string(),
            category: "Unknown".to_string(),
            confidence: ConfidenceLevel::Unknown,
            evidence,
            limitations: vec![
                "Insufficient domain/SNI evidence; IP addresses alone do not uniquely identify an application.".to_string(),
            ],
        }
    }
}

fn matches_any_domain(candidate: &str, suffixes: &[String]) -> bool {
    let clean = candidate.trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|s| {
        let s_low = s.to_ascii_lowercase();
        clean == s_low || clean.ends_with(&format!(".{}", s_low))
    })
}

pub fn default_service_signatures() -> Vec<ServiceSignature> {
    vec![
        ServiceSignature {
            service_id: "youtube".to_string(),
            display_name: "YouTube".to_string(),
            category: "Video Streaming".to_string(),
            domain_suffixes: vec![
                "youtube.com".into(),
                "googlevideo.com".into(),
                "ytimg.com".into(),
                "youtu.be".into(),
                "youtubei.googleapis.com".into(),
            ],
            optional_asn_hints: vec!["Google".into()],
        },
        ServiceSignature {
            service_id: "instagram".to_string(),
            display_name: "Instagram".to_string(),
            category: "Social Media".to_string(),
            domain_suffixes: vec![
                "instagram.com".into(),
                "cdninstagram.com".into(),
                "igcdn.com".into(),
                "edge-chat.instagram.com".into(),
            ],
            optional_asn_hints: vec!["Meta".into(), "Facebook".into()],
        },
        ServiceSignature {
            service_id: "chatgpt".to_string(),
            display_name: "ChatGPT / OpenAI".to_string(),
            category: "AI Assistant".to_string(),
            domain_suffixes: vec![
                "chatgpt.com".into(),
                "openai.com".into(),
                "oaistatic.com".into(),
                "oaiusercontent.com".into(),
            ],
            optional_asn_hints: vec!["OpenAI".into(), "Cloudflare".into(), "Microsoft".into()],
        },
        ServiceSignature {
            service_id: "github".to_string(),
            display_name: "GitHub".to_string(),
            category: "Developer Tools".to_string(),
            domain_suffixes: vec!["github.com".into(), "githubusercontent.com".into()],
            optional_asn_hints: vec!["GitHub".into(), "Microsoft".into()],
        },
        ServiceSignature {
            service_id: "discord".to_string(),
            display_name: "Discord".to_string(),
            category: "Communication".to_string(),
            domain_suffixes: vec![
                "discord.com".into(),
                "discordapp.com".into(),
                "discord.gg".into(),
            ],
            optional_asn_hints: vec!["Cloudflare".into()],
        },
        ServiceSignature {
            service_id: "netflix".to_string(),
            display_name: "Netflix".to_string(),
            category: "Video Streaming".to_string(),
            domain_suffixes: vec!["netflix.com".into(), "nflxvideo.net".into()],
            optional_asn_hints: vec!["Netflix".into()],
        },
        ServiceSignature {
            service_id: "spotify".to_string(),
            display_name: "Spotify".to_string(),
            category: "Audio Streaming".to_string(),
            domain_suffixes: vec!["spotify.com".into(), "scdn.co".into()],
            optional_asn_hints: vec!["Spotify".into(), "Fastly".into(), "Google".into()],
        },
        ServiceSignature {
            service_id: "doh_cloudflare".to_string(),
            display_name: "Cloudflare DoH".to_string(),
            category: "Encrypted DNS".to_string(),
            domain_suffixes: vec!["cloudflare-dns.com".into(), "one.one.one.one".into()],
            optional_asn_hints: vec!["Cloudflare".into()],
        },
    ]
}
