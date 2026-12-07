use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::limiter::divert::{forwarding_metrics_snapshot, ForwardingMetricsSnapshot};
use crate::monitor::{
    AppClassification, AppClassifier, ClassificationEvidence, ClassificationInput, ConfidenceLevel,
    DnsMessageKind, DnsObservation, InspectionMetrics, InspectionMetricsSnapshot, QuicCryptoStatus,
    QuicInitialMetadata, SniStatus, TlsClientHelloMetadata,
};
use crate::server::event_bus::{
    AgentProcessTelemetryPayload, AppActivityDetectedPayload, DnsObservedPayload,
    EndpointSocketRecord, EngineEvent, EventBus, FlowEnrichedPayload, ObservationStatus,
    TelemetryEnvelope, TlsHandshakeObservedPayload,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectionTupleKey {
    pub managed_ip: IpAddr,
    pub managed_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: u8,
}

impl ConnectionTupleKey {
    pub fn canonical_id(&self) -> String {
        format!(
            "{}:{}-{}:{}/{}",
            self.managed_ip, self.managed_port, self.remote_ip, self.remote_port, self.protocol
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedFlowState {
    pub tuple: ConnectionTupleKey,
    pub device_id: String,
    pub last_seen_ms: u64,
    pub bytes_total: u64,
    pub packets_total: u64,
    pub domain: Option<String>,
    pub dns_cnames: Vec<String>,
    pub tls_sni: Option<String>,
    pub alpn: Vec<String>,
    pub tls_version: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub executable_path: Option<String>,
    pub classification: Option<AppClassification>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationConfig {
    pub max_flows: usize,
    pub max_dns_cache: usize,
    pub max_recent_events: usize,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        Self {
            max_flows: 4096,
            max_dns_cache: 2048,
            max_recent_events: 500,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub ipv4_inspection: bool,
    pub ipv4_shaping: bool,
    pub ipv6_inspection: bool,
    pub ipv6_shaping: bool,
    pub tcp_attribution_mode: String,
    pub udp_attribution_mode: String,
    pub parsed_metadata_protocols: Vec<String>,
    pub decrypted_lab_protocols: Vec<String>,
    pub unsupported_protocols: Vec<String>,
    pub telemetry_scope: String,
}

impl CapabilityReport {
    pub fn current() -> Self {
        Self {
            ipv4_inspection: true,
            ipv4_shaping: true,
            ipv6_inspection: true,
            ipv6_shaping: true,
            tcp_attribution_mode: "verified_remote_tcp_attribution".to_string(),
            udp_attribution_mode: "local_udp_bindings_only".to_string(),
            parsed_metadata_protocols: vec![
                "tcp_tls_clienthello_sni_alpn_ja3_ja4".to_string(),
                "udp_dns_qname_a_aaaa_cname".to_string(),
                "udp_quic_initial_dcid_scid_sni_alpn".to_string(),
            ],
            decrypted_lab_protocols: vec!["lab_only_loopback_allowlisted_https".to_string()],
            unsupported_protocols: vec![
                "general_transparent_tls_decryption".to_string(),
                "arbitrary_udp_payloads".to_string(),
                "quic_application_payloads".to_string(),
                "ndp_or_ra_spoofing".to_string(),
            ],
            telemetry_scope: "production_safe_metadata_only".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationSnapshot {
    pub flows: Vec<CorrelatedFlowState>,
    pub recent_events: Vec<EngineEvent>,
    pub enrolled_device_ips: HashMap<String, String>,
    pub total_events_published: u64,
    pub suppressed_duplicates: u64,
    #[serde(default)]
    pub snapshot_timestamp_ms: u64,
    #[serde(default)]
    pub inspection_metrics: Option<InspectionMetricsSnapshot>,
    #[serde(default)]
    pub forwarding_metrics: ForwardingMetricsSnapshot,
    #[serde(default)]
    pub ipv4_flow_count: usize,
    #[serde(default)]
    pub ipv6_flow_count: usize,
    #[serde(default)]
    pub tcp_flow_count: usize,
    #[serde(default)]
    pub udp_flow_count: usize,
    #[serde(default)]
    pub capability_report: CapabilityReport,
}

struct InnerState {
    flows: HashMap<ConnectionTupleKey, CorrelatedFlowState>,
    flow_order: VecDeque<ConnectionTupleKey>,
    /// Maps `(managed_ip, resolved_remote_ip)` -> `(qname, cnames, ts_ms)`
    dns_ip_cache: HashMap<(IpAddr, IpAddr), (String, Vec<String>, u64)>,
    /// Maps `managed_ip` -> most recent `qname` (when exact A/AAAA record wasn't seen)
    last_dns_by_host: HashMap<IpAddr, (String, u64)>,
    /// Maps `(local_ip, local_port, remote_ip, remote_port, proto)` -> endpoint socket record
    endpoint_sockets: HashMap<ConnectionTupleKey, (EndpointSocketRecord, String, u64)>,
    /// Maps `managed_ip` -> enrolled `device_id`
    ip_to_device_id: HashMap<IpAddr, String>,
    /// Maps `device_id` -> latest endpoint process telemetry
    device_telemetry: HashMap<String, AgentProcessTelemetryPayload>,
    /// Recent unified events (bounded)
    recent_events: VecDeque<EngineEvent>,
    /// Duplicate suppression keys for `(event_category, connection_id, detail)`
    dedup_seen: HashSet<String>,
    dedup_order: VecDeque<String>,
}

pub struct CorrelationEngine {
    config: CorrelationConfig,
    classifier: AppClassifier,
    inner: RwLock<InnerState>,
    event_bus: Option<EventBus>,
    event_seq: AtomicU64,
    suppressed_duplicates: AtomicU64,
    inspection_metrics: RwLock<Option<Arc<InspectionMetrics>>>,
}

impl CorrelationEngine {
    pub fn new(config: CorrelationConfig, event_bus: Option<EventBus>) -> Self {
        Self {
            config,
            classifier: AppClassifier::new(),
            inner: RwLock::new(InnerState {
                flows: HashMap::new(),
                flow_order: VecDeque::new(),
                dns_ip_cache: HashMap::new(),
                last_dns_by_host: HashMap::new(),
                endpoint_sockets: HashMap::new(),
                ip_to_device_id: HashMap::new(),
                device_telemetry: HashMap::new(),
                recent_events: VecDeque::new(),
                dedup_seen: HashSet::new(),
                dedup_order: VecDeque::new(),
            }),
            event_bus,
            event_seq: AtomicU64::new(1),
            suppressed_duplicates: AtomicU64::new(0),
            inspection_metrics: RwLock::new(None),
        }
    }

    pub fn attach_inspection_metrics(&self, metrics: Arc<InspectionMetrics>) {
        *self.inspection_metrics.write() = Some(metrics);
    }

    fn next_event_id(&self) -> String {
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        format!("evt-{}-{}", now_ms(), seq)
    }

    fn push_event(&self, inner: &mut InnerState, event: EngineEvent) {
        if inner.recent_events.len() >= self.config.max_recent_events {
            inner.recent_events.pop_front();
        }
        inner.recent_events.push_back(event.clone());
        if let Some(ref bus) = self.event_bus {
            let _ = bus.publish(event);
        }
    }

    fn should_emit_dedup(&self, inner: &mut InnerState, key: String) -> bool {
        if inner.dedup_seen.contains(&key) {
            self.suppressed_duplicates.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.dedup_order.len() >= 4096 {
            if let Some(old) = inner.dedup_order.pop_front() {
                inner.dedup_seen.remove(&old);
            }
        }
        inner.dedup_seen.insert(key.clone());
        inner.dedup_order.push_back(key);
        true
    }

    fn resolve_device_id(inner: &InnerState, ip: IpAddr) -> String {
        inner
            .ip_to_device_id
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| format!("ip:{}", ip))
    }

    pub fn record_dns(&self, managed_ip: IpAddr, obs: &DnsObservation, encrypted_transport: bool) {
        let ts = now_ms();
        let mut inner = self.inner.write();
        let device_id = Self::resolve_device_id(&inner, managed_ip);

        let mut resolved_ips = Vec::new();
        let mut cnames = Vec::new();
        for ans in &obs.answers {
            match ans.rtype {
                1 | 28 => {
                    if let Ok(ip) = ans.rdata.parse::<IpAddr>() {
                        resolved_ips.push(ans.rdata.clone());
                        if inner.dns_ip_cache.len() >= self.config.max_dns_cache {
                            inner.dns_ip_cache.clear();
                        }
                        inner
                            .dns_ip_cache
                            .insert((managed_ip, ip), (obs.qname.clone(), cnames.clone(), ts));
                    }
                }
                5 => cnames.push(ans.rdata.clone()),
                _ => {}
            }
        }
        if !cnames.is_empty() {
            for ip_str in &resolved_ips {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    inner
                        .dns_ip_cache
                        .insert((managed_ip, ip), (obs.qname.clone(), cnames.clone(), ts));
                }
            }
        }
        inner
            .last_dns_by_host
            .insert(managed_ip, (obs.qname.clone(), ts));

        let dedup_key = format!(
            "dns:{}:{}:{}:{}",
            managed_ip,
            obs.qname,
            matches!(obs.kind, DnsMessageKind::Response),
            resolved_ips.join(",")
        );
        if !self.should_emit_dedup(&mut inner, dedup_key) {
            return;
        }

        let env = TelemetryEnvelope {
            event_id: self.next_event_id(),
            timestamp_ms: ts,
            device_id,
            source_subsystem: "gateway_dns".to_string(),
            event_category: "dns".to_string(),
            connection_id: None,
            confidence: if encrypted_transport {
                ConfidenceLevel::Low
            } else {
                ConfidenceLevel::High
            },
            observation_status: if encrypted_transport {
                ObservationStatus::Encrypted
            } else {
                ObservationStatus::Observed
            },
            data: DnsObservedPayload {
                managed_ip: managed_ip.to_string(),
                qname: obs.qname.clone(),
                qtype: obs.qtype,
                is_response: matches!(obs.kind, DnsMessageKind::Response),
                rcode: obs.rcode,
                resolved_ips,
                cnames,
                encrypted_transport,
            },
        };
        self.push_event(&mut inner, EngineEvent::DnsObserved(env));
    }

    pub fn record_tls_handshake(
        &self,
        tuple: ConnectionTupleKey,
        meta: &TlsClientHelloMetadata,
        transport: &str,
    ) {
        let ts = now_ms();
        let mut inner = self.inner.write();
        let device_id = Self::resolve_device_id(&inner, tuple.managed_ip);
        let conn_id = tuple.canonical_id();

        let dedup_key = format!("tls:{}:{:?}", conn_id, meta.sni);
        if !self.should_emit_dedup(&mut inner, dedup_key) {
            return;
        }

        let obs_status = match meta.sni_status {
            SniStatus::Extracted => ObservationStatus::Observed,
            SniStatus::EncryptedEch => ObservationStatus::Encrypted,
            SniStatus::Absent | SniStatus::Incomplete | SniStatus::Malformed => {
                ObservationStatus::Partial
            }
        };

        let env = TelemetryEnvelope {
            event_id: self.next_event_id(),
            timestamp_ms: ts,
            device_id: device_id.clone(),
            source_subsystem: if transport == "quic" {
                "gateway_quic".to_string()
            } else {
                "gateway_tls_sni".to_string()
            },
            event_category: "tls_handshake".to_string(),
            connection_id: Some(conn_id.clone()),
            confidence: match meta.sni_status {
                SniStatus::Extracted => ConfidenceLevel::High,
                SniStatus::EncryptedEch => ConfidenceLevel::Low,
                _ => ConfidenceLevel::Medium,
            },
            observation_status: obs_status,
            data: TlsHandshakeObservedPayload {
                managed_ip: tuple.managed_ip.to_string(),
                dst_ip: tuple.remote_ip.to_string(),
                dst_port: tuple.remote_port,
                transport: transport.to_string(),
                sni: meta.sni.clone(),
                sni_status: format!("{:?}", meta.sni_status),
                alpn: meta.alpn.clone(),
                tls_version: meta.effective_tls_version.clone(),
                ja3_hash: Some(meta.ja3_hash.clone()),
                ja4: Some(meta.ja4_fingerprint.clone()),
            },
        };
        self.push_event(&mut inner, EngineEvent::TlsHandshakeObserved(env));

        self.upsert_flow_locked(&mut inner, tuple, 0, 0, Some(meta), ts);
    }

    pub fn record_quic_metadata(&self, tuple: ConnectionTupleKey, quic: &QuicInitialMetadata) {
        if let Some(ref hello) = quic.client_hello {
            self.record_tls_handshake(tuple, hello, "quic");
            return;
        }
        let ts = now_ms();
        let mut inner = self.inner.write();
        let device_id = Self::resolve_device_id(&inner, tuple.managed_ip);
        let conn_id = tuple.canonical_id();
        let dedup_key = format!("quic-meta:{}:{:?}", conn_id, quic.crypto_status);
        if !self.should_emit_dedup(&mut inner, dedup_key) {
            return;
        }
        let obs_status = match quic.crypto_status {
            QuicCryptoStatus::UnsupportedVersion => ObservationStatus::Unsupported,
            QuicCryptoStatus::EncryptedOrIntegrityFailed => ObservationStatus::Encrypted,
            _ => ObservationStatus::Partial,
        };
        let env = TelemetryEnvelope {
            event_id: self.next_event_id(),
            timestamp_ms: ts,
            device_id,
            source_subsystem: "gateway_quic".to_string(),
            event_category: "tls_handshake".to_string(),
            connection_id: Some(conn_id),
            confidence: ConfidenceLevel::Low,
            observation_status: obs_status,
            data: TlsHandshakeObservedPayload {
                managed_ip: tuple.managed_ip.to_string(),
                dst_ip: tuple.remote_ip.to_string(),
                dst_port: tuple.remote_port,
                transport: "quic".to_string(),
                sni: None,
                sni_status: format!("{:?}", quic.crypto_status),
                alpn: Vec::new(),
                tls_version: format!("QUICv({:#x})", quic.version_raw),
                ja3_hash: None,
                ja4: None,
            },
        };
        self.push_event(&mut inner, EngineEvent::TlsHandshakeObserved(env));
    }

    pub fn record_packet_flow(&self, tuple: ConnectionTupleKey, packet_len: u64) {
        let ts = now_ms();
        let mut inner = self.inner.write();
        self.upsert_flow_locked(&mut inner, tuple, packet_len, 1, None, ts);
    }

    pub fn ingest_agent_telemetry(&self, payload: AgentProcessTelemetryPayload) {
        let ts = now_ms();
        let mut inner = self.inner.write();

        // Expire stale endpoint socket mappings older than 120s so PID reuse does not misattribute flows
        inner
            .endpoint_sockets
            .retain(|_, (_, _, mapped_ts)| ts.saturating_sub(*mapped_ts) <= 120_000);

        for ip_str in &payload.device_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                inner.ip_to_device_id.insert(ip, payload.device_id.clone());
            }
        }

        for sock in &payload.sockets {
            if let (Ok(local_ip), Ok(remote_ip)) = (
                sock.local_ip.parse::<IpAddr>(),
                sock.remote_ip.parse::<IpAddr>(),
            ) {
                if remote_ip.is_unspecified() || sock.remote_port == 0 {
                    continue;
                }
                let proto = if sock.protocol.eq_ignore_ascii_case("udp") {
                    17
                } else {
                    6
                };
                let key = ConnectionTupleKey {
                    managed_ip: local_ip,
                    managed_port: sock.local_port,
                    remote_ip,
                    remote_port: sock.remote_port,
                    protocol: proto,
                };
                inner
                    .endpoint_sockets
                    .insert(key.clone(), (sock.clone(), payload.device_id.clone(), ts));
                if let Some(flow) = inner.flows.get_mut(&key) {
                    flow.device_id = payload.device_id.clone();
                    flow.pid = Some(sock.pid);
                    flow.process_name = sock.process_name.clone();
                    flow.executable_path = sock.executable_path.clone();
                }
            }
        }

        for dns in &payload.dns_events {
            if let Some(first_ip) = payload
                .device_ips
                .iter()
                .find_map(|s| s.parse::<IpAddr>().ok())
            {
                inner
                    .last_dns_by_host
                    .insert(first_ip, (dns.qname.clone(), ts));
            }
        }

        inner
            .device_telemetry
            .insert(payload.device_id.clone(), payload.clone());

        let env = TelemetryEnvelope {
            event_id: self.next_event_id(),
            timestamp_ms: ts,
            device_id: payload.device_id.clone(),
            source_subsystem: "endpoint_process".to_string(),
            event_category: "agent_telemetry".to_string(),
            connection_id: None,
            confidence: ConfidenceLevel::High,
            observation_status: ObservationStatus::Observed,
            data: payload,
        };
        self.push_event(&mut inner, EngineEvent::AgentProcessTelemetry(env));
    }

    fn upsert_flow_locked(
        &self,
        inner: &mut InnerState,
        tuple: ConnectionTupleKey,
        bytes: u64,
        packets: u64,
        tls_meta: Option<&TlsClientHelloMetadata>,
        ts: u64,
    ) {
        if !inner.flows.contains_key(&tuple) && inner.flows.len() >= self.config.max_flows {
            if let Some(old_key) = inner.flow_order.pop_front() {
                inner.flows.remove(&old_key);
            }
        }

        let device_id = Self::resolve_device_id(inner, tuple.managed_ip);
        let dns_match = inner
            .dns_ip_cache
            .get(&(tuple.managed_ip, tuple.remote_ip))
            .map(|(q, c, _)| (q.clone(), c.clone()));
        let endpoint_match = inner
            .endpoint_sockets
            .get(&tuple)
            .map(|(s, _, _)| s.clone());

        let entry = inner.flows.entry(tuple.clone()).or_insert_with(|| {
            inner.flow_order.push_back(tuple.clone());
            CorrelatedFlowState {
                tuple: tuple.clone(),
                device_id: device_id.clone(),
                last_seen_ms: ts,
                bytes_total: 0,
                packets_total: 0,
                domain: dns_match.as_ref().map(|(q, _)| q.clone()),
                dns_cnames: dns_match
                    .as_ref()
                    .map(|(_, c)| c.clone())
                    .unwrap_or_default(),
                tls_sni: None,
                alpn: Vec::new(),
                tls_version: None,
                ja3_hash: None,
                ja4: None,
                process_name: endpoint_match.as_ref().and_then(|s| s.process_name.clone()),
                pid: endpoint_match.as_ref().map(|s| s.pid),
                executable_path: endpoint_match
                    .as_ref()
                    .and_then(|s| s.executable_path.clone()),
                classification: None,
            }
        });

        entry.device_id = device_id.clone();
        entry.last_seen_ms = ts;
        entry.bytes_total = entry.bytes_total.saturating_add(bytes);
        entry.packets_total = entry.packets_total.saturating_add(packets);

        if entry.domain.is_none() {
            if let Some((q, c)) = dns_match {
                entry.domain = Some(q);
                entry.dns_cnames = c;
            }
        }
        if entry.pid.is_none() {
            if let Some(sock) = endpoint_match {
                entry.pid = Some(sock.pid);
                entry.process_name = sock.process_name;
                entry.executable_path = sock.executable_path;
            }
        }

        let mut should_classify = tls_meta.is_some() || entry.classification.is_none();
        if let Some(meta) = tls_meta {
            if meta.sni.is_some() {
                entry.tls_sni = meta.sni.clone();
            }
            if !meta.alpn.is_empty() {
                entry.alpn = meta.alpn.clone();
            }
            entry.tls_version = Some(meta.effective_tls_version.clone());
            entry.ja3_hash = Some(meta.ja3_hash.clone());
            entry.ja4 = Some(meta.ja4_fingerprint.clone());
            should_classify = true;
        }

        if should_classify {
            let classification = self.classifier.classify(&ClassificationInput {
                dst_ip: match tuple.remote_ip {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                },
                dst_port: tuple.remote_port,
                protocol: tuple.protocol,
                dns_qname: entry.domain.clone(),
                dns_cnames: entry.dns_cnames.clone(),
                tls_sni: entry.tls_sni.clone(),
                alpn: entry.alpn.clone(),
                ja4: entry.ja4.clone(),
                asn_org: None,
                process_name: entry.process_name.clone(),
                bytes_in: entry.bytes_total,
                bytes_out: 0,
                packets: entry.packets_total,
            });
            let classified_service = classification.service_id.clone();
            let classified_display = classification.display_name.clone();
            let classified_cat = classification.category.clone();
            let classified_conf = classification.confidence;
            let evidence_strs: Vec<String> = classification
                .evidence
                .iter()
                .map(format_evidence)
                .collect();
            let limitations = classification.limitations.clone();
            entry.classification = Some(classification);

            let flow_snapshot = entry.clone();
            let conn_id = tuple.canonical_id();

            if classified_service != "unclassified" {
                let dedup_app = format!("app:{}:{}", tuple.managed_ip, classified_service);
                if self.should_emit_dedup(inner, dedup_app) {
                    let app_env = TelemetryEnvelope {
                        event_id: self.next_event_id(),
                        timestamp_ms: ts,
                        device_id: device_id.clone(),
                        source_subsystem: "app_classifier".to_string(),
                        event_category: "app_activity".to_string(),
                        connection_id: Some(conn_id.clone()),
                        confidence: classified_conf,
                        observation_status: ObservationStatus::Observed,
                        data: AppActivityDetectedPayload {
                            managed_ip: tuple.managed_ip.to_string(),
                            service_id: classified_service.clone(),
                            display_name: classified_display.clone(),
                            category: classified_cat.clone(),
                            evidence: evidence_strs.clone(),
                            limitations: limitations.clone(),
                        },
                    };
                    self.push_event(inner, EngineEvent::AppActivityDetected(app_env));
                }
            }

            if tls_meta.is_some() || flow_snapshot.packets_total == 1 {
                let flow_env = TelemetryEnvelope {
                    event_id: self.next_event_id(),
                    timestamp_ms: ts,
                    device_id,
                    source_subsystem: "gateway_correlation".to_string(),
                    event_category: "flow_enriched".to_string(),
                    connection_id: Some(conn_id),
                    confidence: classified_conf,
                    observation_status: if flow_snapshot.tls_sni.is_some()
                        || flow_snapshot.domain.is_some()
                    {
                        ObservationStatus::Observed
                    } else {
                        ObservationStatus::Partial
                    },
                    data: FlowEnrichedPayload {
                        src_ip: tuple.managed_ip.to_string(),
                        src_port: tuple.managed_port,
                        dst_ip: tuple.remote_ip.to_string(),
                        dst_port: tuple.remote_port,
                        protocol: tuple.protocol,
                        bytes_total: flow_snapshot.bytes_total,
                        packets_total: flow_snapshot.packets_total,
                        domain: flow_snapshot.domain,
                        tls_sni: flow_snapshot.tls_sni,
                        alpn: flow_snapshot.alpn,
                        ja3_hash: flow_snapshot.ja3_hash,
                        ja4: flow_snapshot.ja4,
                        process_name: flow_snapshot.process_name,
                        pid: flow_snapshot.pid,
                        app_service: Some(classified_display),
                        app_category: Some(classified_cat),
                        evidence: evidence_strs,
                        limitations,
                    },
                };
                self.push_event(inner, EngineEvent::FlowEnriched(flow_env));
            }
        }
    }

    pub fn snapshot(&self) -> CorrelationSnapshot {
        let inner = self.inner.read();
        let mut flows: Vec<CorrelatedFlowState> = inner.flows.values().cloned().collect();
        flows.sort_by_key(|b| std::cmp::Reverse(b.last_seen_ms));
        let enrolled_device_ips = inner
            .ip_to_device_id
            .iter()
            .map(|(ip, id)| (ip.to_string(), id.clone()))
            .collect();
        let inspection_metrics = self
            .inspection_metrics
            .read()
            .as_ref()
            .map(|m| m.snapshot());
        let ipv4_flow_count = flows
            .iter()
            .filter(|f| f.tuple.managed_ip.is_ipv4())
            .count();
        let ipv6_flow_count = flows
            .iter()
            .filter(|f| f.tuple.managed_ip.is_ipv6())
            .count();
        let tcp_flow_count = flows.iter().filter(|f| f.tuple.protocol == 6).count();
        let udp_flow_count = flows.iter().filter(|f| f.tuple.protocol == 17).count();
        CorrelationSnapshot {
            flows,
            recent_events: inner.recent_events.iter().cloned().collect(),
            enrolled_device_ips,
            total_events_published: self.event_seq.load(Ordering::Relaxed).saturating_sub(1),
            suppressed_duplicates: self.suppressed_duplicates.load(Ordering::Relaxed),
            snapshot_timestamp_ms: now_ms(),
            inspection_metrics,
            forwarding_metrics: forwarding_metrics_snapshot(),
            ipv4_flow_count,
            ipv6_flow_count,
            tcp_flow_count,
            udp_flow_count,
            capability_report: CapabilityReport::current(),
        }
    }
}

fn format_evidence(ev: &ClassificationEvidence) -> String {
    match ev {
        ClassificationEvidence::TlsSni(v) => format!("TLS SNI: {}", v),
        ClassificationEvidence::DnsQuery(v) => format!("DNS Query: {}", v),
        ClassificationEvidence::DnsCname(v) => format!("DNS CNAME: {}", v),
        ClassificationEvidence::Alpn(v) => format!("ALPN: {}", v),
        ClassificationEvidence::Ja4(v) => format!("JA4: {}", v),
        ClassificationEvidence::AsnOrg(v) => format!("ASN: {}", v),
        ClassificationEvidence::FlowPattern(v) => format!("Flow Pattern: {}", v),
        ClassificationEvidence::EndpointProcess(v) => format!("Endpoint Process: {}", v),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
