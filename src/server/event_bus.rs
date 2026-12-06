use crate::monitor::ConfidenceLevel;
use crate::types::Host;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservationStatus {
    Observed,
    Partial,
    Encrypted,
    Unsupported,
    Unavailable,
    Unattributed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEnvelope<T> {
    pub event_id: String,
    pub timestamp_ms: u64,
    pub device_id: String,
    pub source_subsystem: String,
    pub event_category: String,
    pub connection_id: Option<String>,
    pub confidence: ConfidenceLevel,
    pub observation_status: ObservationStatus,
    pub data: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEnrichedPayload {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: u8,
    pub bytes_total: u64,
    pub packets_total: u64,
    pub domain: Option<String>,
    pub tls_sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub app_service: Option<String>,
    pub app_category: Option<String>,
    pub evidence: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsObservedPayload {
    pub managed_ip: String,
    pub qname: String,
    pub qtype: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub resolved_ips: Vec<String>,
    pub cnames: Vec<String>,
    pub encrypted_transport: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshakeObservedPayload {
    pub managed_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub transport: String,
    pub sni: Option<String>,
    pub sni_status: String,
    pub alpn: Vec<String>,
    pub tls_version: String,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppActivityDetectedPayload {
    pub managed_ip: String,
    pub service_id: String,
    pub display_name: String,
    pub category: String,
    pub evidence: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointSocketRecord {
    pub protocol: String,
    #[serde(default)]
    pub ip_family: String,
    pub local_ip: String,
    pub local_port: u16,
    #[serde(default)]
    pub remote_ip: String,
    #[serde(default)]
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    #[serde(default)]
    pub attribution_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointDnsRecord {
    pub qname: String,
    pub query_type: u16,
    pub source: String,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub encrypted_dns_hint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProcessTelemetryPayload {
    pub device_id: String,
    pub hostname: String,
    pub os_version: String,
    pub device_ips: Vec<String>,
    pub sockets: Vec<EndpointSocketRecord>,
    pub dns_events: Vec<EndpointDnsRecord>,
    pub active_apps: Vec<String>,
    pub attribution_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabSecurityFindingPayload {
    pub run_id: String,
    pub profile: String,
    pub finding_id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
    pub passed: bool,
}

/// Engine events emitted across Rustrict for real-time streaming and telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum EngineEvent {
    HostDiscovered(Host),
    HostUpdated(Host),
    HostRemoved(std::net::Ipv4Addr),
    SystemNotice(String),
    SystemAlert {
        severity: String,
        title: String,
        details: String,
    },
    BandwidthSample {
        bytes_rx_sec: u64,
        bytes_tx_sec: u64,
    },
    AgentHeartbeat(serde_json::Value),
    FlowEnriched(TelemetryEnvelope<FlowEnrichedPayload>),
    DnsObserved(TelemetryEnvelope<DnsObservedPayload>),
    TlsHandshakeObserved(TelemetryEnvelope<TlsHandshakeObservedPayload>),
    AppActivityDetected(TelemetryEnvelope<AppActivityDetectedPayload>),
    AgentProcessTelemetry(TelemetryEnvelope<AgentProcessTelemetryPayload>),
    LabSecurityFinding(TelemetryEnvelope<LabSecurityFindingPayload>),
}

#[derive(Clone)]
pub struct EventBus {
    sender: Arc<broadcast::Sender<EngineEvent>>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(16));
        Self {
            sender: Arc::new(sender),
        }
    }

    #[allow(clippy::result_large_err)]
    pub fn publish(
        &self,
        event: EngineEvent,
    ) -> Result<usize, broadcast::error::SendError<EngineEvent>> {
        self.sender.send(event)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.sender.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}
