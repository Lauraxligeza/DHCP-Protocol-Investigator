use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum DhcpMessageType {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
    Unknown(u8),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TransactionReport {
    pub key: TransactionKey,
    pub packet_count: usize,
    pub duration_ms: u64,
    pub outcome: TransactionOutcome,
    pub missing_dora_messages: Vec<DhcpMessageType>,
    pub ordered_dora_sequence: bool,
    pub responding_servers: Vec<Ipv4Addr>,
    pub offered_ips: Vec<Ipv4Addr>,
    pub requested_ips: Vec<Ipv4Addr>,
    pub acknowledged_ips: Vec<Ipv4Addr>,
    pub client_ips: Vec<Ipv4Addr>,
    pub discover_offer_latency_ms: Option<u64>,
    pub request_ack_latency_ms: Option<u64>,
    pub request_nak_latency_ms: Option<u64>,
    pub findings: Vec<TransactionFinding>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerStatistics {
    pub total_transactions: usize,
    pub total_packets: usize,
    pub pending: usize,
    pub acknowledged: usize,
    pub rejected: usize,
    pub released: usize,
    pub declined: usize,
    pub conflicting: usize,
    pub unknown: usize,
    pub transactions_with_findings: usize,
    pub informational_findings: usize,
    pub warning_findings: usize,
    pub critical_findings: usize,
}
impl TransactionFinding {
    pub fn severity(self) -> FindingSeverity {
        match self {
            Self::MultipleRespondingServers => FindingSeverity::Info,
            Self::MultipleAcknowledgedIps => FindingSeverity::Critical,
            Self::RequestedAcknowledgedIpMismatch => FindingSeverity::Warning,
            Self::OfferedAcknowledgedIpMismatch => FindingSeverity::Warning,
            Self::ConflictingResponses => FindingSeverity::Critical,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionOutcome {
    Pending,
    Acknowledged,
    Rejected,
    Released,
    Declined,
    Conflicting,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionFinding {
    MultipleRespondingServers,
    MultipleAcknowledgedIps,
    RequestedAcknowledgedIpMismatch,
    OfferedAcknowledgedIpMismatch,
    ConflictingResponses,
}
#[derive(Debug, Default)]
pub struct TransactionTracker {
    pub(crate) transactions: HashMap<TransactionKey, DhcpTransaction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpTransaction {
    pub key: TransactionKey,
    pub packets: Vec<DhcpPacket>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransactionKey {
    pub xid: u32,
    pub client_mac: [u8; 6],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseEvent {
    Discover,
    Offer,
    Request,
    Ack,
    Nak,
    RenewalRequest,
    RebindingRequest,
    Release,
    Expiration,
    Decline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpLease {
    pub client_mac: [u8; 6],
    pub assigned_ip: Ipv4Addr,
    pub server_id: Ipv4Addr,
    pub state: LeaseState,
    pub acquired_at_ms: u64,
    pub lease_time: u32,
    pub renewal_time: u32,
    pub rebinding_time: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpPacket {
    pub timestamp_ms: u64,
    pub xid: u32,
    pub message_type: DhcpMessageType,
    pub client_mac: [u8; 6],
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub server_id: Option<Ipv4Addr>,
    pub lease_time: Option<u32>,
    pub source_ip: Ipv4Addr,
    pub destination_ip: Ipv4Addr,
    pub requested_ip: Option<Ipv4Addr>,
    pub renewal_time: Option<u32>,
    pub rebinding_time: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestKind {
    Selecting,
    InitReboot,
    Renewing,
    Rebinding,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseState {
    Init,
    Selecting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
    Released,
    Expired,
    Invalidated,
}
