use crate::models::{
    DhcpMessageType, DhcpPacket, DhcpTransaction, TransactionFinding, TransactionOutcome,
    TransactionReport,
};
use std::net::Ipv4Addr;

impl DhcpTransaction {
    pub fn new(packet: DhcpPacket) -> Self {
        let key = packet.transaction_key();
        let timestamp_ms = packet.timestamp_ms;

        Self {
            key,
            packets: vec![packet],
            first_seen_ms: timestamp_ms,
            last_seen_ms: timestamp_ms,
        }
    }
    pub fn report(&self) -> TransactionReport {
        TransactionReport {
            key: self.key,
            packet_count: self.packet_count(),
            duration_ms: self.duration_ms(),
            outcome: self.outcome(),
            missing_dora_messages: self.missing_dora_messages(),
            ordered_dora_sequence: self.has_ordered_dora_sequence(),
            responding_servers: self.responding_server_ids(),
            offered_ips: self.offered_ip_addresses(),
            requested_ips: self.requested_ip_addresses(),
            acknowledged_ips: self.acknowledged_ip_addresses(),
            client_ips: self.client_ip_addresses(),
            discover_offer_latency_ms: self.discover_offer_latency_ms(),
            request_ack_latency_ms: self.request_ack_latency_ms(),
            request_nak_latency_ms: self.request_nak_latency_ms(),
            findings: self.findings(),
        }
    }
    pub fn findings(&self) -> Vec<TransactionFinding> {
        let mut findings = Vec::new();

        if self.has_multiple_acknowledged_ips() {
            findings.push(TransactionFinding::MultipleAcknowledgedIps);
        }

        if self.has_multiple_responding_servers() {
            findings.push(TransactionFinding::MultipleRespondingServers);
        }

        if self.has_requested_acknowledged_ip_mismatch() {
            findings.push(TransactionFinding::RequestedAcknowledgedIpMismatch);
        }

        if self.has_offered_acknowledged_ip_mismatch() {
            findings.push(TransactionFinding::OfferedAcknowledgedIpMismatch);
        }

        if self.count_message_type(DhcpMessageType::Ack) > 0
            && self.count_message_type(DhcpMessageType::Nak) > 0
        {
            findings.push(TransactionFinding::ConflictingResponses);
        }

        findings
    }
    pub fn responding_server_ids(&self) -> Vec<Ipv4Addr> {
        let mut server_ids: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .filter(|packet| {
                matches!(
                    packet.message_type,
                    DhcpMessageType::Offer | DhcpMessageType::Ack | DhcpMessageType::Nak
                )
            })
            .filter_map(|packet| packet.server_id)
            .collect();

        server_ids.sort_unstable();
        server_ids.dedup();
        server_ids
    }
    pub fn offered_ip_addresses(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .filter(|packet| {
                packet.message_type == DhcpMessageType::Offer && !packet.yiaddr.is_unspecified()
            })
            .map(|packet| packet.yiaddr)
            .collect();

        ips.sort_unstable();
        ips.dedup();
        ips
    }
    pub fn acknowledged_ip_addresses(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .filter(|packet| {
                packet.message_type == DhcpMessageType::Ack && !packet.yiaddr.is_unspecified()
            })
            .map(|packet| packet.yiaddr)
            .collect();

        ips.sort_unstable();
        ips.dedup();
        ips
    }
    pub fn requested_ip_addresses(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .filter(|packet| packet.message_type == DhcpMessageType::Request)
            .filter_map(|packet| packet.requested_ip)
            .filter(|ip| !ip.is_unspecified())
            .collect();

        ips.sort_unstable();
        ips.dedup();
        ips
    }
    pub fn client_ip_addresses(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .map(|packet| packet.ciaddr)
            .filter(|ip| !ip.is_unspecified())
            .collect();

        ips.sort_unstable();
        ips.dedup();
        ips
    }
    pub fn average_message_interval_ms(&self, message_type: DhcpMessageType) -> Option<f64> {
        let intervals = self.message_intervals_ms(message_type);
        if intervals.is_empty() {
            return None;
        }

        let count = intervals.len() as f64;
        let sum: f64 = intervals.into_iter().map(|interval| interval as f64).sum();

        Some(sum / count)
    }
    pub fn missing_dora_messages(&self) -> Vec<DhcpMessageType> {
        [
            DhcpMessageType::Discover,
            DhcpMessageType::Offer,
            DhcpMessageType::Request,
            DhcpMessageType::Ack,
        ]
        .into_iter()
        .filter(|&msg_type| self.count_message_type(msg_type) == 0)
        .collect()
    }
    pub fn has_ordered_dora_sequence(&self) -> bool {
        let expected = [
            DhcpMessageType::Discover,
            DhcpMessageType::Offer,
            DhcpMessageType::Request,
            DhcpMessageType::Ack,
        ];
        let mut idx = 0;

        for packet in self.chronological_packets() {
            if idx < expected.len() && packet.message_type == expected[idx] {
                idx += 1;
            }
        }

        idx == expected.len()
    }
    pub fn observed_server_ids(&self) -> Vec<Ipv4Addr> {
        let mut server_ids: Vec<Ipv4Addr> = self
            .packets
            .iter()
            .filter_map(|packet| packet.server_id)
            .collect();

        server_ids.sort_unstable();
        server_ids.dedup();
        server_ids
    }
    pub fn has_multiple_acknowledged_ips(&self) -> bool {
        self.acknowledged_ip_addresses().len() > 1
    }
    pub fn has_multiple_responding_servers(&self) -> bool {
        self.responding_server_ids().len() > 1
    }
    pub fn has_requested_acknowledged_ip_mismatch(&self) -> bool {
        let requested = self.requested_ip_addresses();
        let acknowledged = self.acknowledged_ip_addresses();

        if requested.is_empty() || acknowledged.is_empty() {
            return false;
        }

        acknowledged.iter().any(|ip| !requested.contains(ip))
    }
    pub fn has_offered_acknowledged_ip_mismatch(&self) -> bool {
        let offered = self.offered_ip_addresses();
        let acknowledged = self.acknowledged_ip_addresses();

        if offered.is_empty() || acknowledged.is_empty() {
            return false;
        }

        acknowledged.iter().any(|ip| !offered.contains(ip))
    }
    pub fn message_intervals_ms(&self, message_type: DhcpMessageType) -> Vec<u64> {
        let mut timestamps: Vec<u64> = self
            .packets
            .iter()
            .filter(|packet| packet.message_type == message_type)
            .map(|packet| packet.timestamp_ms)
            .collect();

        timestamps.sort_unstable();

        timestamps
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .collect()
    }
    pub fn repeated_message_count(&self, message_type: DhcpMessageType) -> usize {
        self.count_message_type(message_type).saturating_sub(1)
    }
    pub fn chronological_packets(&self) -> Vec<&DhcpPacket> {
        let mut packets: Vec<&DhcpPacket> = self.packets.iter().collect();
        packets.sort_by_key(|packet| packet.timestamp_ms);
        packets
    }
    pub fn first_message_timestamp(&self, message_type: DhcpMessageType) -> Option<u64> {
        self.packets
            .iter()
            .filter(|packet| packet.message_type == message_type)
            .map(|packet| packet.timestamp_ms)
            .min()
    }
    pub fn last_message_timestamp(&self, message_type: DhcpMessageType) -> Option<u64> {
        self.packets
            .iter()
            .filter(|packet| packet.message_type == message_type)
            .map(|packet| packet.timestamp_ms)
            .max()
    }
    pub fn response_latency_ms(
        &self,
        request_type: DhcpMessageType,
        response_type: DhcpMessageType,
    ) -> Option<u64> {
        let request_ts = self.first_message_timestamp(request_type)?;
        let response_ts = self
            .packets
            .iter()
            .filter(|packet| {
                packet.message_type == response_type && packet.timestamp_ms >= request_ts
            })
            .map(|packet| packet.timestamp_ms)
            .min()?;

        Some(response_ts - request_ts)
    }
    pub fn discover_offer_latency_ms(&self) -> Option<u64> {
        self.response_latency_ms(DhcpMessageType::Discover, DhcpMessageType::Offer)
    }

    pub fn request_ack_latency_ms(&self) -> Option<u64> {
        self.response_latency_ms(DhcpMessageType::Request, DhcpMessageType::Ack)
    }

    pub fn request_nak_latency_ms(&self) -> Option<u64> {
        self.response_latency_ms(DhcpMessageType::Request, DhcpMessageType::Nak)
    }

    pub fn add_packet(&mut self, packet: DhcpPacket) -> bool {
        if packet.transaction_key() != self.key {
            return false;
        }

        self.first_seen_ms = self.first_seen_ms.min(packet.timestamp_ms);
        self.last_seen_ms = self.last_seen_ms.max(packet.timestamp_ms);
        self.packets.push(packet);

        true
    }

    pub fn duration_ms(&self) -> u64 {
        self.last_seen_ms.saturating_sub(self.first_seen_ms)
    }

    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    pub fn count_message_type(&self, message_type: DhcpMessageType) -> usize {
        self.packets
            .iter()
            .filter(|packet| packet.message_type == message_type)
            .count()
    }

    pub fn outcome(&self) -> TransactionOutcome {
        let acks = self.count_message_type(DhcpMessageType::Ack);
        let naks = self.count_message_type(DhcpMessageType::Nak);
        let releases = self.count_message_type(DhcpMessageType::Release);
        let declines = self.count_message_type(DhcpMessageType::Decline);
        let discovers = self.count_message_type(DhcpMessageType::Discover);
        let offers = self.count_message_type(DhcpMessageType::Offer);
        let requests = self.count_message_type(DhcpMessageType::Request);

        if (acks > 0 && naks > 0) || (releases > 0 && declines > 0) {
            TransactionOutcome::Conflicting
        } else if declines > 0 {
            TransactionOutcome::Declined
        } else if releases > 0 {
            TransactionOutcome::Released
        } else if naks > 0 {
            TransactionOutcome::Rejected
        } else if acks > 0 {
            TransactionOutcome::Acknowledged
        } else if discovers > 0 || offers > 0 || requests > 0 {
            TransactionOutcome::Pending
        } else {
            TransactionOutcome::Unknown
        }
    }
}
