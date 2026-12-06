use crate::models::{
    DhcpPacket, DhcpTransaction, FindingSeverity, TrackerStatistics, TransactionFinding,
    TransactionKey, TransactionOutcome, TransactionReport, TransactionTracker,
};
use std::collections::HashMap;

impl TransactionTracker {
    pub fn new() -> Self {
        Self {
            transactions: HashMap::new(),
        }
    }

    pub fn statistics(&self) -> TrackerStatistics {
        TrackerStatistics {
            total_transactions: self.transaction_count(),
            total_packets: self
                .transactions
                .values()
                .map(|transaction| transaction.packet_count())
                .sum(),
            pending: self.count_by_outcome(TransactionOutcome::Pending),
            acknowledged: self.count_by_outcome(TransactionOutcome::Acknowledged),
            rejected: self.count_by_outcome(TransactionOutcome::Rejected),
            released: self.count_by_outcome(TransactionOutcome::Released),
            declined: self.count_by_outcome(TransactionOutcome::Declined),
            conflicting: self.count_by_outcome(TransactionOutcome::Conflicting),
            unknown: self.count_by_outcome(TransactionOutcome::Unknown),
            transactions_with_findings: self.transactions_with_findings_count(),
            informational_findings: self.count_findings_by_severity(FindingSeverity::Info),
            warning_findings: self.count_findings_by_severity(FindingSeverity::Warning),
            critical_findings: self.count_findings_by_severity(FindingSeverity::Critical),
        }
    }

    pub fn count_by_finding(&self, finding: TransactionFinding) -> usize {
        self.transactions
            .values()
            .flat_map(|transaction| transaction.findings())
            .filter(|f| *f == finding)
            .count()
    }
    pub fn count_findings_by_severity(&self, severity: FindingSeverity) -> usize {
        self.transactions
            .values()
            .flat_map(|transaction| transaction.findings())
            .filter(|finding| finding.severity() == severity)
            .count()
    }
    pub fn transactions_with_findings_count(&self) -> usize {
        self.transactions
            .values()
            .filter(|transaction| !transaction.findings().is_empty())
            .count()
    }

    pub fn transaction_count(&self) -> usize {
        self.transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    pub fn ingest_packet(&mut self, packet: DhcpPacket) {
        let key = packet.transaction_key();

        if let Some(transaction) = self.transactions.get_mut(&key) {
            transaction.add_packet(packet);
        } else {
            let transaction = DhcpTransaction::new(packet);
            self.transactions.insert(key, transaction);
        }
    }

    pub fn get_transaction(&self, key: &TransactionKey) -> Option<&DhcpTransaction> {
        self.transactions.get(key)
    }

    pub fn contains_transaction(&self, key: &TransactionKey) -> bool {
        self.transactions.contains_key(key)
    }

    pub fn clear(&mut self) {
        self.transactions.clear();
    }

    pub fn reports(&self) -> Vec<TransactionReport> {
        let mut reports: Vec<TransactionReport> = self
            .transactions
            .values()
            .map(|transaction| transaction.report())
            .collect();

        reports.sort_by_key(|report| (report.key.xid, report.key.client_mac));
        reports
    }

    pub fn count_by_outcome(&self, outcome: TransactionOutcome) -> usize {
        self.transactions
            .values()
            .filter(|transaction| transaction.outcome() == outcome)
            .count()
    }
}
