use super::*;
use std::net::Ipv4Addr;

#[test]
fn known_message_types() {
    assert_eq!(DhcpMessageType::from_u8(1), DhcpMessageType::Discover);
    assert_eq!(DhcpMessageType::from_u8(2), DhcpMessageType::Offer);
    assert_eq!(DhcpMessageType::from_u8(3), DhcpMessageType::Request);
    assert_eq!(DhcpMessageType::from_u8(4), DhcpMessageType::Decline);
    assert_eq!(DhcpMessageType::from_u8(5), DhcpMessageType::Ack);
    assert_eq!(DhcpMessageType::from_u8(6), DhcpMessageType::Nak);
    assert_eq!(DhcpMessageType::from_u8(7), DhcpMessageType::Release);
    assert_eq!(DhcpMessageType::from_u8(8), DhcpMessageType::Inform);
}

#[test]
fn unknown_message_types() {
    assert_eq!(DhcpMessageType::from_u8(0), DhcpMessageType::Unknown(0));
    assert_eq!(DhcpMessageType::from_u8(255), DhcpMessageType::Unknown(255));
}

#[test]
fn round_trip_conversion() {
    for value in 0..=255u8 {
        assert_eq!(DhcpMessageType::from_u8(value).to_u8(), value);
    }
}

fn sample_packet(message_type: DhcpMessageType) -> DhcpPacket {
    DhcpPacket {
        timestamp_ms: 1000,
        xid: 12345,
        message_type,
        client_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::new(10, 99, 0, 41),
        server_id: Some(Ipv4Addr::new(10, 99, 0, 1)),
        lease_time: Some(120),
        source_ip: Ipv4Addr::UNSPECIFIED,
        destination_ip: Ipv4Addr::BROADCAST,
        requested_ip: None,
        renewal_time: Some(60),
        rebinding_time: Some(105),
    }
}

#[test]
fn packet_is_request() {
    let packet = sample_packet(DhcpMessageType::Request);
    assert!(packet.is_request());
    assert!(!packet.is_ack());
    assert!(!packet.is_nak());
}

#[test]
fn packet_is_ack() {
    let packet = sample_packet(DhcpMessageType::Ack);
    assert!(packet.is_ack());
    assert!(!packet.is_request());
    assert!(!packet.is_nak());
}

#[test]
fn packet_is_nak() {
    let packet = sample_packet(DhcpMessageType::Nak);
    assert!(packet.is_nak());
    assert!(!packet.is_request());
    assert!(!packet.is_ack());
}

#[test]
fn packet_helper_methods_all_values() {
    for value in 0..=255u8 {
        let packet = sample_packet(DhcpMessageType::from_u8(value));

        assert_eq!(packet.is_request(), value == 3);
        assert_eq!(packet.is_ack(), value == 5);
        assert_eq!(packet.is_nak(), value == 6);
    }
}
fn sample_lease() -> DhcpLease {
    DhcpLease {
        client_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        assigned_ip: Ipv4Addr::new(10, 99, 0, 41),
        server_id: Ipv4Addr::new(10, 99, 0, 1),
        state: LeaseState::Bound,
        acquired_at_ms: 1000,
        lease_time: 120,
        renewal_time: 60,
        rebinding_time: 105,
    }
}

#[test]
fn lease_expiration_timestamp() {
    assert_eq!(sample_lease().expires_at_ms(), 121_000);
}

#[test]
fn lease_renewal_timestamp() {
    assert_eq!(sample_lease().renews_at_ms(), 61_000);
}

#[test]
fn lease_rebinding_timestamp() {
    assert_eq!(sample_lease().rebinds_at_ms(), 106_000);
}

#[test]
fn lease_valid_timers() {
    assert!(sample_lease().has_valid_timers());
}

#[test]
fn lease_invalid_timers() {
    let cases = [
        (0, 105, 120),
        (105, 60, 120),
        (60, 120, 120),
        (60, 121, 120),
        (60, 60, 120),
        (0, 0, 0),
        (60, 105, 0),
    ];

    for (t1, t2, duration) in cases {
        let mut lease = sample_lease();

        lease.renewal_time = t1;
        lease.rebinding_time = t2;
        lease.lease_time = duration;

        assert!(!lease.has_valid_timers());
    }
}

#[test]
fn lease_timestamp_overflow() {
    let mut lease = sample_lease();
    lease.acquired_at_ms = u64::MAX - 10;

    assert_eq!(lease.expires_at_ms(), u64::MAX);
    assert_eq!(lease.renews_at_ms(), u64::MAX);
    assert_eq!(lease.rebinds_at_ms(), u64::MAX);
}
#[test]
fn lease_state_at_timestamp() {
    let lease = sample_lease();

    let cases = [
        (0, LeaseState::Init),
        (999, LeaseState::Init),
        (1000, LeaseState::Bound),
        (60_999, LeaseState::Bound),
        (61_000, LeaseState::Renewing),
        (105_999, LeaseState::Renewing),
        (106_000, LeaseState::Rebinding),
        (120_999, LeaseState::Rebinding),
        (121_000, LeaseState::Expired),
        (200_000, LeaseState::Expired),
    ];

    for (timestamp, expected) in cases {
        assert_eq!(lease.state_at(timestamp), expected);
    }
}

#[test]
fn lease_preserves_terminal_states() {
    let states = [
        LeaseState::Released,
        LeaseState::Invalidated,
        LeaseState::Expired,
    ];

    for state in states {
        let mut lease = sample_lease();
        lease.state = state;

        for timestamp in [1000, 61_000, 106_000, 200_000] {
            assert_eq!(lease.state_at(timestamp), state);
        }
    }
}

#[test]
fn lease_state_detection_does_not_mutate() {
    let lease = sample_lease();

    assert_eq!(lease.state_at(121_000), LeaseState::Expired);
    assert_eq!(lease.state, LeaseState::Bound);
}
#[test]
fn acquisition_transitions() {
    let mut state = LeaseState::Init;

    let events = [
        LeaseEvent::Discover,
        LeaseEvent::Offer,
        LeaseEvent::Request,
        LeaseEvent::Ack,
    ];

    for event in events {
        state = state.transition(event).unwrap();
    }

    assert_eq!(state, LeaseState::Bound);
}

#[test]
fn renewal_transitions() {
    let state = LeaseState::Bound
        .transition(LeaseEvent::RenewalRequest)
        .unwrap();

    assert_eq!(state, LeaseState::Renewing);
    assert_eq!(state.transition(LeaseEvent::Ack), Some(LeaseState::Bound));
}

#[test]
fn rebinding_transitions() {
    let state = LeaseState::Bound
        .transition(LeaseEvent::RenewalRequest)
        .unwrap()
        .transition(LeaseEvent::RebindingRequest)
        .unwrap();

    assert_eq!(state, LeaseState::Rebinding);
    assert_eq!(state.transition(LeaseEvent::Ack), Some(LeaseState::Bound));
}

#[test]
fn nak_transitions() {
    for state in [
        LeaseState::Requesting,
        LeaseState::Renewing,
        LeaseState::Rebinding,
    ] {
        assert_eq!(
            state.transition(LeaseEvent::Nak),
            Some(LeaseState::Invalidated)
        );
    }
}

#[test]
fn release_transitions() {
    for state in [
        LeaseState::Bound,
        LeaseState::Renewing,
        LeaseState::Rebinding,
    ] {
        assert_eq!(
            state.transition(LeaseEvent::Release),
            Some(LeaseState::Released)
        );
    }
}

#[test]
fn expiration_transitions() {
    for state in [
        LeaseState::Bound,
        LeaseState::Renewing,
        LeaseState::Rebinding,
    ] {
        assert_eq!(
            state.transition(LeaseEvent::Expiration),
            Some(LeaseState::Expired)
        );
    }
}

#[test]
fn restart_transitions() {
    for state in [
        LeaseState::Released,
        LeaseState::Expired,
        LeaseState::Invalidated,
    ] {
        assert_eq!(
            state.transition(LeaseEvent::Discover),
            Some(LeaseState::Selecting)
        );
    }
}

#[test]
fn decline_transition() {
    assert_eq!(
        LeaseState::Bound.transition(LeaseEvent::Decline),
        Some(LeaseState::Invalidated)
    );
}

#[test]
fn repeated_requests() {
    assert_eq!(
        LeaseState::Renewing.transition(LeaseEvent::RenewalRequest),
        Some(LeaseState::Renewing)
    );

    assert_eq!(
        LeaseState::Rebinding.transition(LeaseEvent::RebindingRequest),
        Some(LeaseState::Rebinding)
    );
}

#[test]
fn missed_renewal_observation() {
    assert_eq!(
        LeaseState::Bound.transition(LeaseEvent::RebindingRequest),
        Some(LeaseState::Rebinding)
    );
}

#[test]
fn unsupported_transitions() {
    let cases = [
        (LeaseState::Init, LeaseEvent::Ack),
        (LeaseState::Init, LeaseEvent::Release),
        (LeaseState::Released, LeaseEvent::Ack),
        (LeaseState::Expired, LeaseEvent::RenewalRequest),
        (LeaseState::Invalidated, LeaseEvent::Ack),
        (LeaseState::Selecting, LeaseEvent::Release),
    ];

    for (state, event) in cases {
        assert_eq!(state.transition(event), None);
    }
}
#[test]
fn classify_selecting_request() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));

    assert_eq!(packet.classify_request(), Some(RequestKind::Selecting));
}

#[test]
fn classify_init_reboot_request() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));
    packet.server_id = None;

    assert_eq!(packet.classify_request(), Some(RequestKind::InitReboot));
}

#[test]
fn classify_renewing_request() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
    packet.destination_ip = Ipv4Addr::new(10, 99, 0, 1);
    packet.server_id = None;

    assert_eq!(packet.classify_request(), Some(RequestKind::Renewing));
}

#[test]
fn classify_rebinding_request() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
    packet.server_id = None;

    assert_eq!(packet.classify_request(), Some(RequestKind::Rebinding));
}

#[test]
fn classify_non_request_packet() {
    for value in 0..=255u8 {
        if value == 3 {
            continue;
        }

        let packet = sample_packet(DhcpMessageType::from_u8(value));
        assert_eq!(packet.classify_request(), None);
    }
}

#[test]
fn classify_invalid_renewal_destinations() {
    for destination in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(224, 0, 0, 1)] {
        let mut packet = sample_packet(DhcpMessageType::Request);
        packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
        packet.destination_ip = destination;
        packet.server_id = None;

        assert_eq!(packet.classify_request(), Some(RequestKind::Unknown));
    }
}

#[test]
fn classify_inconsistent_requests() {
    let mut packet = sample_packet(DhcpMessageType::Request);

    assert_eq!(packet.classify_request(), Some(RequestKind::Unknown));

    packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
    packet.requested_ip = Some(packet.ciaddr);

    assert_eq!(packet.classify_request(), Some(RequestKind::Unknown));
}
#[test]
fn direct_message_to_lease_event() {
    let cases = [
        (DhcpMessageType::Discover, LeaseEvent::Discover),
        (DhcpMessageType::Offer, LeaseEvent::Offer),
        (DhcpMessageType::Ack, LeaseEvent::Ack),
        (DhcpMessageType::Nak, LeaseEvent::Nak),
        (DhcpMessageType::Release, LeaseEvent::Release),
        (DhcpMessageType::Decline, LeaseEvent::Decline),
    ];

    for (message_type, event) in cases {
        let packet = sample_packet(message_type);
        assert_eq!(packet.to_lease_event(), Some(event));
    }
}

#[test]
fn selecting_request_to_event() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));

    assert_eq!(packet.to_lease_event(), Some(LeaseEvent::Request));
}

#[test]
fn init_reboot_request_to_event() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));
    packet.server_id = None;

    assert_eq!(packet.to_lease_event(), Some(LeaseEvent::Request));
}

#[test]
fn renewal_request_to_event() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
    packet.destination_ip = Ipv4Addr::new(10, 99, 0, 1);
    packet.server_id = None;

    assert_eq!(packet.to_lease_event(), Some(LeaseEvent::RenewalRequest));
}

#[test]
fn rebinding_request_to_event() {
    let mut packet = sample_packet(DhcpMessageType::Request);
    packet.ciaddr = Ipv4Addr::new(10, 99, 0, 41);
    packet.server_id = None;

    assert_eq!(packet.to_lease_event(), Some(LeaseEvent::RebindingRequest));
}

#[test]
fn unknown_request_to_event() {
    let packet = sample_packet(DhcpMessageType::Request);

    assert_eq!(packet.to_lease_event(), None);
}

#[test]
fn unsupported_messages_to_event() {
    for value in 0..=255u8 {
        if (1..=7).contains(&value) {
            continue;
        }

        let packet = sample_packet(DhcpMessageType::from_u8(value));

        assert_eq!(packet.to_lease_event(), None);
    }
}
#[test]
fn transaction_key_extraction() {
    let packet = sample_packet(DhcpMessageType::Discover);
    let key = packet.transaction_key();

    assert_eq!(key.xid, packet.xid);
    assert_eq!(key.client_mac, packet.client_mac);
}

#[test]
fn transaction_initialization() {
    let packet = sample_packet(DhcpMessageType::Discover);
    let transaction = DhcpTransaction::new(packet.clone());

    assert_eq!(transaction.key, packet.transaction_key());
    assert_eq!(transaction.first_seen_ms, packet.timestamp_ms);
    assert_eq!(transaction.last_seen_ms, packet.timestamp_ms);
    assert_eq!(transaction.packets, vec![packet]);
    assert_eq!(transaction.packet_count(), 1);
    assert_eq!(transaction.duration_ms(), 0);
}

#[test]
fn transaction_accepts_matching_packet() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let mut packet = sample_packet(DhcpMessageType::Offer);
    packet.timestamp_ms = 1500;

    assert!(transaction.add_packet(packet));
    assert_eq!(transaction.packet_count(), 2);
    assert_eq!(transaction.duration_ms(), 500);
}

#[test]
fn transaction_rejects_different_xid() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let before = transaction.clone();
    let mut packet = sample_packet(DhcpMessageType::Offer);
    packet.xid += 1;

    assert!(!transaction.add_packet(packet));
    assert_eq!(transaction, before);
}

#[test]
fn transaction_rejects_different_mac() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let before = transaction.clone();
    let mut packet = sample_packet(DhcpMessageType::Offer);
    packet.client_mac[0] ^= 1;

    assert!(!transaction.add_packet(packet));
    assert_eq!(transaction, before);
}

#[test]
fn transaction_handles_out_of_order_packets() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    let mut earlier = sample_packet(DhcpMessageType::Discover);
    earlier.timestamp_ms = 500;

    let mut later = sample_packet(DhcpMessageType::Ack);
    later.timestamp_ms = 2000;

    assert!(transaction.add_packet(later));
    assert!(transaction.add_packet(earlier));

    assert_eq!(transaction.first_seen_ms, 500);
    assert_eq!(transaction.last_seen_ms, 2000);
    assert_eq!(transaction.duration_ms(), 1500);
    assert_eq!(transaction.packet_count(), 3);
}

#[test]
fn transaction_counts_message_types() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Discover)));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Offer)));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Request)));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert_eq!(transaction.count_message_type(DhcpMessageType::Discover), 2);
    assert_eq!(transaction.count_message_type(DhcpMessageType::Offer), 1);
    assert_eq!(transaction.count_message_type(DhcpMessageType::Ack), 1);
    assert_eq!(transaction.count_message_type(DhcpMessageType::Nak), 0);
    assert_eq!(transaction.packet_count(), 5);
}

#[test]
fn tracker_initialization() {
    let tracker = TransactionTracker::new();

    assert!(tracker.is_empty());
    assert_eq!(tracker.transaction_count(), 0);
}

#[test]
fn tracker_creates_transaction() {
    let mut tracker = TransactionTracker::new();
    let packet = sample_packet(DhcpMessageType::Discover);
    let key = packet.transaction_key();

    tracker.ingest_packet(packet);

    assert_eq!(tracker.transaction_count(), 1);
    assert!(tracker.contains_transaction(&key));
    assert!(!tracker.is_empty());
}

#[test]
fn tracker_groups_matching_packets() {
    let mut tracker = TransactionTracker::new();
    let packet = sample_packet(DhcpMessageType::Discover);
    let key = packet.transaction_key();

    tracker.ingest_packet(packet);
    tracker.ingest_packet(sample_packet(DhcpMessageType::Offer));
    tracker.ingest_packet(sample_packet(DhcpMessageType::Request));
    tracker.ingest_packet(sample_packet(DhcpMessageType::Ack));

    assert_eq!(tracker.transaction_count(), 1);
    assert_eq!(tracker.get_transaction(&key).unwrap().packet_count(), 4);
}

#[test]
fn tracker_separates_different_clients() {
    let mut tracker = TransactionTracker::new();

    let first = sample_packet(DhcpMessageType::Discover);
    let mut second = first.clone();
    second.client_mac[0] ^= 1;

    let first_key = first.transaction_key();
    let second_key = second.transaction_key();

    tracker.ingest_packet(first);
    tracker.ingest_packet(second);

    assert_eq!(tracker.transaction_count(), 2);
    assert_eq!(
        tracker.get_transaction(&first_key).unwrap().packet_count(),
        1
    );
    assert_eq!(
        tracker.get_transaction(&second_key).unwrap().packet_count(),
        1
    );
}

#[test]
fn tracker_separates_different_xids() {
    let mut tracker = TransactionTracker::new();

    let first = sample_packet(DhcpMessageType::Discover);
    let mut second = first.clone();
    second.xid += 1;

    tracker.ingest_packet(first);
    tracker.ingest_packet(second);

    assert_eq!(tracker.transaction_count(), 2);
}

#[test]
fn tracker_handles_out_of_order_packets() {
    let mut tracker = TransactionTracker::new();

    let mut first = sample_packet(DhcpMessageType::Ack);
    first.timestamp_ms = 2000;

    let mut second = sample_packet(DhcpMessageType::Discover);
    second.timestamp_ms = 500;

    let key = first.transaction_key();

    tracker.ingest_packet(first);
    tracker.ingest_packet(second);

    let transaction = tracker.get_transaction(&key).unwrap();

    assert_eq!(transaction.first_seen_ms, 500);
    assert_eq!(transaction.last_seen_ms, 2000);
    assert_eq!(transaction.duration_ms(), 1500);
}

#[test]
fn tracker_missing_transaction() {
    let tracker = TransactionTracker::new();
    let key = sample_packet(DhcpMessageType::Discover).transaction_key();

    assert!(!tracker.contains_transaction(&key));
    assert!(tracker.get_transaction(&key).is_none());
}

#[test]
fn tracker_clear() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Discover));
    tracker.clear();

    assert!(tracker.is_empty());
    assert_eq!(tracker.transaction_count(), 0);
}

#[test]
fn outcome_pending() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));
    assert_eq!(transaction.outcome(), TransactionOutcome::Pending);
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));
    assert_eq!(transaction.outcome(), TransactionOutcome::Pending);
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));
    assert_eq!(transaction.outcome(), TransactionOutcome::Pending);
}

#[test]
fn outcome_unknown() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Inform));
    assert_eq!(transaction.outcome(), TransactionOutcome::Unknown);
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Unknown(255)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Unknown);
}

#[test]
fn outcome_acknowledged() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert_eq!(transaction.outcome(), TransactionOutcome::Acknowledged);
}

#[test]
fn outcome_rejected() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Nak));
    assert_eq!(transaction.outcome(), TransactionOutcome::Rejected);
}

#[test]
fn outcome_released() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Release));
    assert_eq!(transaction.outcome(), TransactionOutcome::Released);
}

#[test]
fn outcome_declined() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Decline));
    assert_eq!(transaction.outcome(), TransactionOutcome::Declined);
}

#[test]
fn outcome_ack_nak_conflict() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Nak)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Conflicting);
}

#[test]
fn outcome_release_decline_conflict() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Release));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Decline)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Conflicting);
}

#[test]
fn outcome_release_after_ack() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Release)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Released);
}

#[test]
fn outcome_decline_after_ack() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Decline)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Declined);
}

#[test]
fn outcome_duplicate_ack() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Acknowledged);
}

#[test]
fn outcome_conflict_precedence() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Nak)));
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Release)));
    assert_eq!(transaction.outcome(), TransactionOutcome::Conflicting);
}
#[test]
fn repeated_message_count_zero() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(
        transaction.repeated_message_count(DhcpMessageType::Offer),
        0
    );
}

#[test]
fn repeated_message_count_single() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(
        transaction.repeated_message_count(DhcpMessageType::Discover),
        0
    );
}

#[test]
fn repeated_message_count_multiple() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for _ in 0..4 {
        assert!(transaction.add_packet(sample_packet(DhcpMessageType::Discover)));
    }

    assert_eq!(
        transaction.repeated_message_count(DhcpMessageType::Discover),
        4
    );
}

#[test]
fn chronological_packet_ordering() {
    let mut first = sample_packet(DhcpMessageType::Ack);
    first.timestamp_ms = 3000;

    let mut second = sample_packet(DhcpMessageType::Discover);
    second.timestamp_ms = 1000;

    let mut third = sample_packet(DhcpMessageType::Offer);
    third.timestamp_ms = 2000;

    let mut transaction = DhcpTransaction::new(first);
    assert!(transaction.add_packet(second));
    assert!(transaction.add_packet(third));

    let packets = transaction.chronological_packets();

    assert_eq!(packets[0].timestamp_ms, 1000);
    assert_eq!(packets[1].timestamp_ms, 2000);
    assert_eq!(packets[2].timestamp_ms, 3000);
}

#[test]
fn chronological_ordering_preserves_original() {
    let mut first = sample_packet(DhcpMessageType::Ack);
    first.timestamp_ms = 2000;

    let mut second = sample_packet(DhcpMessageType::Discover);
    second.timestamp_ms = 1000;

    let mut transaction = DhcpTransaction::new(first);
    assert!(transaction.add_packet(second));

    let before = transaction.clone();

    transaction.chronological_packets();

    assert_eq!(transaction, before);
}
#[test]
fn first_message_timestamp_correct() {
    let mut packet = sample_packet(DhcpMessageType::Discover);
    packet.timestamp_ms = 3000;

    let mut transaction = DhcpTransaction::new(packet);

    let mut earlier = sample_packet(DhcpMessageType::Discover);
    earlier.timestamp_ms = 1000;

    assert!(transaction.add_packet(earlier));

    assert_eq!(
        transaction.first_message_timestamp(DhcpMessageType::Discover),
        Some(1000)
    );
}

#[test]
fn last_message_timestamp_correct() {
    let mut packet = sample_packet(DhcpMessageType::Discover);
    packet.timestamp_ms = 3000;

    let mut transaction = DhcpTransaction::new(packet);

    let mut earlier = sample_packet(DhcpMessageType::Discover);
    earlier.timestamp_ms = 1000;

    assert!(transaction.add_packet(earlier));

    assert_eq!(
        transaction.last_message_timestamp(DhcpMessageType::Discover),
        Some(3000)
    );
}

#[test]
fn message_timestamp_missing() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(
        transaction.first_message_timestamp(DhcpMessageType::Ack),
        None
    );

    assert_eq!(
        transaction.last_message_timestamp(DhcpMessageType::Ack),
        None
    );
}

#[test]
fn message_timestamp_filters_types() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.timestamp_ms = 5000;

    assert!(transaction.add_packet(offer));

    assert_eq!(
        transaction.first_message_timestamp(DhcpMessageType::Discover),
        Some(1000)
    );

    assert_eq!(
        transaction.last_message_timestamp(DhcpMessageType::Discover),
        Some(1000)
    );
}
#[test]
fn latency_discover_offer() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.timestamp_ms = 1250;
    assert!(transaction.add_packet(offer));

    assert_eq!(transaction.discover_offer_latency_ms(), Some(250));
}

#[test]
fn latency_request_ack() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.timestamp_ms = 1400;
    assert!(transaction.add_packet(ack));

    assert_eq!(transaction.request_ack_latency_ms(), Some(400));
}

#[test]
fn latency_request_nak() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    let mut nak = sample_packet(DhcpMessageType::Nak);
    nak.timestamp_ms = 1300;
    assert!(transaction.add_packet(nak));

    assert_eq!(transaction.request_nak_latency_ms(), Some(300));
}

#[test]
fn latency_missing_response() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(transaction.discover_offer_latency_ms(), None);
}

#[test]
fn latency_missing_request() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    assert_eq!(transaction.discover_offer_latency_ms(), None);
}

#[test]
fn latency_response_before_request() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.timestamp_ms = 500;
    assert!(transaction.add_packet(offer));

    assert_eq!(transaction.discover_offer_latency_ms(), None);
}

#[test]
fn latency_earliest_valid_response() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for timestamp in [500, 3000, 1500, 2000] {
        let mut offer = sample_packet(DhcpMessageType::Offer);
        offer.timestamp_ms = timestamp;
        assert!(transaction.add_packet(offer));
    }

    assert_eq!(transaction.discover_offer_latency_ms(), Some(500));
}

#[test]
fn latency_equal_timestamps() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Offer)));

    assert_eq!(transaction.discover_offer_latency_ms(), Some(0));
}
#[test]
fn message_intervals_missing() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(
        transaction
            .message_intervals_ms(DhcpMessageType::Offer)
            .is_empty()
    );
}

#[test]
fn message_intervals_single() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(
        transaction
            .message_intervals_ms(DhcpMessageType::Discover)
            .is_empty()
    );
}

#[test]
fn message_intervals_out_of_order() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for timestamp in [6000, 2000, 4000] {
        let mut packet = sample_packet(DhcpMessageType::Discover);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert_eq!(
        transaction.message_intervals_ms(DhcpMessageType::Discover),
        vec![1000, 2000, 2000]
    );
}

#[test]
fn message_intervals_duplicate_timestamps() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Discover)));

    assert_eq!(
        transaction.message_intervals_ms(DhcpMessageType::Discover),
        vec![0]
    );
}

#[test]
fn average_message_interval_missing() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(
        transaction.average_message_interval_ms(DhcpMessageType::Discover),
        None
    );
}

#[test]
fn average_message_interval_fractional() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for timestamp in [2000, 3001] {
        let mut packet = sample_packet(DhcpMessageType::Discover);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert_eq!(
        transaction.average_message_interval_ms(DhcpMessageType::Discover),
        Some(1000.5)
    );
}
#[test]
fn dora_missing_none() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for message in [
        DhcpMessageType::Offer,
        DhcpMessageType::Request,
        DhcpMessageType::Ack,
    ] {
        assert!(transaction.add_packet(sample_packet(message)));
    }

    assert!(transaction.missing_dora_messages().is_empty());
}

#[test]
fn dora_missing_multiple() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert_eq!(
        transaction.missing_dora_messages(),
        vec![
            DhcpMessageType::Offer,
            DhcpMessageType::Request,
            DhcpMessageType::Ack,
        ]
    );
}

#[test]
fn dora_missing_renewal_exchange() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert_eq!(
        transaction.missing_dora_messages(),
        vec![DhcpMessageType::Discover, DhcpMessageType::Offer]
    );
}

#[test]
fn dora_ordered_complete() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for (message, timestamp) in [
        (DhcpMessageType::Offer, 2000),
        (DhcpMessageType::Request, 3000),
        (DhcpMessageType::Ack, 4000),
    ] {
        let mut packet = sample_packet(message);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert!(transaction.has_ordered_dora_sequence());
}

#[test]
fn dora_ordered_with_repetitions() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for (message, timestamp) in [
        (DhcpMessageType::Discover, 1500),
        (DhcpMessageType::Offer, 2000),
        (DhcpMessageType::Offer, 2500),
        (DhcpMessageType::Request, 3000),
        (DhcpMessageType::Ack, 4000),
    ] {
        let mut packet = sample_packet(message);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert!(transaction.has_ordered_dora_sequence());
}

#[test]
fn dora_incorrect_order() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for (message, timestamp) in [
        (DhcpMessageType::Offer, 2000),
        (DhcpMessageType::Ack, 3000),
        (DhcpMessageType::Request, 4000),
    ] {
        let mut packet = sample_packet(message);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert!(!transaction.has_ordered_dora_sequence());
    assert!(transaction.missing_dora_messages().is_empty());
}

#[test]
fn dora_incomplete_sequence() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Offer)));

    assert!(!transaction.has_ordered_dora_sequence());
}

#[test]
fn dora_out_of_order_ingestion() {
    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.timestamp_ms = 4000;

    let mut transaction = DhcpTransaction::new(ack);

    for (message, timestamp) in [
        (DhcpMessageType::Request, 3000),
        (DhcpMessageType::Discover, 1000),
        (DhcpMessageType::Offer, 2000),
    ] {
        let mut packet = sample_packet(message);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    assert!(transaction.has_ordered_dora_sequence());
}
#[test]
fn observed_server_ids_unique() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert_eq!(
        transaction.observed_server_ids(),
        vec![Ipv4Addr::new(10, 99, 0, 1)]
    );
}

#[test]
fn observed_server_ids_multiple() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut packet = sample_packet(DhcpMessageType::Offer);
    packet.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));

    assert!(transaction.add_packet(packet));

    assert_eq!(
        transaction.observed_server_ids(),
        vec![Ipv4Addr::new(10, 99, 0, 1), Ipv4Addr::new(10, 99, 0, 2),]
    );
}

#[test]
fn observed_server_ids_missing() {
    let mut packet = sample_packet(DhcpMessageType::Discover);
    packet.server_id = None;

    let transaction = DhcpTransaction::new(packet);

    assert!(transaction.observed_server_ids().is_empty());
    assert!(transaction.responding_server_ids().is_empty());
}

#[test]
fn responding_servers_exclude_client_references() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut request = sample_packet(DhcpMessageType::Request);
    request.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));

    assert!(transaction.add_packet(request));

    assert_eq!(transaction.observed_server_ids().len(), 2);

    assert_eq!(
        transaction.responding_server_ids(),
        vec![Ipv4Addr::new(10, 99, 0, 1)]
    );
}

#[test]
fn responding_servers_include_all_response_types() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));

    let mut nak = sample_packet(DhcpMessageType::Nak);
    nak.server_id = Some(Ipv4Addr::new(10, 99, 0, 3));

    assert!(transaction.add_packet(ack));
    assert!(transaction.add_packet(nak));

    assert_eq!(
        transaction.responding_server_ids(),
        vec![
            Ipv4Addr::new(10, 99, 0, 1),
            Ipv4Addr::new(10, 99, 0, 2),
            Ipv4Addr::new(10, 99, 0, 3),
        ]
    );
}
#[test]
fn offered_ips_unique_and_sorted() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    for octet in [43, 42, 41, 43] {
        let mut packet = sample_packet(DhcpMessageType::Offer);
        packet.yiaddr = Ipv4Addr::new(10, 99, 0, octet);
        assert!(transaction.add_packet(packet));
    }

    assert_eq!(
        transaction.offered_ip_addresses(),
        vec![
            Ipv4Addr::new(10, 99, 0, 41),
            Ipv4Addr::new(10, 99, 0, 42),
            Ipv4Addr::new(10, 99, 0, 43),
        ]
    );
}

#[test]
fn offered_ips_exclude_unspecified() {
    let mut packet = sample_packet(DhcpMessageType::Offer);
    packet.yiaddr = Ipv4Addr::UNSPECIFIED;

    let transaction = DhcpTransaction::new(packet);

    assert!(transaction.offered_ip_addresses().is_empty());
}

#[test]
fn offered_ips_exclude_other_messages() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(transaction.offered_ip_addresses().is_empty());
}

#[test]
fn acknowledged_ips_unique() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert_eq!(
        transaction.acknowledged_ip_addresses(),
        vec![Ipv4Addr::new(10, 99, 0, 41)]
    );
}

#[test]
fn acknowledged_ips_filtering() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::UNSPECIFIED;
    assert!(transaction.add_packet(ack));

    assert!(transaction.acknowledged_ip_addresses().is_empty());
}

#[test]
fn requested_ips_unique_and_sorted() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    for octet in [43, 41, 42, 41] {
        let mut packet = sample_packet(DhcpMessageType::Request);
        packet.requested_ip = Some(Ipv4Addr::new(10, 99, 0, octet));
        assert!(transaction.add_packet(packet));
    }

    assert_eq!(
        transaction.requested_ip_addresses(),
        vec![
            Ipv4Addr::new(10, 99, 0, 41),
            Ipv4Addr::new(10, 99, 0, 42),
            Ipv4Addr::new(10, 99, 0, 43),
        ]
    );
}

#[test]
fn requested_ips_filtering() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Request));

    let mut request = sample_packet(DhcpMessageType::Request);
    request.requested_ip = Some(Ipv4Addr::UNSPECIFIED);
    assert!(transaction.add_packet(request));

    let mut discover = sample_packet(DhcpMessageType::Discover);
    discover.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 42));
    assert!(transaction.add_packet(discover));

    assert!(transaction.requested_ip_addresses().is_empty());
}

#[test]
fn client_ips_unique_and_sorted() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for octet in [43, 41, 42, 41] {
        let mut packet = sample_packet(DhcpMessageType::Request);
        packet.ciaddr = Ipv4Addr::new(10, 99, 0, octet);
        assert!(transaction.add_packet(packet));
    }

    assert_eq!(
        transaction.client_ip_addresses(),
        vec![
            Ipv4Addr::new(10, 99, 0, 41),
            Ipv4Addr::new(10, 99, 0, 42),
            Ipv4Addr::new(10, 99, 0, 43),
        ]
    );
}
#[test]
fn multiple_acknowledged_ips_detected() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    assert!(transaction.add_packet(ack));

    assert!(transaction.has_multiple_acknowledged_ips());
}

#[test]
fn duplicate_acknowledged_ips_not_flagged() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert!(!transaction.has_multiple_acknowledged_ips());
}

#[test]
fn multiple_responding_servers_detected() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));
    assert!(transaction.add_packet(offer));

    assert!(transaction.has_multiple_responding_servers());
}

#[test]
fn single_responding_server_not_flagged() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert!(!transaction.has_multiple_responding_servers());
}

#[test]
fn requested_acknowledged_ip_match() {
    let mut request = sample_packet(DhcpMessageType::Request);
    request.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));

    let mut transaction = DhcpTransaction::new(request);
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert!(!transaction.has_requested_acknowledged_ip_mismatch());
}

#[test]
fn requested_acknowledged_ip_mismatch() {
    let mut request = sample_packet(DhcpMessageType::Request);
    request.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 42));

    let mut transaction = DhcpTransaction::new(request);
    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert!(transaction.has_requested_acknowledged_ip_mismatch());
}

#[test]
fn requested_acknowledged_missing_observations() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(!transaction.has_requested_acknowledged_ip_mismatch());
}

#[test]
fn offered_acknowledged_ip_match() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Ack)));

    assert!(!transaction.has_offered_acknowledged_ip_mismatch());
}

#[test]
fn offered_acknowledged_ip_mismatch() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    assert!(transaction.add_packet(ack));

    assert!(transaction.has_offered_acknowledged_ip_mismatch());
}

#[test]
fn offered_acknowledged_missing_observations() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(!transaction.has_offered_acknowledged_ip_mismatch());
}
#[test]
fn transaction_findings_empty() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    assert!(transaction.findings().is_empty());
}

#[test]
fn transaction_findings_multiple_servers() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));
    assert!(transaction.add_packet(offer));

    assert_eq!(
        transaction.findings(),
        vec![TransactionFinding::MultipleRespondingServers]
    );
}

#[test]
fn transaction_findings_conflicting_responses() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    assert!(transaction.add_packet(sample_packet(DhcpMessageType::Nak)));

    assert!(
        transaction
            .findings()
            .contains(&TransactionFinding::ConflictingResponses)
    );
}

#[test]
fn transaction_findings_multiple_anomalies() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Offer));

    let mut request = sample_packet(DhcpMessageType::Request);
    request.requested_ip = Some(Ipv4Addr::new(10, 99, 0, 41));
    assert!(transaction.add_packet(request));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    assert!(transaction.add_packet(ack));

    let findings = transaction.findings();

    assert_eq!(findings.len(), 2);

    assert!(findings.contains(&TransactionFinding::RequestedAcknowledgedIpMismatch));

    assert!(findings.contains(&TransactionFinding::OfferedAcknowledgedIpMismatch));
}

#[test]
fn transaction_finding_severities() {
    use FindingSeverity::*;
    use TransactionFinding::*;

    assert_eq!(MultipleRespondingServers.severity(), Info);
    assert_eq!(MultipleAcknowledgedIps.severity(), Critical);
    assert_eq!(RequestedAcknowledgedIpMismatch.severity(), Warning);
    assert_eq!(OfferedAcknowledgedIpMismatch.severity(), Warning);
    assert_eq!(ConflictingResponses.severity(), Critical);
}
#[test]
fn transaction_report_basic() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let report = transaction.report();

    assert_eq!(report.key, transaction.key);
    assert_eq!(report.packet_count, 1);
    assert_eq!(report.duration_ms, 0);
    assert_eq!(report.outcome, TransactionOutcome::Pending);
    assert!(!report.ordered_dora_sequence);
    assert!(report.findings.is_empty());
    assert_eq!(report.discover_offer_latency_ms, None);
}

#[test]
fn transaction_report_complete_dora() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    for (message, timestamp) in [
        (DhcpMessageType::Offer, 1200),
        (DhcpMessageType::Request, 1300),
        (DhcpMessageType::Ack, 1500),
    ] {
        let mut packet = sample_packet(message);
        packet.timestamp_ms = timestamp;
        assert!(transaction.add_packet(packet));
    }

    let report = transaction.report();

    assert_eq!(report.packet_count, 4);
    assert_eq!(report.duration_ms, 500);
    assert_eq!(report.outcome, TransactionOutcome::Acknowledged);
    assert!(report.ordered_dora_sequence);
    assert!(report.missing_dora_messages.is_empty());
    assert_eq!(report.discover_offer_latency_ms, Some(200));
    assert_eq!(report.request_ack_latency_ms, Some(200));
    assert_eq!(report.request_nak_latency_ms, None);
    assert!(report.findings.is_empty());
}

#[test]
fn transaction_report_with_findings() {
    let mut transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Ack));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    assert!(transaction.add_packet(ack));

    let report = transaction.report();

    assert_eq!(report.acknowledged_ips.len(), 2);

    assert!(
        report
            .findings
            .contains(&TransactionFinding::MultipleAcknowledgedIps)
    );

    assert_eq!(report.responding_servers, vec![Ipv4Addr::new(10, 99, 0, 1)]);
}
#[test]
fn tracker_reports_empty() {
    let tracker = TransactionTracker::new();

    assert!(tracker.reports().is_empty());
}

#[test]
fn tracker_reports_multiple_transactions() {
    let mut tracker = TransactionTracker::new();

    for xid in [300, 100, 200] {
        let mut packet = sample_packet(DhcpMessageType::Discover);
        packet.xid = xid;
        tracker.ingest_packet(packet);
    }

    let reports = tracker.reports();

    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0].key.xid, 100);
    assert_eq!(reports[1].key.xid, 200);
    assert_eq!(reports[2].key.xid, 300);
}

#[test]
fn tracker_reports_sorted_by_mac() {
    let mut tracker = TransactionTracker::new();

    for octet in [3, 1, 2] {
        let mut packet = sample_packet(DhcpMessageType::Discover);
        packet.client_mac = [0, 0, 0, 0, 0, octet];
        tracker.ingest_packet(packet);
    }

    let reports = tracker.reports();

    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0].key.client_mac[5], 1);
    assert_eq!(reports[1].key.client_mac[5], 2);
    assert_eq!(reports[2].key.client_mac[5], 3);
}

#[test]
fn tracker_count_by_outcome() {
    let mut tracker = TransactionTracker::new();

    for (xid, message) in [
        (100, DhcpMessageType::Discover),
        (200, DhcpMessageType::Ack),
        (300, DhcpMessageType::Ack),
        (400, DhcpMessageType::Nak),
    ] {
        let mut packet = sample_packet(message);
        packet.xid = xid;
        tracker.ingest_packet(packet);
    }

    assert_eq!(tracker.count_by_outcome(TransactionOutcome::Pending), 1);
    assert_eq!(
        tracker.count_by_outcome(TransactionOutcome::Acknowledged),
        2
    );
    assert_eq!(tracker.count_by_outcome(TransactionOutcome::Rejected), 1);
    assert_eq!(tracker.count_by_outcome(TransactionOutcome::Conflicting), 0);
}

#[test]
fn tracker_count_by_outcome_empty() {
    let tracker = TransactionTracker::new();

    assert_eq!(tracker.count_by_outcome(TransactionOutcome::Pending), 0);
}
#[test]
fn tracker_findings_empty() {
    let tracker = TransactionTracker::new();

    assert_eq!(tracker.transactions_with_findings_count(), 0);
    assert_eq!(
        tracker.count_findings_by_severity(FindingSeverity::Critical),
        0
    );
    assert_eq!(
        tracker.count_by_finding(TransactionFinding::ConflictingResponses),
        0
    );
}

#[test]
fn tracker_transactions_with_findings() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Ack));
    tracker.ingest_packet(sample_packet(DhcpMessageType::Nak));

    let mut discover = sample_packet(DhcpMessageType::Discover);
    discover.xid = 99999;
    tracker.ingest_packet(discover);

    assert_eq!(tracker.transaction_count(), 2);
    assert_eq!(tracker.transactions_with_findings_count(), 1);
}

#[test]
fn tracker_findings_by_severity() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Ack));
    tracker.ingest_packet(sample_packet(DhcpMessageType::Nak));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    tracker.ingest_packet(ack);

    assert_eq!(
        tracker.count_findings_by_severity(FindingSeverity::Critical),
        2
    );
    assert_eq!(
        tracker.count_findings_by_severity(FindingSeverity::Warning),
        0
    );
    assert_eq!(tracker.count_findings_by_severity(FindingSeverity::Info), 0);
    assert_eq!(tracker.transactions_with_findings_count(), 1);
}

#[test]
fn tracker_count_by_finding_multiple_transactions() {
    let mut tracker = TransactionTracker::new();

    for xid in [100, 200, 300] {
        let mut ack = sample_packet(DhcpMessageType::Ack);
        ack.xid = xid;
        tracker.ingest_packet(ack);

        let mut nak = sample_packet(DhcpMessageType::Nak);
        nak.xid = xid;
        tracker.ingest_packet(nak);
    }

    assert_eq!(
        tracker.count_by_finding(TransactionFinding::ConflictingResponses),
        3
    );

    assert_eq!(tracker.transactions_with_findings_count(), 3);
}

#[test]
fn tracker_count_informational_findings() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Offer));

    let mut offer = sample_packet(DhcpMessageType::Offer);
    offer.server_id = Some(Ipv4Addr::new(10, 99, 0, 2));
    tracker.ingest_packet(offer);

    assert_eq!(tracker.count_findings_by_severity(FindingSeverity::Info), 1);
    assert_eq!(
        tracker.count_findings_by_severity(FindingSeverity::Critical),
        0
    );
    assert_eq!(
        tracker.count_by_finding(TransactionFinding::MultipleRespondingServers),
        1
    );
}
#[test]
fn tracker_statistics_empty() {
    let tracker = TransactionTracker::new();
    let stats = tracker.statistics();

    assert_eq!(stats.total_transactions, 0);
    assert_eq!(stats.total_packets, 0);
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.acknowledged, 0);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.released, 0);
    assert_eq!(stats.declined, 0);
    assert_eq!(stats.conflicting, 0);
    assert_eq!(stats.unknown, 0);
    assert_eq!(stats.transactions_with_findings, 0);
    assert_eq!(stats.informational_findings, 0);
    assert_eq!(stats.warning_findings, 0);
    assert_eq!(stats.critical_findings, 0);
}

#[test]
fn tracker_statistics_multiple_transactions() {
    let mut tracker = TransactionTracker::new();

    for (xid, message) in [
        (100, DhcpMessageType::Discover),
        (200, DhcpMessageType::Ack),
        (300, DhcpMessageType::Nak),
    ] {
        let mut packet = sample_packet(message);
        packet.xid = xid;
        tracker.ingest_packet(packet);
    }

    let stats = tracker.statistics();

    assert_eq!(stats.total_transactions, 3);
    assert_eq!(stats.total_packets, 3);
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.acknowledged, 1);
    assert_eq!(stats.rejected, 1);
    assert_eq!(stats.transactions_with_findings, 0);
}

#[test]
fn tracker_statistics_with_findings() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Ack));
    tracker.ingest_packet(sample_packet(DhcpMessageType::Nak));

    let mut ack = sample_packet(DhcpMessageType::Ack);
    ack.yiaddr = Ipv4Addr::new(10, 99, 0, 42);
    tracker.ingest_packet(ack);

    let stats = tracker.statistics();

    assert_eq!(stats.total_transactions, 1);
    assert_eq!(stats.total_packets, 3);
    assert_eq!(stats.conflicting, 1);
    assert_eq!(stats.transactions_with_findings, 1);
    assert_eq!(stats.critical_findings, 2);
    assert_eq!(stats.warning_findings, 0);
    assert_eq!(stats.informational_findings, 0);
}
#[test]
fn dhcp_packet_json_roundtrip() {
    let packet = sample_packet(DhcpMessageType::Ack);

    let json = serde_json::to_string(&packet).unwrap();
    let decoded: DhcpPacket = serde_json::from_str(&json).unwrap();

    assert_eq!(packet, decoded);
}

#[test]
fn transaction_report_json_roundtrip() {
    let transaction = DhcpTransaction::new(sample_packet(DhcpMessageType::Discover));

    let report = transaction.report();

    let json = serde_json::to_string(&report).unwrap();
    let decoded: TransactionReport = serde_json::from_str(&json).unwrap();

    assert_eq!(report, decoded);
}

#[test]
fn tracker_statistics_json_roundtrip() {
    let mut tracker = TransactionTracker::new();

    tracker.ingest_packet(sample_packet(DhcpMessageType::Ack));

    let stats = tracker.statistics();

    let json = serde_json::to_string(&stats).unwrap();
    let decoded: TrackerStatistics = serde_json::from_str(&json).unwrap();

    assert_eq!(stats, decoded);
}

#[test]
fn dhcp_unknown_message_json_roundtrip() {
    let message = DhcpMessageType::Unknown(255);

    let json = serde_json::to_string(&message).unwrap();
    let decoded: DhcpMessageType = serde_json::from_str(&json).unwrap();

    assert_eq!(message, decoded);
}
