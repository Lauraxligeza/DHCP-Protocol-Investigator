import pytest
from decimal import Decimal
from scapy.all import IP, UDP, BOOTP, DHCP
from python.integration.rust_bridge import analyze_capture

from python.integration.rust_bridge import (
    validate_rust_binary,
    validate_response,
    analyze_packets,
)


def test_rust_binary_exists():
    binary = validate_rust_binary()
    assert binary.is_file()


def test_valid_response():
    response = {
        "statistics": {},
        "transactions": [],
    }

    assert validate_response(response) == response


@pytest.mark.parametrize("response", [
    None,
    [],
    "invalid",
    {},
    {"statistics": {}},
    {"transactions": []},
    {"statistics": [], "transactions": []},
    {"statistics": {}, "transactions": {}},
])
def test_invalid_response(response):
    with pytest.raises(RuntimeError):
        validate_response(response)


def test_analyze_empty_packets():
    result = analyze_packets([])

    assert result["statistics"]["total_packets"] == 0
    assert result["statistics"]["total_transactions"] == 0
    assert result["transactions"] == []


def test_analyze_invalid_packets():
    with pytest.raises(RuntimeError):
        analyze_packets([{"invalid": True}])

def test_analyze_complete_dora():
    packets = []

    for message, timestamp in [
        ("Discover", 1000),
        ("Offer", 1200),
        ("Request", 1300),
        ("Ack", 1500),
    ]:
        packets.append({
            "timestamp_ms": timestamp,
            "xid": 12345,
            "message_type": message,
            "client_mac": [2, 0, 0, 0, 0, 1],
            "ciaddr": "0.0.0.0",
            "yiaddr": "10.99.0.41" if message in ("Offer", "Ack") else "0.0.0.0",
            "server_id": "10.99.0.1" if message != "Discover" else None,
            "lease_time": 120 if message in ("Offer", "Ack") else None,
            "source_ip": "10.99.0.1" if message in ("Offer", "Ack") else "0.0.0.0",
            "destination_ip": "255.255.255.255",
            "requested_ip": "10.99.0.41" if message == "Request" else None,
            "renewal_time": 60 if message in ("Offer", "Ack") else None,
            "rebinding_time": 105 if message in ("Offer", "Ack") else None,
        })

    result = analyze_packets(packets)

    stats = result["statistics"]
    report = result["transactions"][0]

    assert stats["total_packets"] == 4
    assert stats["total_transactions"] == 1
    assert stats["acknowledged"] == 1
    assert report["ordered_dora_sequence"] is True
    assert report["outcome"] == "Acknowledged"
    assert report["discover_offer_latency_ms"] == 200
    assert report["request_ack_latency_ms"] == 200
    assert report["acknowledged_ips"] == ["10.99.0.41"]
    assert report["findings"] == []

def test_analyze_scapy_capture():
    packet = (
        IP(src="10.99.0.1", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(
            op=2,
            xid=12345,
            htype=1,
            hlen=6,
            chaddr=bytes.fromhex("020000000001"),
            yiaddr="10.99.0.41",
        )
        / DHCP(options=[
            ("message-type", 5),
            ("server_id", "10.99.0.1"),
            ("lease_time", 120),
            "end",
        ])
    )

    packet.time = Decimal("1000.250")

    result = analyze_capture([packet])

    assert result["normalization"]["normalized_count"] == 1
    assert result["normalization"]["rejected_count"] == 0
    assert result["statistics"]["total_packets"] == 1
    assert result["statistics"]["acknowledged"] == 1
    assert result["transactions"][0]["acknowledged_ips"] == ["10.99.0.41"]