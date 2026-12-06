import pytest
from types import SimpleNamespace
from decimal import Decimal
from scapy.all import BOOTP, DHCP, IP, UDP

from python.integration.packet_normalizer import (
    normalize_client_mac,
    normalize_message_type,
    normalize_ipv4,
    normalize_optional_ipv4,
    normalize_u32,
    normalize_optional_u32,
    normalize_timestamp,
    normalize_packet,
    normalize_packets,
    extract_dhcp_options,
)

@pytest.mark.parametrize("value, expected", [
    (1, "Discover"),
    (2, "Offer"),
    (3, "Request"),
    (4, "Decline"),
    (5, "Ack"),
    (6, "Nak"),
    (7, "Release"),
    (8, "Inform"),
    (0, {"Unknown": 0}),
    (255, {"Unknown": 255}),
])
def test_normalize_message_type(value, expected):
    assert normalize_message_type(value) == expected


@pytest.mark.parametrize("value", [
    -1, 256, True, False, None, "1", 1.5
])
def test_invalid_message_type(value):
    with pytest.raises(ValueError):
        normalize_message_type(value)


@pytest.mark.parametrize("value", [
    "10.99.0.41",
    "0.0.0.0",
    "255.255.255.255",
    "127.0.0.1",
])
def test_normalize_ipv4(value):
    assert normalize_ipv4(value) == value


@pytest.mark.parametrize("value", [
    None, 123, "::1", "256.0.0.1", "", "invalid"
])
def test_invalid_ipv4(value):
    with pytest.raises(ValueError):
        normalize_ipv4(value)


@pytest.mark.parametrize("value", [
    0, 1, 120, 0xFFFFFFFF
])
def test_normalize_u32(value):
    assert normalize_u32(value) == value


@pytest.mark.parametrize("value", [
    -1, 0x100000000, True, False, None, "120", 1.5
])
def test_invalid_u32(value):
    with pytest.raises(ValueError):
        normalize_u32(value)


def test_optional_ipv4_none():
    assert normalize_optional_ipv4(None) is None


def test_optional_ipv4_valid():
    assert normalize_optional_ipv4("10.99.0.1") == "10.99.0.1"


def test_optional_u32_none():
    assert normalize_optional_u32(None) is None


def test_optional_u32_valid():
    assert normalize_optional_u32(120) == 120

@pytest.mark.parametrize("value, expected", [
    (0, 0),
    (1, 1000),
    (1.25, 1250),
    (1000.5, 1000500),
    (Decimal("1.234567"), 1234),
    (Decimal("1765000000.123456"), 1765000000123),
    (Decimal("18446744073709551.615"), 0xFFFFFFFFFFFFFFFF),
])
def test_normalize_timestamp(value, expected):
    packet = SimpleNamespace(time=value)
    assert normalize_timestamp(packet) == expected


@pytest.mark.parametrize("value", [
    -1,
    -0.001,
    float("inf"),
    float("-inf"),
    float("nan"),
    None,
    True,
    "invalid",
    Decimal("18446744073709551.616"),
])
def test_invalid_timestamp(value):
    packet = SimpleNamespace(time=value)

    with pytest.raises(ValueError):
        normalize_timestamp(packet)


def test_missing_timestamp():
    with pytest.raises(ValueError):
        normalize_timestamp(SimpleNamespace())

def test_normalize_client_mac():
    packet = BOOTP(
        htype=1,
        hlen=6,
        chaddr=bytes.fromhex("020000000001")
    )

    assert normalize_client_mac(packet) == [2, 0, 0, 0, 0, 1]


def test_normalize_padded_client_mac():
    packet = BOOTP(
        htype=1,
        hlen=6,
        chaddr=bytes.fromhex("020000000001") + bytes(10)
    )

    assert normalize_client_mac(packet) == [2, 0, 0, 0, 0, 1]


@pytest.mark.parametrize("htype, hlen", [
    (2, 6),
    (1, 4),
    (1, 8),
    (1, 0),
])
def test_unsupported_hardware_address(htype, hlen):
    packet = BOOTP(
        htype=htype,
        hlen=hlen,
        chaddr=bytes(16)
    )

    with pytest.raises(ValueError):
        normalize_client_mac(packet)


def test_missing_bootp_layer():
    with pytest.raises(ValueError):
        normalize_client_mac(IP())


def test_extract_dhcp_options():
    packet = DHCP(options=[
        ("message-type", 5),
        ("server_id", "10.99.0.1"),
        ("lease_time", 120),
        "pad",
        "end",
    ])

    assert extract_dhcp_options(packet) == {
        "message-type": 5,
        "server_id": "10.99.0.1",
        "lease_time": 120,
    }


def test_identical_duplicate_options():
    packet = DHCP(options=[
        ("lease_time", 120),
        ("lease_time", 120),
        "end",
    ])

    assert extract_dhcp_options(packet) == {"lease_time": 120}


def test_conflicting_duplicate_options():
    packet = DHCP(options=[
        ("lease_time", 120),
        ("lease_time", 240),
        "end",
    ])

    with pytest.raises(ValueError):
        extract_dhcp_options(packet)


def test_missing_dhcp_layer():
    with pytest.raises(ValueError):
        extract_dhcp_options(BOOTP())


def test_empty_dhcp_options():
    packet = DHCP(options=["pad", "end"])

    assert extract_dhcp_options(packet) == {}

def sample_dhcp_packet(message_type=5):
    packet = (
        IP(src="10.99.0.1", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(
            op=2,
            htype=1,
            hlen=6,
            xid=12345,
            chaddr=bytes.fromhex("020000000001"),
            yiaddr="10.99.0.41",
        )
        / DHCP(options=[
            ("message-type", message_type),
            ("server_id", "10.99.0.1"),
            ("lease_time", 120),
            ("renewal_time", 60),
            ("rebinding_time", 105),
            "end",
        ])
    )

    packet.time = Decimal("1000.250")
    return packet


def test_normalize_complete_packet():
    assert normalize_packet(sample_dhcp_packet()) == {
        "timestamp_ms": 1000250,
        "xid": 12345,
        "message_type": "Ack",
        "client_mac": [2, 0, 0, 0, 0, 1],
        "ciaddr": "0.0.0.0",
        "yiaddr": "10.99.0.41",
        "server_id": "10.99.0.1",
        "lease_time": 120,
        "source_ip": "10.99.0.1",
        "destination_ip": "255.255.255.255",
        "requested_ip": None,
        "renewal_time": 60,
        "rebinding_time": 105,
    }


def test_normalize_packet_missing_layers():
    with pytest.raises(ValueError):
        normalize_packet(IP())


def test_normalize_unknown_message():
    result = normalize_packet(sample_dhcp_packet(255))

    assert result["message_type"] == {"Unknown": 255}


def test_normalize_empty_batch():
    assert normalize_packets([]) == {
        "packets": [],
        "errors": [],
        "total_packets": 0,
        "normalized_count": 0,
        "rejected_count": 0,
    }


def test_normalize_valid_batch():
    result = normalize_packets([
        sample_dhcp_packet(2),
        sample_dhcp_packet(5),
    ])

    assert result["total_packets"] == 2
    assert result["normalized_count"] == 2
    assert result["rejected_count"] == 0
    assert result["errors"] == []


def test_normalize_mixed_batch():
    result = normalize_packets([
        sample_dhcp_packet(),
        IP(),
        sample_dhcp_packet(),
    ])

    assert result["total_packets"] == 3
    assert result["normalized_count"] == 2
    assert result["rejected_count"] == 1
    assert result["errors"][0]["packet_index"] == 1