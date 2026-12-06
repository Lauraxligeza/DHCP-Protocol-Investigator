from unittest.mock import Mock

import pytest
from scapy.all import BOOTP, DHCP, Ether, IP, UDP

from python.laboratory import dhcp_client
from python.laboratory.dhcp_client import (
    build_discover,
    build_request,
    _is_matching_offer,
    classify_request_response,
)

MAC = "02:00:00:00:00:01"
XID = 0x12345678
REQUESTED_IP = "10.99.0.41"
SERVER_IP = "10.99.0.1"
MAC_BYTES = bytes.fromhex(MAC.replace(":", ""))


@pytest.fixture
def packet():
    return build_discover(MAC, XID)


@pytest.fixture
def request_packet():
    return build_request(MAC, XID, REQUESTED_IP, SERVER_IP)


@pytest.fixture
def offer_packet():
    return (
        Ether(src="02:00:00:00:00:fe", dst=MAC)
        / IP(src=SERVER_IP, dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(
            op=2,
            htype=1,
            hlen=6,
            xid=XID,
            yiaddr=REQUESTED_IP,
            chaddr=MAC_BYTES,
        )
        / DHCP(options=[
            ("message-type", 2),
            ("server_id", SERVER_IP),
            ("lease_time", 120),
            "end",
        ])
    )


@pytest.fixture
def ack_packet(offer_packet):
    packet = offer_packet.copy()
    packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        "end",
    ]
    return packet


@pytest.fixture
def nak_packet(offer_packet):
    packet = offer_packet.copy()
    packet[BOOTP].yiaddr = "0.0.0.0"
    packet[DHCP].options = [
        ("message-type", 6),
        ("server_id", SERVER_IP),
        "end",
    ]
    return packet


@pytest.fixture
def mock_capture(monkeypatch):
    def configure(packets):
        monkeypatch.setattr(
            dhcp_client,
            "_send_and_capture",
            lambda *args, **kwargs: packets,
        )
    return configure


def classify(packet):
    return classify_request_response(
        packet, XID, MAC_BYTES, SERVER_IP, REQUESTED_IP
    )


def test_packet_layers(packet):
    for layer in (Ether, IP, UDP, BOOTP, DHCP):
        assert packet.haslayer(layer)


def test_ethernet_addresses(packet):
    assert packet[Ether].src == MAC
    assert packet[Ether].dst == "ff:ff:ff:ff:ff:ff"


def test_ip_addresses(packet):
    assert packet[IP].src == "0.0.0.0"
    assert packet[IP].dst == "255.255.255.255"


def test_udp_ports(packet):
    assert packet[UDP].sport == 68
    assert packet[UDP].dport == 67


def test_transaction_id(packet):
    assert packet[BOOTP].xid == XID


def test_bootp_fields(packet):
    assert packet[BOOTP].op == 1
    assert packet[BOOTP].htype == 1
    assert packet[BOOTP].hlen == 6
    assert int(packet[BOOTP].flags) == 0x8000


def test_client_hardware_address(packet):
    assert packet[BOOTP].chaddr[:6] == MAC_BYTES


def test_dhcp_options(packet):
    assert ("message-type", "discover") in packet[DHCP].options
    assert packet[DHCP].options[-1] == "end"


@pytest.mark.parametrize("mac", [
    "",
    "invalid",
    "02:00:00:00:00",
    "02:00:00:00:00:gg",
    "02:00:00:00:00:01\n",
    None,
    123456,
])
def test_invalid_mac(mac):
    with pytest.raises(ValueError):
        build_discover(mac, XID)


@pytest.mark.parametrize("xid", [
    -1,
    0x100000000,
    1.5,
    "123",
    None,
    True,
    False,
])
def test_invalid_xid(xid):
    with pytest.raises(ValueError):
        build_discover(MAC, xid)


@pytest.mark.parametrize("xid", [0, 0xFFFFFFFF])
def test_xid_boundaries(xid):
    assert build_discover(MAC, xid)[BOOTP].xid == xid


def test_mac_normalization():
    packet = build_discover(MAC.upper(), XID)
    assert packet[Ether].src == MAC


def test_packet_serialization(packet):
    decoded = Ether(bytes(packet))

    assert decoded[Ether].src == MAC
    assert decoded[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert decoded[IP].src == "0.0.0.0"
    assert decoded[IP].dst == "255.255.255.255"
    assert decoded[UDP].sport == 68
    assert decoded[UDP].dport == 67
    assert decoded[BOOTP].xid == XID
    assert int(decoded[BOOTP].flags) == 0x8000
    assert decoded[BOOTP].chaddr == MAC_BYTES + bytes(10)
    assert ("message-type", 1) in decoded[DHCP].options


def test_request_layers(request_packet):
    for layer in (Ether, IP, UDP, BOOTP, DHCP):
        assert request_packet.haslayer(layer)


def test_request_message_type(request_packet):
    assert ("message-type", "request") in request_packet[DHCP].options


def test_requested_address(request_packet):
    assert ("requested_addr", REQUESTED_IP) in request_packet[DHCP].options


def test_server_identifier(request_packet):
    assert ("server_id", SERVER_IP) in request_packet[DHCP].options


def test_request_transaction_id(request_packet):
    assert request_packet[BOOTP].xid == XID


def test_request_ethernet(request_packet):
    assert request_packet[Ether].src == MAC
    assert request_packet[Ether].dst == "ff:ff:ff:ff:ff:ff"


def test_request_ip_addresses(request_packet):
    assert request_packet[IP].src == "0.0.0.0"
    assert request_packet[IP].dst == "255.255.255.255"


def test_request_udp_ports(request_packet):
    assert request_packet[UDP].sport == 68
    assert request_packet[UDP].dport == 67


def test_request_bootp_fields(request_packet):
    bootp = request_packet[BOOTP]

    assert bootp.op == 1
    assert bootp.htype == 1
    assert bootp.hlen == 6
    assert int(bootp.flags) == 0x8000
    assert bootp.ciaddr == "0.0.0.0"


def test_request_client_hardware_address(request_packet):
    assert request_packet[BOOTP].chaddr[:6] == MAC_BYTES


def test_request_end_option(request_packet):
    assert request_packet[DHCP].options[-1] == "end"


@pytest.mark.parametrize("address", [
    "",
    "invalid",
    "256.99.0.1",
    "0.0.0.0",
    "127.0.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    None,
    123,
])
def test_invalid_requested_ip(address):
    with pytest.raises(ValueError):
        build_request(MAC, XID, address, SERVER_IP)


@pytest.mark.parametrize("address", [
    "",
    "invalid",
    "256.99.0.1",
    "0.0.0.0",
    "127.0.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    None,
    123,
])
def test_invalid_server_ip(address):
    with pytest.raises(ValueError):
        build_request(MAC, XID, REQUESTED_IP, address)


@pytest.mark.parametrize("mac", [
    "",
    "invalid",
    None,
    "02:00:00:00:00:gg",
])
def test_request_invalid_mac(mac):
    with pytest.raises(ValueError):
        build_request(mac, XID, REQUESTED_IP, SERVER_IP)


@pytest.mark.parametrize("xid", [
    -1,
    0x100000000,
    True,
    None,
    "123",
])
def test_request_invalid_xid(xid):
    with pytest.raises(ValueError):
        build_request(MAC, xid, REQUESTED_IP, SERVER_IP)


@pytest.mark.parametrize("xid", [0, 0xFFFFFFFF])
def test_request_xid_boundaries(xid):
    packet = build_request(MAC, xid, REQUESTED_IP, SERVER_IP)
    assert packet[BOOTP].xid == xid


def test_request_serialization(request_packet):
    decoded = Ether(bytes(request_packet))

    assert decoded[BOOTP].xid == XID
    assert decoded[BOOTP].ciaddr == "0.0.0.0"
    assert ("message-type", 3) in decoded[DHCP].options
    assert ("requested_addr", REQUESTED_IP) in decoded[DHCP].options
    assert ("server_id", SERVER_IP) in decoded[DHCP].options


def test_discover_request_consistency():
    discover_packet = build_discover(MAC, XID)
    request_packet = build_request(
        MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert discover_packet[BOOTP].xid == request_packet[BOOTP].xid
    assert discover_packet[BOOTP].chaddr == request_packet[BOOTP].chaddr
    assert discover_packet[Ether].src == request_packet[Ether].src


def test_matching_offer(offer_packet):
    assert _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_wrong_xid(offer_packet):
    assert not _is_matching_offer(
        offer_packet, XID + 1, MAC_BYTES
    )


def test_offer_wrong_mac(offer_packet):
    assert not _is_matching_offer(
        offer_packet, XID, bytes.fromhex("001122334455")
    )


def test_offer_wrong_source_port(offer_packet):
    offer_packet[UDP].sport = 68
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_wrong_destination_port(offer_packet):
    offer_packet[UDP].dport = 67
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_wrong_message_type(offer_packet):
    offer_packet[DHCP].options = [
        ("message-type", 5),
        "end",
    ]

    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_wrong_bootp_operation(offer_packet):
    offer_packet[BOOTP].op = 1
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_invalid_hardware_type(offer_packet):
    offer_packet[BOOTP].htype = 2
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_invalid_hardware_length(offer_packet):
    offer_packet[BOOTP].hlen = 5
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_missing_dhcp_layer(offer_packet):
    offer_packet[BOOTP].remove_payload()
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_offer_serialization(offer_packet):
    decoded = Ether(bytes(offer_packet))
    assert _is_matching_offer(decoded, XID, MAC_BYTES)


def test_valid_ack(ack_packet):
    assert classify(ack_packet) == "ack"


def test_valid_nak(nak_packet):
    assert classify(nak_packet) == "nak"


def test_ack_unexpected_ip(ack_packet):
    ack_packet[BOOTP].yiaddr = "10.99.0.42"
    assert classify(ack_packet) is None


@pytest.mark.parametrize("address", [
    "0.0.0.0",
    "127.0.0.1",
    "224.0.0.1",
    "255.255.255.255",
])
def test_ack_invalid_assigned_ip(ack_packet, address):
    ack_packet[BOOTP].yiaddr = address
    assert classify(ack_packet) is None


def test_nak_without_assigned_ip(nak_packet):
    assert nak_packet[BOOTP].yiaddr == "0.0.0.0"
    assert classify(nak_packet) == "nak"


def test_ack_wrong_server(ack_packet):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", "10.99.0.2"),
        "end",
    ]
    assert classify(ack_packet) is None


def test_nak_wrong_server(nak_packet):
    nak_packet[DHCP].options = [
        ("message-type", 6),
        ("server_id", "10.99.0.2"),
        "end",
    ]
    assert classify(nak_packet) is None


def test_missing_server_identifier(ack_packet):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        "end",
    ]
    assert classify(ack_packet) is None


def test_missing_message_type(ack_packet):
    ack_packet[DHCP].options = [
        ("server_id", SERVER_IP),
        "end",
    ]
    assert classify(ack_packet) is None


def test_conflicting_message_types(ack_packet):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("message-type", 6),
        ("server_id", SERVER_IP),
        "end",
    ]
    assert classify(ack_packet) is None


def test_conflicting_server_identifiers(ack_packet):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("server_id", "10.99.0.2"),
        "end",
    ]
    assert classify(ack_packet) is None


def test_identical_duplicate_options(ack_packet):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("server_id", SERVER_IP),
        "end",
    ]
    assert classify(ack_packet) == "ack"


def test_ack_wrong_transaction_id(ack_packet):
    ack_packet[BOOTP].xid = XID + 1
    assert classify(ack_packet) is None


def test_ack_wrong_mac(ack_packet):
    ack_packet[BOOTP].chaddr = bytes.fromhex("001122334455")
    assert classify(ack_packet) is None


def test_ack_wrong_source_port(ack_packet):
    ack_packet[UDP].sport = 68
    assert classify(ack_packet) is None


def test_ack_wrong_destination_port(ack_packet):
    ack_packet[UDP].dport = 67
    assert classify(ack_packet) is None


def test_ack_wrong_bootp_operation(ack_packet):
    ack_packet[BOOTP].op = 1
    assert classify(ack_packet) is None


def test_ack_wrong_hardware_type(ack_packet):
    ack_packet[BOOTP].htype = 2
    assert classify(ack_packet) is None


def test_ack_wrong_hardware_length(ack_packet):
    ack_packet[BOOTP].hlen = 5
    assert classify(ack_packet) is None


def test_ack_missing_dhcp_layer(ack_packet):
    ack_packet[BOOTP].remove_payload()
    assert classify(ack_packet) is None


def test_unrelated_offer(offer_packet):
    assert classify(offer_packet) is None


def test_empty_response():
    assert classify(None) is None


@pytest.mark.parametrize("mac_bytes", [
    b"",
    b"\x00" * 5,
    b"\x00" * 7,
    None,
    "02:00:00:00:00:01",
])
def test_invalid_expected_mac(ack_packet, mac_bytes):
    with pytest.raises(ValueError):
        classify_request_response(
            ack_packet, XID, mac_bytes, SERVER_IP, REQUESTED_IP
        )


def test_ack_serialization(ack_packet):
    decoded = Ether(bytes(ack_packet))
    assert classify(decoded) == "ack"


def test_nak_serialization(nak_packet):
    decoded = Ether(bytes(nak_packet))
    assert classify(decoded) == "nak"


def test_offer_conflicting_message_types(offer_packet):
    offer_packet[DHCP].options = [
        ("message-type", 2),
        ("message-type", 5),
        ("server_id", SERVER_IP),
        "end",
    ]
    assert not _is_matching_offer(offer_packet, XID, MAC_BYTES)


def test_request_receives_ack(mock_capture, ack_packet):
    mock_capture([ack_packet])

    result = dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert result["status"] == "ack"
    assert result["ip"] == REQUESTED_IP
    assert result["packet"] is ack_packet


def test_request_receives_nak(mock_capture, nak_packet):
    mock_capture([nak_packet])

    result = dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert result["status"] == "nak"
    assert result["ip"] is None
    assert result["packet"] is nak_packet


def test_request_timeout(mock_capture):
    mock_capture([])

    result = dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert result["status"] == "timeout"
    assert result["ip"] is None
    assert result["packet"] is None


def test_request_unrelated_packets(mock_capture, offer_packet):
    mock_capture([offer_packet])

    result = dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert result["status"] == "timeout"


def test_request_ignores_invalid_response(mock_capture, ack_packet):
    invalid = ack_packet.copy()
    invalid[BOOTP].xid = XID + 1

    mock_capture([invalid, ack_packet])

    result = dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
    )

    assert result["status"] == "ack"
    assert result["packet"] is ack_packet


def test_request_capture_failure(monkeypatch):
    def failed_capture(*args, **kwargs):
        raise RuntimeError("Packet capture failed.")

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", failed_capture
    )

    with pytest.raises(RuntimeError, match="Packet capture failed"):
        dhcp_client.request(
            "eth0", MAC, XID, REQUESTED_IP, SERVER_IP
        )


def test_discover_capture_failure(monkeypatch):
    def failed_capture(*args, **kwargs):
        raise RuntimeError("Packet capture failed.")

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", failed_capture
    )

    with pytest.raises(RuntimeError, match="Packet capture failed"):
        dhcp_client.discover("eth0", MAC, XID)


def test_discover_receives_offer(mock_capture, offer_packet):
    mock_capture([offer_packet])

    result = dhcp_client.discover("eth0", MAC, XID)

    assert len(result) == 1
    assert result[0] is offer_packet


def test_discover_timeout(mock_capture):
    mock_capture([])

    assert dhcp_client.discover("eth0", MAC, XID) == []


def test_discover_filters_unrelated_packets(
    mock_capture, offer_packet, ack_packet
):
    mock_capture([ack_packet, offer_packet])

    result = dhcp_client.discover("eth0", MAC, XID)

    assert len(result) == 1
    assert result[0] is offer_packet


def test_discover_multiple_offers(mock_capture, offer_packet):
    second_offer = offer_packet.copy()
    second_offer[BOOTP].yiaddr = "10.99.0.42"

    mock_capture([offer_packet, second_offer])

    result = dhcp_client.discover("eth0", MAC, XID)

    assert len(result) == 2


def test_select_first_valid_offer(offer_packet):
    second_offer = offer_packet.copy()
    second_offer[BOOTP].yiaddr = "10.99.0.42"

    selected = dhcp_client._select_valid_offer(
        [offer_packet, second_offer]
    )

    assert selected[0] is offer_packet
    assert selected[1] == REQUESTED_IP
    assert selected[2] == SERVER_IP


def test_select_skips_invalid_offer(offer_packet):
    invalid = offer_packet.copy()
    invalid[DHCP].options = [
        ("message-type", 2),
        "end",
    ]

    selected = dhcp_client._select_valid_offer(
        [invalid, offer_packet]
    )

    assert selected[0] is offer_packet


def test_select_no_valid_offers(offer_packet):
    offer_packet[BOOTP].yiaddr = "0.0.0.0"

    assert dhcp_client._select_valid_offer(
        [offer_packet]
    ) is None


def test_select_empty_offers():
    assert dhcp_client._select_valid_offer([]) is None


def test_offer_missing_server_identifier(offer_packet):
    offer_packet[DHCP].options = [
        ("message-type", 2),
        "end",
    ]

    assert not dhcp_client._is_matching_offer(
        offer_packet, XID, MAC_BYTES
    )


def test_offer_invalid_address(offer_packet):
    offer_packet[BOOTP].yiaddr = "0.0.0.0"

    assert not dhcp_client._is_matching_offer(
        offer_packet, XID, MAC_BYTES
    )


def test_discover_transmission_arguments(monkeypatch):
    def capture(pkt, iface, expected_mac, timeout):
        assert iface == "eth0"
        assert expected_mac == MAC
        assert timeout == 5.0
        assert pkt[BOOTP].xid == XID
        assert ("message-type", "discover") in pkt[DHCP].options
        return []

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", capture
    )

    dhcp_client.discover("eth0", MAC, XID, 5.0)


def test_request_transmission_arguments(monkeypatch):
    def capture(pkt, iface, expected_mac, timeout):
        assert iface == "eth0"
        assert expected_mac == MAC
        assert timeout == 5.0
        assert pkt[BOOTP].xid == XID
        assert ("message-type", "request") in pkt[DHCP].options
        assert ("requested_addr", REQUESTED_IP) in pkt[DHCP].options
        assert ("server_id", SERVER_IP) in pkt[DHCP].options
        return []

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", capture
    )

    dhcp_client.request(
        "eth0", MAC, XID, REQUESTED_IP, SERVER_IP, 5.0
    )
@pytest.fixture
def lease_ack(ack_packet):
    packet = ack_packet.copy()
    packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        ("subnet_mask", "255.255.255.0"),
        "end",
    ]
    return packet


@pytest.fixture
def mock_lease_system(monkeypatch):
    commands = []
    verified = []

    def verify(iface, mac):
        verified.append((iface, mac))

    def run(args, **kwargs):
        commands.append(args)

    def ip_json(args):
        return [
            {
                "ifname": "eth0",
                "addr_info": [
                    {
                        "family": "inet",
                        "local": REQUESTED_IP,
                        "prefixlen": 24,
                        "valid_life_time": 115,
                        "preferred_life_time": 115,
                    }
                ],
            }
        ]

    monkeypatch.setattr(dhcp_client, "_verify_lab_target", verify)
    monkeypatch.setattr(dhcp_client.subprocess, "run", run)
    monkeypatch.setattr(dhcp_client, "_run_ip_json", ip_json)
    monkeypatch.setattr(dhcp_client.time, "monotonic", lambda: 1005.0)

    return {
        "commands": commands,
        "verified": verified,
    }


@pytest.fixture
def apply_test_lease(mock_lease_system, lease_ack):
    def apply(**overrides):
        arguments = {
            "iface": "eth0",
            "ack_packet": lease_ack,
            "expected_xid": XID,
            "expected_mac": MAC,
            "expected_server_ip": SERVER_IP,
            "expected_ip": REQUESTED_IP,
            "lease_started_at": 1000.0,
        }
        arguments.update(overrides)
        return dhcp_client.apply_lease(**arguments)

    return apply


def test_apply_valid_lease(apply_test_lease, mock_lease_system):
    apply_test_lease()

    assert mock_lease_system["commands"] == [
        [
            "ip", "addr", "add",
            f"{REQUESTED_IP}/24",
            "dev", "eth0",
            "valid_lft", "115",
            "preferred_lft", "115",
        ]
    ]


def test_apply_verifies_lab_target(
    apply_test_lease, mock_lease_system
):
    apply_test_lease()

    assert mock_lease_system["verified"] == [
        ("eth0", MAC)
    ]


@pytest.mark.parametrize("iface", [
    "wlan0",
    "lo",
    "eth1",
    "",
    None,
])
def test_apply_unauthorized_interface(apply_test_lease, iface):
    with pytest.raises(ValueError):
        apply_test_lease(iface=iface)


def test_apply_missing_packet(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(ack_packet=None)


def test_apply_rejects_offer(apply_test_lease, offer_packet):
    with pytest.raises(ValueError):
        apply_test_lease(ack_packet=offer_packet)


def test_apply_rejects_nak(apply_test_lease, nak_packet):
    with pytest.raises(ValueError):
        apply_test_lease(ack_packet=nak_packet)


def test_apply_wrong_transaction(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(expected_xid=XID + 1)


def test_apply_wrong_mac(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(
            expected_mac="00:11:22:33:44:55"
        )


def test_apply_wrong_server(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(expected_server_ip="10.99.0.2")


def test_apply_wrong_address(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(expected_ip="10.99.0.42")


@pytest.mark.parametrize("field,value", [
    ("op", 1),
    ("htype", 2),
    ("hlen", 5),
])
def test_apply_invalid_bootp(
    apply_test_lease, lease_ack, field, value
):
    setattr(lease_ack[BOOTP], field, value)

    with pytest.raises(ValueError):
        apply_test_lease()


def test_apply_missing_subnet_mask(
    apply_test_lease, lease_ack
):
    lease_ack[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        "end",
    ]

    with pytest.raises(ValueError):
        apply_test_lease()


@pytest.mark.parametrize("mask", [
    "255.0.255.0",
    "255.255.0.0",
    "255.255.255.128",
    "255.255.255.255",
    "invalid",
    None,
])
def test_apply_invalid_subnet(
    apply_test_lease, lease_ack, mask
):
    lease_ack[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        ("subnet_mask", mask),
        "end",
    ]

    with pytest.raises(ValueError):
        apply_test_lease()


@pytest.mark.parametrize("address", [
    "10.99.0.9",
    "10.99.0.51",
    "10.99.0.250",
    "10.99.0.0",
    "10.99.0.255",
    "192.168.1.100",
])
def test_apply_outside_lab_pool(
    apply_test_lease, lease_ack, address
):
    lease_ack[BOOTP].yiaddr = address

    with pytest.raises(ValueError):
        apply_test_lease(expected_ip=address)


def test_apply_missing_lease_duration(
    apply_test_lease, lease_ack
):
    lease_ack[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("subnet_mask", "255.255.255.0"),
        "end",
    ]

    with pytest.raises(ValueError):
        apply_test_lease()


@pytest.mark.parametrize("duration", [
    0,
    -1,
    121,
    3600,
    True,
    120.5,
    "120",
    None,
])
def test_apply_invalid_lease_duration(
    apply_test_lease, lease_ack, duration
):
    lease_ack[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", duration),
        ("subnet_mask", "255.255.255.0"),
        "end",
    ]

    with pytest.raises(ValueError):
        apply_test_lease()


def test_apply_expired_lease(
    apply_test_lease, mock_lease_system
):
    with pytest.raises(RuntimeError, match="expired"):
        apply_test_lease(lease_started_at=800.0)

    assert mock_lease_system["commands"] == []


def test_apply_lease_expiration_boundary(apply_test_lease):
    with pytest.raises(RuntimeError, match="expired"):
        apply_test_lease(lease_started_at=885.0)


@pytest.mark.parametrize("timestamp", [
    None,
    True,
    "1000",
    float("nan"),
    float("inf"),
    float("-inf"),
])
def test_apply_invalid_timestamp(apply_test_lease, timestamp):
    with pytest.raises(ValueError):
        apply_test_lease(lease_started_at=timestamp)


def test_apply_future_timestamp(apply_test_lease):
    with pytest.raises(ValueError):
        apply_test_lease(lease_started_at=1010.0)


def test_apply_isolation_failure(
    monkeypatch, apply_test_lease, mock_lease_system
):
    def reject(*args):
        raise RuntimeError("Unauthorized namespace.")

    monkeypatch.setattr(
        dhcp_client, "_verify_lab_target", reject
    )

    with pytest.raises(RuntimeError, match="Unauthorized namespace"):
        apply_test_lease()

    assert mock_lease_system["commands"] == []


def test_apply_command_failure(monkeypatch, apply_test_lease):
    def fail(*args, **kwargs):
        raise dhcp_client.subprocess.CalledProcessError(
            1, args[0]
        )

    monkeypatch.setattr(
        dhcp_client.subprocess, "run", fail
    )

    with pytest.raises(dhcp_client.subprocess.CalledProcessError):
        apply_test_lease()


def test_apply_verification_failure(
    monkeypatch, apply_test_lease
):
    monkeypatch.setattr(
        dhcp_client,
        "_run_ip_json",
        lambda args: [],
    )

    with pytest.raises(RuntimeError, match="Failed to verify"):
        apply_test_lease()


def test_apply_remaining_lifetime(
    apply_test_lease, mock_lease_system
):
    apply_test_lease(lease_started_at=905.0)

    command = mock_lease_system["commands"][0]

    assert command[command.index("valid_lft") + 1] == "20"
    assert command[command.index("preferred_lft") + 1] == "20"


def test_invalid_lease_never_configures_interface(
    apply_test_lease, mock_lease_system
):
    with pytest.raises(ValueError):
        apply_test_lease(expected_xid=XID + 1)

    assert mock_lease_system["commands"] == []
    assert mock_lease_system["verified"] == []
SERVER_MAC = "02:00:00:00:00:fe"


@pytest.fixture
def renew_packet():
    return dhcp_client.build_renew(
        MAC, XID, REQUESTED_IP, SERVER_IP, SERVER_MAC
    )


def test_renew_layers(renew_packet):
    for layer in (Ether, IP, UDP, BOOTP, DHCP):
        assert renew_packet.haslayer(layer)


def test_renew_ethernet(renew_packet):
    assert renew_packet[Ether].src == MAC
    assert renew_packet[Ether].dst == SERVER_MAC


def test_renew_ip_addresses(renew_packet):
    assert renew_packet[IP].src == REQUESTED_IP
    assert renew_packet[IP].dst == SERVER_IP


def test_renew_udp_ports(renew_packet):
    assert renew_packet[UDP].sport == 68
    assert renew_packet[UDP].dport == 67


def test_renew_transaction_id(renew_packet):
    assert renew_packet[BOOTP].xid == XID


def test_renew_bootp_fields(renew_packet):
    bootp = renew_packet[BOOTP]

    assert bootp.op == 1
    assert bootp.htype == 1
    assert bootp.hlen == 6
    assert int(bootp.flags) == 0
    assert bootp.ciaddr == REQUESTED_IP


def test_renew_client_mac(renew_packet):
    assert renew_packet[BOOTP].chaddr[:6] == MAC_BYTES


def test_renew_message_type(renew_packet):
    assert ("message-type", "request") in renew_packet[DHCP].options


def test_renew_omits_requested_address(renew_packet):
    assert not any(
        isinstance(opt, tuple) and opt[0] == "requested_addr"
        for opt in renew_packet[DHCP].options
    )


def test_renew_omits_server_identifier(renew_packet):
    assert not any(
        isinstance(opt, tuple) and opt[0] == "server_id"
        for opt in renew_packet[DHCP].options
    )


def test_renew_end_option(renew_packet):
    assert renew_packet[DHCP].options[-1] == "end"


def test_renew_serialization(renew_packet):
    decoded = Ether(bytes(renew_packet))

    assert decoded[Ether].dst == SERVER_MAC
    assert decoded[IP].src == REQUESTED_IP
    assert decoded[IP].dst == SERVER_IP
    assert decoded[BOOTP].ciaddr == REQUESTED_IP
    assert decoded[BOOTP].xid == XID
    assert int(decoded[BOOTP].flags) == 0
    assert ("message-type", 3) in decoded[DHCP].options


@pytest.mark.parametrize("mac", [
    "",
    "invalid",
    None,
    "00:11:22:33:44:gg",
])
def test_renew_invalid_client_mac(mac):
    with pytest.raises(ValueError):
        dhcp_client.build_renew(
            mac, XID, REQUESTED_IP, SERVER_IP, SERVER_MAC
        )


@pytest.mark.parametrize("mac", [
    "",
    "invalid",
    None,
    "00:11:22:33:44:gg",
])
def test_renew_invalid_server_mac(mac):
    with pytest.raises(ValueError):
        dhcp_client.build_renew(
            MAC, XID, REQUESTED_IP, SERVER_IP, mac
        )


@pytest.mark.parametrize("xid", [
    -1,
    0x100000000,
    True,
    None,
    "123",
])
def test_renew_invalid_xid(xid):
    with pytest.raises(ValueError):
        dhcp_client.build_renew(
            MAC, xid, REQUESTED_IP, SERVER_IP, SERVER_MAC
        )


@pytest.mark.parametrize("address", [
    "",
    "invalid",
    "0.0.0.0",
    "127.0.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    None,
])
def test_renew_invalid_leased_ip(address):
    with pytest.raises(ValueError):
        dhcp_client.build_renew(
            MAC, XID, address, SERVER_IP, SERVER_MAC
        )


@pytest.mark.parametrize("address", [
    "",
    "invalid",
    "0.0.0.0",
    "127.0.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    None,
])
def test_renew_invalid_server_ip(address):
    with pytest.raises(ValueError):
        dhcp_client.build_renew(
            MAC, XID, REQUESTED_IP, address, SERVER_MAC
        )


def test_initial_request_vs_renewal(request_packet, renew_packet):
    assert request_packet[BOOTP].ciaddr == "0.0.0.0"
    assert renew_packet[BOOTP].ciaddr == REQUESTED_IP
    assert request_packet[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert renew_packet[Ether].dst == SERVER_MAC
    assert int(request_packet[BOOTP].flags) == 0x8000
    assert int(renew_packet[BOOTP].flags) == 0

@pytest.fixture
def isolation_system(monkeypatch):
    state = {
        "namespace": "client1",
        "uid": 0,
        "mac": MAC,
        "interfaces": [
            {
                "ifname": "lo",
                "flags": ["UP", "LOOPBACK"],
                "addr_info": [],
            },
            {
                "ifname": "eth0",
                "flags": ["UP", "LOWER_UP"],
                "addr_info": [],
            },
        ],
        "ipv4_routes": [],
        "ipv6_routes": [],
    }

    def ip_json(args):
        if args == ["ip", "-j", "addr", "show"]:
            return state["interfaces"]
        if args == ["ip", "-j", "-4", "route", "show"]:
            return state["ipv4_routes"]
        if args == ["ip", "-j", "-6", "route", "show"]:
            return state["ipv6_routes"]
        raise AssertionError(f"Unexpected command: {args}")

    monkeypatch.setattr(dhcp_client, "_run_ip_json", ip_json)
    monkeypatch.setattr(
        dhcp_client, "_current_namespace",
        lambda: state["namespace"]
    )
    monkeypatch.setattr(
        dhcp_client.os, "geteuid",
        lambda: state["uid"]
    )
    monkeypatch.setattr(
        dhcp_client, "get_if_hwaddr",
        lambda iface: state["mac"]
    )

    return state


def ipv4_entry(address=REQUESTED_IP, prefix=24):
    return {
        "family": "inet",
        "local": address,
        "prefixlen": prefix,
        "scope": "global",
    }


def test_lab_initial_acquisition(isolation_system):
    dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_valid_renewal(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry()
    ]

    dhcp_client._verify_lab_target(
        "eth0", MAC, f"{REQUESTED_IP}/24"
    )


def test_lab_initial_rejects_existing_ip(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry()
    ]

    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_renewal_missing_ip(isolation_system):
    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target(
            "eth0", MAC, f"{REQUESTED_IP}/24"
        )


def test_lab_renewal_wrong_ip(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry("10.99.0.42")
    ]

    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target(
            "eth0", MAC, f"{REQUESTED_IP}/24"
        )


def test_lab_multiple_ipv4_addresses(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry(),
        ipv4_entry("10.99.0.42"),
    ]

    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target(
            "eth0", MAC, f"{REQUESTED_IP}/24"
        )


def test_lab_wrong_configured_prefix(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry(prefix=25)
    ]

    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target(
            "eth0", MAC, f"{REQUESTED_IP}/24"
        )


@pytest.mark.parametrize("cidr", [
    "10.99.0.10/24",
    "10.99.0.41/24",
    "10.99.0.50/24",
])
def test_valid_lab_cidr(cidr):
    assert dhcp_client._validate_lab_cidr(cidr) == cidr


@pytest.mark.parametrize("cidr", [
    "",
    "invalid",
    None,
    123,
    "10.99.0.41",
    "10.99.0.9/24",
    "10.99.0.51/24",
    "10.99.0.250/24",
    "10.99.0.0/24",
    "10.99.0.255/24",
    "10.99.0.41/16",
    "10.99.0.41/25",
    "10.99.0.41/32",
    "192.168.1.100/24",
    "127.0.0.1/24",
    "::1/64",
])
def test_invalid_lab_cidr(cidr):
    with pytest.raises(ValueError):
        dhcp_client._validate_lab_cidr(cidr)


@pytest.mark.parametrize("route_type", [
    "ipv4_routes",
    "ipv6_routes",
])
@pytest.mark.parametrize("renewal", [False, True])
def test_lab_rejects_default_route(
    isolation_system, route_type, renewal
):
    isolation_system[route_type] = [
        {"dst": "default", "dev": "eth0"}
    ]

    expected_cidr = None

    if renewal:
        isolation_system["interfaces"][1]["addr_info"] = [
            ipv4_entry()
        ]
        expected_cidr = f"{REQUESTED_IP}/24"

    with pytest.raises(RuntimeError, match="default route"):
        dhcp_client._verify_lab_target(
            "eth0", MAC, expected_cidr
        )


def test_lab_allows_connected_route(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry()
    ]
    isolation_system["ipv4_routes"] = [
        {"dst": "10.99.0.0/24", "dev": "eth0"}
    ]

    dhcp_client._verify_lab_target(
        "eth0", MAC, f"{REQUESTED_IP}/24"
    )


def test_lab_allows_link_local_ipv6(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        {
            "family": "inet6",
            "local": "fe80::1234",
            "prefixlen": 64,
            "scope": "link",
        }
    ]

    dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_rejects_global_ipv6(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        {
            "family": "inet6",
            "local": "2001:db8::1",
            "prefixlen": 64,
            "scope": "global",
        }
    ]

    with pytest.raises(RuntimeError):
        dhcp_client._verify_lab_target("eth0", MAC)


@pytest.mark.parametrize("namespace", [
    None,
    "default",
    "dhcp-srv",
    "client3",
    "production",
])
def test_lab_unauthorized_namespace(
    isolation_system, namespace
):
    isolation_system["namespace"] = namespace

    with pytest.raises(RuntimeError, match="Unauthorized namespace"):
        dhcp_client._verify_lab_target("eth0", MAC)


@pytest.mark.parametrize("namespace", [
    "client1",
    "client2",
])
def test_lab_authorized_namespace(
    isolation_system, namespace
):
    isolation_system["namespace"] = namespace

    dhcp_client._verify_lab_target("eth0", MAC)


@pytest.mark.parametrize("iface", [
    "wlan0",
    "eth1",
    "lo",
    "",
    None,
])
def test_lab_unauthorized_interface(
    isolation_system, iface
):
    with pytest.raises(ValueError, match="Unauthorized interface"):
        dhcp_client._verify_lab_target(iface, MAC)


def test_lab_requires_root(isolation_system):
    isolation_system["uid"] = 1000

    with pytest.raises(PermissionError):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_mac_mismatch(isolation_system):
    isolation_system["mac"] = "00:11:22:33:44:55"

    with pytest.raises(ValueError, match="MAC address mismatch"):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_unexpected_interface(isolation_system):
    isolation_system["interfaces"].append({
        "ifname": "eth1",
        "flags": ["UP"],
        "addr_info": [],
    })

    with pytest.raises(RuntimeError, match="Unexpected interfaces"):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_missing_interface(isolation_system):
    isolation_system["interfaces"].pop()

    with pytest.raises(RuntimeError, match="Unexpected interfaces"):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_interface_down(isolation_system):
    isolation_system["interfaces"][1]["flags"] = []

    with pytest.raises(RuntimeError, match="not UP"):
        dhcp_client._verify_lab_target("eth0", MAC)


def test_lab_invalid_expected_cidr(isolation_system):
    with pytest.raises(ValueError):
        dhcp_client._verify_lab_target(
            "eth0", MAC, "192.168.1.100/24"
        )


def test_lab_renewal_with_link_local_ipv6(isolation_system):
    isolation_system["interfaces"][1]["addr_info"] = [
        ipv4_entry(),
        {
            "family": "inet6",
            "local": "fe80::1234",
            "prefixlen": 64,
            "scope": "link",
        },
    ]

    dhcp_client._verify_lab_target(
        "eth0", MAC, f"{REQUESTED_IP}/24"
    )

@pytest.fixture
def renew_test(mock_capture):
    def execute(**overrides):
        arguments = {
            "iface": "eth0",
            "mac": MAC,
            "xid": XID,
            "leased_ip": REQUESTED_IP,
            "server_ip": SERVER_IP,
            "server_mac": SERVER_MAC,
            "timeout": 3.0,
        }
        arguments.update(overrides)
        return dhcp_client.renew(**arguments)

    return execute


def test_renew_receives_ack(mock_capture, renew_test, ack_packet):
    mock_capture([ack_packet])

    result = renew_test()

    assert result["status"] == "ack"
    assert result["packet"] is ack_packet
    assert result["ip"] == REQUESTED_IP


def test_renew_receives_nak(mock_capture, renew_test, nak_packet):
    mock_capture([nak_packet])

    result = renew_test()

    assert result["status"] == "nak"
    assert result["packet"] is nak_packet
    assert result["ip"] is None


def test_renew_timeout(mock_capture, renew_test):
    mock_capture([])

    result = renew_test()

    assert result["status"] == "timeout"
    assert result["packet"] is None
    assert result["ip"] is None


def test_renew_ignores_offer(mock_capture, renew_test, offer_packet):
    mock_capture([offer_packet])

    assert renew_test()["status"] == "timeout"


def test_renew_ignores_wrong_xid(
    mock_capture, renew_test, ack_packet
):
    ack_packet[BOOTP].xid = XID + 1
    mock_capture([ack_packet])

    assert renew_test()["status"] == "timeout"


def test_renew_ignores_wrong_mac(
    mock_capture, renew_test, ack_packet
):
    ack_packet[BOOTP].chaddr = bytes.fromhex("001122334455")
    mock_capture([ack_packet])

    assert renew_test()["status"] == "timeout"


def test_renew_ignores_wrong_address(
    mock_capture, renew_test, ack_packet
):
    ack_packet[BOOTP].yiaddr = "10.99.0.42"
    mock_capture([ack_packet])

    assert renew_test()["status"] == "timeout"


def test_renew_ignores_wrong_server(
    mock_capture, renew_test, ack_packet
):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", "10.99.0.2"),
        "end",
    ]
    mock_capture([ack_packet])

    assert renew_test()["status"] == "timeout"


def test_renew_skips_invalid_response(
    mock_capture, renew_test, ack_packet
):
    invalid = ack_packet.copy()
    invalid[BOOTP].xid = XID + 1

    mock_capture([invalid, ack_packet])

    result = renew_test()

    assert result["status"] == "ack"
    assert result["packet"] is ack_packet


@pytest.mark.parametrize("server_ip", [
    "10.99.0.2",
    "10.99.0.254",
    "192.168.1.1",
    "8.8.8.8",
])
def test_renew_unauthorized_server(renew_test, server_ip):
    with pytest.raises(ValueError):
        renew_test(server_ip=server_ip)


@pytest.mark.parametrize("address", [
    "10.99.0.9",
    "10.99.0.51",
    "10.99.0.250",
    "10.99.0.0",
    "10.99.0.255",
    "192.168.1.100",
])
def test_renew_outside_lab_pool(renew_test, address):
    with pytest.raises(ValueError):
        renew_test(leased_ip=address)


@pytest.mark.parametrize("address", [
    "10.99.0.10",
    "10.99.0.50",
])
def test_renew_pool_boundaries(mock_capture, renew_test, address):
    mock_capture([])

    assert renew_test(leased_ip=address)["status"] == "timeout"


def test_renew_capture_failure(monkeypatch, renew_test):
    def fail(*args, **kwargs):
        raise RuntimeError("Packet capture failed.")

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", fail
    )

    with pytest.raises(RuntimeError, match="Packet capture failed"):
        renew_test()


def test_renew_transmission_arguments(monkeypatch, renew_test):
    def capture(pkt, iface, expected_mac, timeout, expected_cidr):
        assert iface == "eth0"
        assert expected_mac == MAC
        assert timeout == 5.0
        assert expected_cidr == f"{REQUESTED_IP}/24"

        assert pkt[Ether].src == MAC
        assert pkt[Ether].dst == SERVER_MAC
        assert pkt[IP].src == REQUESTED_IP
        assert pkt[IP].dst == SERVER_IP
        assert pkt[BOOTP].ciaddr == REQUESTED_IP
        assert pkt[BOOTP].xid == XID

        return []

    monkeypatch.setattr(
        dhcp_client, "_send_and_capture", capture
    )

    renew_test(timeout=5.0)


@pytest.mark.parametrize("status", ["ack", "nak", "timeout"])
def test_renew_transaction_timestamp(
    monkeypatch, mock_capture, renew_test,
    ack_packet, nak_packet, status
):
    responses = {
        "ack": [ack_packet],
        "nak": [nak_packet],
        "timeout": [],
    }

    mock_capture(responses[status])

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1000.0
    )

    result = renew_test()

    assert result["status"] == status
    assert result["lease_started_at"] == 1000.0


@pytest.mark.parametrize("status", ["ack", "nak", "timeout"])
def test_renew_never_modifies_interface(
    monkeypatch, mock_capture, renew_test,
    ack_packet, nak_packet, status
):
    responses = {
        "ack": [ack_packet],
        "nak": [nak_packet],
        "timeout": [],
    }

    mock_capture(responses[status])

    def forbidden(*args, **kwargs):
        pytest.fail("Renewal transmission modified interface.")

    monkeypatch.setattr(
        dhcp_client.subprocess, "run", forbidden
    )

    assert renew_test()["status"] == status

@pytest.fixture
def extension_system(monkeypatch, mock_lease_system):
    def verify(iface, mac, expected_cidr=None):
        mock_lease_system["verified"].append(
            (iface, mac, expected_cidr)
        )

    monkeypatch.setattr(
        dhcp_client, "_verify_lab_target", verify
    )

    return mock_lease_system


@pytest.fixture
def extend_test_lease(extension_system, lease_ack):
    def execute(**overrides):
        arguments = {
            "iface": "eth0",
            "ack_packet": lease_ack,
            "expected_xid": XID,
            "expected_mac": MAC,
            "expected_server_ip": SERVER_IP,
            "expected_ip": REQUESTED_IP,
            "lease_started_at": 1000.0,
        }

        arguments.update(overrides)
        return dhcp_client.extend_lease(**arguments)

    return execute


def test_extend_valid_lease(extend_test_lease, extension_system):
    extend_test_lease()

    assert extension_system["commands"] == [
        [
            "ip", "addr", "change",
            f"{REQUESTED_IP}/24",
            "dev", "eth0",
            "valid_lft", "115",
            "preferred_lft", "115",
        ]
    ]


def test_extend_verifies_existing_cidr(
    extend_test_lease, extension_system
):
    extend_test_lease()

    assert extension_system["verified"] == [
        ("eth0", MAC, f"{REQUESTED_IP}/24")
    ]


def test_extend_remaining_lifetime(
    extend_test_lease, extension_system
):
    extend_test_lease(lease_started_at=905.0)

    command = extension_system["commands"][0]

    assert command[command.index("valid_lft") + 1] == "20"
    assert command[command.index("preferred_lft") + 1] == "20"


def test_extend_rejects_expired_lease(
    extend_test_lease, extension_system
):
    with pytest.raises(RuntimeError, match="expired"):
        extend_test_lease(lease_started_at=800.0)

    assert extension_system["commands"] == []


def test_extend_rejects_future_timestamp(
    extend_test_lease, extension_system
):
    with pytest.raises(ValueError, match="future"):
        extend_test_lease(lease_started_at=1010.0)

    assert extension_system["commands"] == []


def test_extend_rejects_nak(
    extend_test_lease, extension_system, nak_packet
):
    with pytest.raises(ValueError):
        extend_test_lease(ack_packet=nak_packet)

    assert extension_system["commands"] == []


def test_extend_rejects_offer(
    extend_test_lease, extension_system, offer_packet
):
    with pytest.raises(ValueError):
        extend_test_lease(ack_packet=offer_packet)

    assert extension_system["commands"] == []


def test_extend_rejects_wrong_xid(
    extend_test_lease, extension_system
):
    with pytest.raises(ValueError):
        extend_test_lease(expected_xid=XID + 1)

    assert extension_system["commands"] == []


def test_extend_rejects_wrong_mac(
    extend_test_lease, extension_system
):
    with pytest.raises(ValueError):
        extend_test_lease(
            expected_mac="00:11:22:33:44:55"
        )

    assert extension_system["commands"] == []


def test_extend_rejects_wrong_server(
    extend_test_lease, extension_system
):
    with pytest.raises(ValueError):
        extend_test_lease(expected_server_ip="10.99.0.2")

    assert extension_system["commands"] == []


def test_extend_rejects_address_change(
    extend_test_lease, extension_system, lease_ack
):
    lease_ack[BOOTP].yiaddr = "10.99.0.42"

    with pytest.raises(ValueError):
        extend_test_lease()

    assert extension_system["commands"] == []


def test_extend_rejects_subnet_change(
    extend_test_lease, extension_system, lease_ack
):
    lease_ack[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        ("subnet_mask", "255.255.255.128"),
        "end",
    ]

    with pytest.raises(ValueError):
        extend_test_lease()

    assert extension_system["commands"] == []


@pytest.mark.parametrize("address", [
    "10.99.0.9",
    "10.99.0.51",
    "192.168.1.100",
])
def test_extend_outside_lab_pool(
    extend_test_lease, extension_system, address
):
    with pytest.raises(ValueError):
        extend_test_lease(expected_ip=address)

    assert extension_system["commands"] == []


def test_extend_isolation_failure(
    monkeypatch, extend_test_lease, extension_system
):
    def reject(*args, **kwargs):
        raise RuntimeError("Incorrect interface configuration.")

    monkeypatch.setattr(
        dhcp_client, "_verify_lab_target", reject
    )

    with pytest.raises(RuntimeError, match="Incorrect interface"):
        extend_test_lease()

    assert extension_system["commands"] == []


def test_extend_command_failure(monkeypatch, extend_test_lease):
    def fail(*args, **kwargs):
        raise dhcp_client.subprocess.CalledProcessError(
            1, args[0]
        )

    monkeypatch.setattr(
        dhcp_client.subprocess, "run", fail
    )

    with pytest.raises(dhcp_client.subprocess.CalledProcessError):
        extend_test_lease()


def test_extend_verification_failure(
    monkeypatch, extend_test_lease
):
    monkeypatch.setattr(
        dhcp_client, "_run_ip_json", lambda args: []
    )

    with pytest.raises(RuntimeError, match="Failed to verify"):
        extend_test_lease()


def test_extend_lifetime_after_isolation(
    monkeypatch, extend_test_lease, extension_system
):
    clock = {"now": 1005.0}

    def verify(*args, **kwargs):
        clock["now"] += 5.0

    monkeypatch.setattr(
        dhcp_client, "_verify_lab_target", verify
    )

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: clock["now"]
    )

    extend_test_lease()

    command = extension_system["commands"][0]

    assert command[command.index("valid_lft") + 1] == "110"


def test_extend_expires_during_isolation(
    monkeypatch, extend_test_lease, extension_system
):
    clock = {"now": 1005.0}

    def verify(*args, **kwargs):
        clock["now"] = 1121.0

    monkeypatch.setattr(
        dhcp_client, "_verify_lab_target", verify
    )

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: clock["now"]
    )

    with pytest.raises(RuntimeError, match="expired"):
        extend_test_lease()

    assert extension_system["commands"] == []

@pytest.mark.parametrize(
    "lease_time,t1,elapsed,expected",
    [
        (120, 60, 10, 50.0),
        (120, 60, 0, 60.0),
        (120, 60, 60, 0.0),
        (120, 60, 90, 0.0),
        (120, None, 10, 50.0),
        (100, None, 10, 40.0),
        (90, 30, 15, 15.0),
        (120, 60, 59.5, 0.5),
        (120, 60, 119, 0.0),
        (101, None, 0, 50.5),
    ],
)
def test_calculate_renewal_delay(
    ack_packet, monkeypatch, lease_time, t1, elapsed, expected
):
    options = [
        ("message-type", 5),
        ("lease_time", lease_time),
    ]

    if t1 is not None:
        options.append(("renewal_time", t1))

    ack_packet[DHCP].options = options + ["end"]

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1000.0 + elapsed
    )

    assert dhcp_client.calculate_renewal_delay(
        ack_packet, 1000.0
    ) == pytest.approx(expected)


@pytest.mark.parametrize(
    "lease_time,t1",
    [
        (120, 0),
        (120, -1),
        (120, 120),
        (120, 121),
        (120, "60"),
        (120, 60.5),
        (120, True),
        (0, None),
        (-1, None),
        (121, None),
        ("120", None),
        (120.0, None),
        (True, None),
        (None, None),
    ],
)
def test_invalid_renewal_options(
    ack_packet, monkeypatch, lease_time, t1
):
    options = [("message-type", 5)]

    if lease_time is not None:
        options.append(("lease_time", lease_time))

    if t1 is not None:
        options.append(("renewal_time", t1))

    ack_packet[DHCP].options = options + ["end"]

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1010.0
    )

    with pytest.raises(ValueError):
        dhcp_client.calculate_renewal_delay(ack_packet, 1000.0)


@pytest.mark.parametrize(
    "timestamp",
    [
        None,
        "1000",
        True,
        float("nan"),
        float("inf"),
        float("-inf"),
        1011.0,
    ],
)
def test_invalid_renewal_timestamp(
    ack_packet, monkeypatch, timestamp
):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("lease_time", 120),
        ("renewal_time", 60),
        "end",
    ]

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1010.0
    )

    with pytest.raises(ValueError):
        dhcp_client.calculate_renewal_delay(ack_packet, timestamp)


@pytest.mark.parametrize("elapsed", [120, 121, 500])
def test_renewal_expired_lease(
    ack_packet, monkeypatch, elapsed
):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("lease_time", 120),
        ("renewal_time", 60),
        "end",
    ]

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1000.0 + elapsed
    )

    with pytest.raises(RuntimeError, match="expired"):
        dhcp_client.calculate_renewal_delay(ack_packet, 1000.0)


@pytest.mark.parametrize("message_type", [1, 2, 3, 4, 6, 7, 8])
def test_renewal_requires_ack(ack_packet, message_type):
    ack_packet[DHCP].options = [
        ("message-type", message_type),
        ("lease_time", 120),
        ("renewal_time", 60),
        "end",
    ]

    with pytest.raises(ValueError, match="not a DHCPACK"):
        dhcp_client.calculate_renewal_delay(ack_packet, 1000.0)


@pytest.mark.parametrize(
    "conflicting_options",
    [
        [("lease_time", 120), ("lease_time", 90)],
        [("renewal_time", 60), ("renewal_time", 30)],
        [("message-type", 5), ("message-type", 6)],
    ],
)
def test_renewal_conflicting_options(
    ack_packet, conflicting_options
):
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("lease_time", 120),
        ("renewal_time", 60),
        *conflicting_options,
        "end",
    ]

    with pytest.raises(ValueError, match="conflicting"):
        dhcp_client.calculate_renewal_delay(ack_packet, 1000.0)


@pytest.mark.parametrize(
    "packet",
    [
        None,
        Ether(),
        BOOTP(),
        Ether() / IP() / UDP() / BOOTP(),
    ],
)
def test_renewal_missing_packet_layers(packet):
    with pytest.raises(ValueError, match="BOOTP and DHCP"):
        dhcp_client.calculate_renewal_delay(packet, 1000.0)

@pytest.fixture
def renewal_system(ack_packet, monkeypatch):
    clock = {"now": 1010.0}
    calls = {"sleep": [], "renew": [], "extend": []}

    ack_packet[Ether].src = SERVER_MAC
    ack_packet[BOOTP].yiaddr = REQUESTED_IP
    ack_packet[DHCP].options = [
        ("message-type", 5),
        ("server_id", SERVER_IP),
        ("lease_time", 120),
        ("renewal_time", 60),
        ("subnet_mask", "255.255.255.0"),
        "end",
    ]

    outcome = {
        "status": "ack",
        "packet": ack_packet,
        "ip": REQUESTED_IP,
        "lease_started_at": 1060.0,
    }

    def mock_sleep(delay):
        calls["sleep"].append(delay)
        clock["now"] += delay

    def mock_renew(**kwargs):
        calls["renew"].append(kwargs)
        return outcome.copy()

    def mock_extend(**kwargs):
        calls["extend"].append(kwargs)

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: clock["now"]
    )
    monkeypatch.setattr(dhcp_client.time, "sleep", mock_sleep)
    monkeypatch.setattr(dhcp_client, "renew", mock_renew)
    monkeypatch.setattr(dhcp_client, "extend_lease", mock_extend)
    monkeypatch.setattr(
        dhcp_client.secrets, "randbits", lambda bits: 123456
    )

    return clock, calls, outcome


@pytest.fixture
def execute_renewal(ack_packet, renewal_system):
    def execute(**overrides):
        kwargs = {
            "iface": "eth0",
            "mac": MAC,
            "leased_ip": REQUESTED_IP,
            "server_ip": SERVER_IP,
            "server_mac": SERVER_MAC,
            "ack_packet": ack_packet,
            "lease_started_at": 1000.0,
            "timeout": 3.0,
        }
        kwargs.update(overrides)
        return dhcp_client.renew_once(**kwargs)

    return execute


@pytest.mark.parametrize(
    "now,expected_sleep",
    [
        (1000.0, [60.0]),
        (1010.0, [50.0]),
        (1059.5, [0.5]),
        (1060.0, []),
        (1070.0, []),
    ],
)
def test_renew_once_waiting(
    renewal_system, execute_renewal, now, expected_sleep
):
    clock, calls, _ = renewal_system
    clock["now"] = now

    execute_renewal()

    assert calls["sleep"] == expected_sleep
    assert len(calls["renew"]) == 1


def test_renew_once_success(renewal_system, execute_renewal):
    _, calls, _ = renewal_system

    result = execute_renewal()

    assert result["status"] == "ack"
    assert result["extended"] is True
    assert result["xid"] == 123456
    assert len(calls["extend"]) == 1


def test_renew_once_request_arguments(
    renewal_system, execute_renewal
):
    _, calls, _ = renewal_system

    execute_renewal()

    assert calls["renew"] == [{
        "iface": "eth0",
        "mac": MAC,
        "xid": 123456,
        "leased_ip": REQUESTED_IP,
        "server_ip": SERVER_IP,
        "server_mac": SERVER_MAC,
        "timeout": 3.0,
    }]


def test_renew_once_extension_arguments(
    renewal_system, execute_renewal, ack_packet
):
    _, calls, _ = renewal_system

    execute_renewal()

    assert calls["extend"] == [{
        "iface": "eth0",
        "ack_packet": ack_packet,
        "expected_xid": 123456,
        "expected_mac": MAC,
        "expected_server_ip": SERVER_IP,
        "expected_ip": REQUESTED_IP,
        "lease_started_at": 1060.0,
    }]


@pytest.mark.parametrize("status", ["nak", "timeout"])
def test_renew_once_unsuccessful(
    renewal_system, execute_renewal, status
):
    _, calls, outcome = renewal_system
    outcome["status"] = status
    outcome["ip"] = None

    if status == "timeout":
        outcome["packet"] = None

    result = execute_renewal()

    assert result["status"] == status
    assert result["extended"] is False
    assert calls["extend"] == []


def test_renew_once_expired_before_waiting(
    renewal_system, execute_renewal
):
    clock, calls, _ = renewal_system
    clock["now"] = 1120.0

    with pytest.raises(RuntimeError, match="expired"):
        execute_renewal()

    assert calls["sleep"] == []
    assert calls["renew"] == []
    assert calls["extend"] == []


def test_renew_once_expired_during_waiting(
    renewal_system, execute_renewal, monkeypatch
):
    clock, calls, _ = renewal_system

    def oversleep(delay):
        clock["now"] = 1121.0

    monkeypatch.setattr(dhcp_client.time, "sleep", oversleep)

    with pytest.raises(RuntimeError, match="expired"):
        execute_renewal()

    assert calls["renew"] == []
    assert calls["extend"] == []


def test_renew_once_wrong_server_mac(
    renewal_system, execute_renewal
):
    _, calls, _ = renewal_system

    with pytest.raises(ValueError, match="laboratory server"):
        execute_renewal(server_mac="02:00:00:00:00:99")

    assert calls["sleep"] == []
    assert calls["renew"] == []


def test_renew_once_wrong_leased_ip(
    renewal_system, execute_renewal
):
    _, calls, _ = renewal_system

    with pytest.raises(ValueError, match="leased IP"):
        execute_renewal(leased_ip="10.99.0.50")

    assert calls["sleep"] == []
    assert calls["renew"] == []


@pytest.mark.parametrize(
    "timeout", [0, -1, True, "3", float("nan"), float("inf")]
)
def test_renew_once_invalid_timeout(
    renewal_system, execute_renewal, timeout
):
    _, calls, _ = renewal_system

    with pytest.raises(ValueError):
        execute_renewal(timeout=timeout)

    assert calls["sleep"] == []
    assert calls["renew"] == []


def test_renew_once_transmission_failure(
    renewal_system, execute_renewal, monkeypatch
):
    _, calls, _ = renewal_system

    def fail(**kwargs):
        raise RuntimeError("Transmission failed")

    monkeypatch.setattr(dhcp_client, "renew", fail)

    with pytest.raises(RuntimeError, match="Transmission failed"):
        execute_renewal()

    assert calls["extend"] == []


def test_renew_once_extension_failure(
    renewal_system, execute_renewal, monkeypatch
):
    def fail(**kwargs):
        raise RuntimeError("Extension failed")

    monkeypatch.setattr(dhcp_client, "extend_lease", fail)

    with pytest.raises(RuntimeError, match="Extension failed"):
        execute_renewal()

@pytest.fixture
def release_args():
    return {
        "mac": "02:00:00:00:00:01",
        "xid": 123456789,
        "client_ip": "10.99.0.41",
        "server_ip": "10.99.0.1",
        "server_mac": "02:00:00:00:00:fe",
    }


def test_release_packet_layers(release_args):
    from scapy.all import Ether, IP, UDP, BOOTP, DHCP

    packet = dhcp_client.build_release(**release_args)

    for layer in (Ether, IP, UDP, BOOTP, DHCP):
        assert packet.haslayer(layer)


def test_release_ethernet_addresses(release_args):
    from scapy.all import Ether

    packet = dhcp_client.build_release(**release_args)

    assert packet[Ether].src == release_args["mac"]
    assert packet[Ether].dst == release_args["server_mac"]


def test_release_ip_addresses(release_args):
    from scapy.all import IP

    packet = dhcp_client.build_release(**release_args)

    assert packet[IP].src == release_args["client_ip"]
    assert packet[IP].dst == release_args["server_ip"]


def test_release_udp_ports(release_args):
    from scapy.all import UDP

    packet = dhcp_client.build_release(**release_args)

    assert packet[UDP].sport == 68
    assert packet[UDP].dport == 67


def test_release_bootp_fields(release_args):
    from scapy.all import BOOTP

    packet = dhcp_client.build_release(**release_args)

    assert packet[BOOTP].op == 1
    assert packet[BOOTP].xid == release_args["xid"]
    assert packet[BOOTP].ciaddr == release_args["client_ip"]
    assert packet[BOOTP].yiaddr == "0.0.0.0"
    assert packet[BOOTP].flags == 0


def test_release_client_hardware_address(release_args):
    from scapy.all import BOOTP

    packet = dhcp_client.build_release(**release_args)

    expected = bytes.fromhex(
        release_args["mac"].replace(":", "")
    )

    assert packet[BOOTP].chaddr[:6] == expected


def test_release_dhcp_options(release_args):
    from scapy.all import DHCP

    packet = dhcp_client.build_release(**release_args)

    assert packet[DHCP].options == [
        ("message-type", "release"),
        ("server_id", release_args["server_ip"]),
        "end",
    ]


def test_release_serialization(release_args):
    from scapy.all import Ether, BOOTP, DHCP

    packet = dhcp_client.build_release(**release_args)
    decoded = Ether(bytes(packet))

    options = dict(
        option for option in decoded[DHCP].options
        if isinstance(option, tuple)
    )

    assert options["message-type"] == 7
    assert options["server_id"] == release_args["server_ip"]
    assert "requested_addr" not in options
    assert decoded[BOOTP].ciaddr == release_args["client_ip"]
    assert decoded[BOOTP].xid == release_args["xid"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("mac", ""),
        ("mac", "invalid"),
        ("mac", None),
        ("server_mac", "invalid"),
        ("server_mac", None),
        ("xid", -1),
        ("xid", 2**32),
        ("xid", True),
        ("xid", "123"),
        ("client_ip", "invalid"),
        ("client_ip", "256.0.0.1"),
        ("client_ip", "2001:db8::1"),
        ("server_ip", "invalid"),
        ("server_ip", "256.0.0.1"),
        ("server_ip", "2001:db8::1"),
    ],
)
def test_release_invalid_arguments(release_args, field, value):
    release_args[field] = value

    with pytest.raises(ValueError):
        dhcp_client.build_release(**release_args)


@pytest.mark.parametrize("xid", [0, 1, 2**32 - 1])
def test_release_valid_xid_boundaries(release_args, xid):
    from scapy.all import BOOTP

    release_args["xid"] = xid

    packet = dhcp_client.build_release(**release_args)

    assert packet[BOOTP].xid == xid

@pytest.fixture
def release_system(monkeypatch, release_args):
    from unittest.mock import Mock

    verify = Mock()
    send = Mock()

    monkeypatch.setattr(dhcp_client, "_verify_lab_target", verify)
    monkeypatch.setattr(dhcp_client, "sendp", send)

    args = {"iface": "eth0", **release_args}

    return args, verify, send


def test_release_success(release_system):
    args, verify, send = release_system

    dhcp_client.release(**args)

    verify.assert_called_once_with(
        "eth0",
        args["mac"],
        expected_cidr="10.99.0.41/24",
    )

    send.assert_called_once()


def test_release_transmitted_packet(release_system):
    from scapy.all import DHCP, IP, Ether

    args, _, send = release_system

    dhcp_client.release(**args)

    packet = send.call_args.args[0]

    assert packet[IP].src == args["client_ip"]
    assert packet[IP].dst == args["server_ip"]
    assert packet[Ether].dst == args["server_mac"]
    assert ("message-type", "release") in packet[DHCP].options

    assert send.call_args.kwargs == {
        "iface": "eth0",
        "verbose": False,
    }


@pytest.mark.parametrize(
    "ip", ["10.99.0.10", "10.99.0.30", "10.99.0.50"]
)
def test_release_valid_pool_addresses(release_system, ip):
    args, verify, send = release_system
    args["client_ip"] = ip

    dhcp_client.release(**args)

    verify.assert_called_once_with(
        "eth0", args["mac"], expected_cidr=f"{ip}/24"
    )

    send.assert_called_once()


@pytest.mark.parametrize(
    "ip",
    [
        "10.99.0.1",
        "10.99.0.9",
        "10.99.0.51",
        "10.99.0.254",
        "10.99.1.10",
        "192.168.1.20",
    ],
)
def test_release_invalid_pool_addresses(release_system, ip):
    args, verify, send = release_system
    args["client_ip"] = ip

    with pytest.raises(ValueError):
        dhcp_client.release(**args)

    verify.assert_not_called()
    send.assert_not_called()


@pytest.mark.parametrize(
    "ip", ["10.99.0.2", "10.99.0.50", "192.168.1.1"]
)
def test_release_unexpected_server(release_system, ip):
    args, verify, send = release_system
    args["server_ip"] = ip

    with pytest.raises(ValueError):
        dhcp_client.release(**args)

    verify.assert_not_called()
    send.assert_not_called()


def test_release_isolation_failure(release_system):
    args, verify, send = release_system

    verify.side_effect = RuntimeError("Isolation failed")

    with pytest.raises(RuntimeError, match="Isolation failed"):
        dhcp_client.release(**args)

    send.assert_not_called()


def test_release_transmission_failure(release_system):
    args, _, send = release_system

    send.side_effect = OSError("Transmission failed")

    with pytest.raises(OSError, match="Transmission failed"):
        dhcp_client.release(**args)


def test_release_operation_order(release_system):
    from unittest.mock import Mock

    args, verify, send = release_system
    tracker = Mock()

    tracker.attach_mock(verify, "verify")
    tracker.attach_mock(send, "send")

    dhcp_client.release(**args)

    assert [call[0] for call in tracker.mock_calls] == [
        "verify", "send"
    ]

@pytest.fixture
def removal_system(monkeypatch):
    from unittest.mock import Mock

    verify = Mock()
    run = Mock()
    inspect = Mock(return_value=[
        {"ifname": "eth0", "addr_info": []}
    ])

    mock_subprocess = Mock()
    mock_subprocess.run = run

    monkeypatch.setattr(dhcp_client, "_verify_lab_target", verify)
    monkeypatch.setattr(dhcp_client, "subprocess", mock_subprocess)
    monkeypatch.setattr(dhcp_client, "_run_ip_json", inspect)

    return verify, run, inspect


def test_remove_lease_success(removal_system):
    verify, run, inspect = removal_system

    dhcp_client.remove_lease(
        "eth0", "02:00:00:00:00:01", "10.99.0.41"
    )

    verify.assert_called_once_with(
        "eth0",
        "02:00:00:00:00:01",
        expected_cidr="10.99.0.41/24",
    )

    run.assert_called_once_with(
        ["ip", "-4", "addr", "del", "10.99.0.41/24", "dev", "eth0"],
        check=True,
    )

    inspect.assert_called_once_with(
    ["ip", "-j", "addr", "show", "dev", "eth0"]
)


@pytest.mark.parametrize(
    "ip", ["10.99.0.10", "10.99.0.30", "10.99.0.50"]
)
def test_remove_lease_valid_pool(removal_system, ip):
    _, run, _ = removal_system

    dhcp_client.remove_lease(
        "eth0", "02:00:00:00:00:01", ip
    )

    run.assert_called_once_with(
        ["ip", "-4", "addr", "del", f"{ip}/24", "dev", "eth0"],
        check=True,
    )


@pytest.mark.parametrize(
    "ip",
    [
        "10.99.0.1",
        "10.99.0.9",
        "10.99.0.51",
        "192.168.1.20",
        "invalid",
        "2001:db8::1",
    ],
)
def test_remove_lease_invalid_ip(removal_system, ip):
    verify, run, inspect = removal_system

    with pytest.raises(ValueError):
        dhcp_client.remove_lease(
            "eth0", "02:00:00:00:00:01", ip
        )

    verify.assert_not_called()
    run.assert_not_called()
    inspect.assert_not_called()


def test_remove_lease_isolation_failure(removal_system):
    verify, run, inspect = removal_system

    verify.side_effect = RuntimeError("Isolation failed")

    with pytest.raises(RuntimeError, match="Isolation failed"):
        dhcp_client.remove_lease(
            "eth0", "02:00:00:00:00:01", "10.99.0.41"
        )

    run.assert_not_called()
    inspect.assert_not_called()


def test_remove_lease_command_failure(removal_system):
    import subprocess

    _, run, inspect = removal_system

    run.side_effect = subprocess.CalledProcessError(1, ["ip"])

    with pytest.raises(subprocess.CalledProcessError):
        dhcp_client.remove_lease(
            "eth0", "02:00:00:00:00:01", "10.99.0.41"
        )

    inspect.assert_not_called()


def test_remove_lease_address_still_present(removal_system):
    _, _, inspect = removal_system

    inspect.return_value = [{
        "ifname": "eth0",
        "addr_info": [{
            "family": "inet",
            "local": "10.99.0.41",
            "prefixlen": 24,
        }],
    }]

    with pytest.raises(RuntimeError, match="still present"):
        dhcp_client.remove_lease(
            "eth0", "02:00:00:00:00:01", "10.99.0.41"
        )


@pytest.mark.parametrize(
    "response",
    [
        [],
        [{"ifname": "eth1", "addr_info": []}],
        [{"ifname": "eth0"}, {"ifname": "eth1"}],
    ],
)
def test_remove_lease_invalid_interface_response(
    removal_system, response
):
    _, _, inspect = removal_system
    inspect.return_value = response

    with pytest.raises(RuntimeError, match="Unexpected interface"):
        dhcp_client.remove_lease(
            "eth0", "02:00:00:00:00:01", "10.99.0.41"
        )


def test_remove_lease_operation_order(removal_system):
    from unittest.mock import Mock

    verify, run, inspect = removal_system
    tracker = Mock()

    tracker.attach_mock(verify, "verify")
    tracker.attach_mock(run, "remove")
    tracker.attach_mock(inspect, "inspect")

    dhcp_client.remove_lease(
        "eth0", "02:00:00:00:00:01", "10.99.0.41"
    )

    assert [call[0] for call in tracker.mock_calls] == [
        "verify", "remove", "inspect"
    ]

@pytest.fixture
def relinquishment_system(monkeypatch, release_args):
    from unittest.mock import Mock

    transmit = Mock()
    remove = Mock()

    monkeypatch.setattr(dhcp_client, "release", transmit)
    monkeypatch.setattr(dhcp_client, "remove_lease", remove)

    return {"iface": "eth0", **release_args}, transmit, remove


def test_release_lease_success(relinquishment_system):
    args, transmit, remove = relinquishment_system

    result = dhcp_client.release_lease(**args)

    assert result == {
        "status": "released",
        "xid": args["xid"],
        "ip": args["client_ip"],
        "release_sent": True,
        "address_removed": True,
        "server_confirmed": False,
    }

    transmit.assert_called_once_with(**args)

    remove.assert_called_once_with(
        iface=args["iface"],
        mac=args["mac"],
        client_ip=args["client_ip"],
    )


def test_release_lease_operation_order(relinquishment_system):
    from unittest.mock import Mock

    args, transmit, remove = relinquishment_system

    tracker = Mock()
    tracker.attach_mock(transmit, "transmit")
    tracker.attach_mock(remove, "remove")

    dhcp_client.release_lease(**args)

    assert [call[0] for call in tracker.mock_calls] == [
        "transmit", "remove"
    ]


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, OSError, KeyboardInterrupt]
)
def test_release_lease_transmission_failure(
    relinquishment_system, error
):
    args, transmit, remove = relinquishment_system

    transmit.side_effect = error("Transmission failed")

    with pytest.raises(error):
        dhcp_client.release_lease(**args)

    remove.assert_not_called()


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, OSError, KeyboardInterrupt]
)
def test_release_lease_removal_failure(
    relinquishment_system, error
):
    args, transmit, remove = relinquishment_system

    remove.side_effect = error("Removal failed")

    with pytest.raises(error):
        dhcp_client.release_lease(**args)

    transmit.assert_called_once_with(**args)
    remove.assert_called_once()

@pytest.fixture
def rebind_args():
    return {
        "mac": "02:00:00:00:00:01",
        "xid": 123456789,
        "leased_ip": "10.99.0.41",
    }


def test_rebind_packet_layers(rebind_args):
    from scapy.all import Ether, IP, UDP, BOOTP, DHCP

    packet = dhcp_client.build_rebind(**rebind_args)

    for layer in (Ether, IP, UDP, BOOTP, DHCP):
        assert packet.haslayer(layer)


def test_rebind_ethernet_addresses(rebind_args):
    from scapy.all import Ether

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[Ether].src == rebind_args["mac"]
    assert packet[Ether].dst == "ff:ff:ff:ff:ff:ff"


def test_rebind_ip_addresses(rebind_args):
    from scapy.all import IP

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[IP].src == rebind_args["leased_ip"]
    assert packet[IP].dst == "255.255.255.255"


def test_rebind_udp_ports(rebind_args):
    from scapy.all import UDP

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[UDP].sport == 68
    assert packet[UDP].dport == 67


def test_rebind_bootp_fields(rebind_args):
    from scapy.all import BOOTP

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[BOOTP].op == 1
    assert packet[BOOTP].htype == 1
    assert packet[BOOTP].hlen == 6
    assert packet[BOOTP].xid == rebind_args["xid"]
    assert packet[BOOTP].ciaddr == rebind_args["leased_ip"]
    assert packet[BOOTP].yiaddr == "0.0.0.0"
    assert packet[BOOTP].flags == 0


def test_rebind_hardware_address(rebind_args):
    from scapy.all import BOOTP

    packet = dhcp_client.build_rebind(**rebind_args)

    expected = bytes.fromhex(
        rebind_args["mac"].replace(":", "")
    )

    assert packet[BOOTP].chaddr[:6] == expected


def test_rebind_dhcp_options(rebind_args):
    from scapy.all import DHCP

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[DHCP].options == [
        ("message-type", "request"),
        "end",
    ]


def test_rebind_serialization(rebind_args):
    from scapy.all import Ether, BOOTP, DHCP, IP

    packet = dhcp_client.build_rebind(**rebind_args)
    decoded = Ether(bytes(packet))

    options = dict(
        option for option in decoded[DHCP].options
        if isinstance(option, tuple)
    )

    assert options["message-type"] == 3
    assert "server_id" not in options
    assert "requested_addr" not in options
    assert decoded[BOOTP].ciaddr == rebind_args["leased_ip"]
    assert decoded[BOOTP].xid == rebind_args["xid"]
    assert decoded[IP].dst == "255.255.255.255"


@pytest.mark.parametrize(
    "field,value",
    [
        ("mac", ""),
        ("mac", "invalid"),
        ("mac", None),
        ("xid", -1),
        ("xid", 2**32),
        ("xid", True),
        ("xid", "123"),
        ("leased_ip", "invalid"),
        ("leased_ip", "256.0.0.1"),
        ("leased_ip", "2001:db8::1"),
    ],
)
def test_rebind_invalid_arguments(rebind_args, field, value):
    rebind_args[field] = value

    with pytest.raises(ValueError):
        dhcp_client.build_rebind(**rebind_args)


@pytest.mark.parametrize("xid", [0, 1, 2**32 - 1])
def test_rebind_xid_boundaries(rebind_args, xid):
    from scapy.all import BOOTP

    rebind_args["xid"] = xid

    packet = dhcp_client.build_rebind(**rebind_args)

    assert packet[BOOTP].xid == xid

@pytest.fixture
def rebinding_timer_system(monkeypatch):
    from scapy.all import BOOTP, DHCP

    monkeypatch.setattr(
        dhcp_client.time, "monotonic", lambda: 1000.0
    )

    def build_ack(options):
        return BOOTP(op=2) / DHCP(options=options + ["end"])

    return build_ack


@pytest.mark.parametrize(
    "elapsed,expected",
    [
        (0, 105),
        (30, 75),
        (60, 45),
        (90, 15),
        (104, 1),
        (105, 0),
        (110, 0),
        (119, 0),
    ],
)
def test_rebinding_delay(rebinding_timer_system, elapsed, expected):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
        ("renewal_time", 60),
        ("rebinding_time", 105),
    ])

    assert dhcp_client.calculate_rebinding_delay(
        ack, 1000.0 - elapsed
    ) == pytest.approx(expected)


@pytest.mark.parametrize(
    "timers,expected",
    [
        ([], 105),
        ([("renewal_time", 50)], 105),
        ([("rebinding_time", 100)], 100),
        ([("renewal_time", 40), ("rebinding_time", 90)], 90),
    ],
)
def test_rebinding_timer_defaults(
    rebinding_timer_system, timers, expected
):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
        *timers,
    ])

    assert dhcp_client.calculate_rebinding_delay(
        ack, 1000.0
    ) == pytest.approx(expected)


@pytest.mark.parametrize(
    "t1,t2",
    [
        (0, 105),
        (-1, 105),
        (60, 0),
        (60, -1),
        (60, 60),
        (90, 60),
        (60, 120),
        (60, 121),
        (120, 130),
        (True, 105),
        (60, True),
        ("60", 105),
        (60, "105"),
        (60.5, 105),
        (60, 105.5),
    ],
)
def test_invalid_rebinding_timers(rebinding_timer_system, t1, t2):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
        ("renewal_time", t1),
        ("rebinding_time", t2),
    ])

    with pytest.raises(ValueError):
        dhcp_client.calculate_rebinding_delay(ack, 1000.0)


@pytest.mark.parametrize(
    "lease_time", [0, -1, 121, True, "120", 120.5]
)
def test_rebinding_invalid_lease_duration(
    rebinding_timer_system, lease_time
):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", lease_time),
    ])

    with pytest.raises(ValueError):
        dhcp_client.calculate_rebinding_delay(ack, 1000.0)


@pytest.mark.parametrize("message_type", [1, 2, 3, 6, 7])
def test_rebinding_requires_ack(rebinding_timer_system, message_type):
    ack = rebinding_timer_system([
        ("message-type", message_type),
        ("lease_time", 120),
    ])

    with pytest.raises(ValueError, match="not a DHCPACK"):
        dhcp_client.calculate_rebinding_delay(ack, 1000.0)


@pytest.mark.parametrize("timestamp", [880.0, 879.0, 0.0])
def test_rebinding_expired_lease(rebinding_timer_system, timestamp):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
    ])

    with pytest.raises(RuntimeError, match="expired"):
        dhcp_client.calculate_rebinding_delay(ack, timestamp)


@pytest.mark.parametrize(
    "timestamp",
    [1001.0, float("inf"), float("-inf"), float("nan"), True, None, "900"],
)
def test_rebinding_invalid_timestamp(
    rebinding_timer_system, timestamp
):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
    ])

    with pytest.raises(ValueError):
        dhcp_client.calculate_rebinding_delay(ack, timestamp)


def test_rebinding_missing_lease_duration(rebinding_timer_system):
    ack = rebinding_timer_system([
        ("message-type", 5),
    ])

    with pytest.raises(ValueError, match="lease duration"):
        dhcp_client.calculate_rebinding_delay(ack, 1000.0)


def test_rebinding_missing_packet():
    with pytest.raises(ValueError, match="BOOTP and DHCP"):
        dhcp_client.calculate_rebinding_delay(None, 1000.0)


def test_rebinding_missing_dhcp_layer():
    from scapy.all import BOOTP

    with pytest.raises(ValueError, match="BOOTP and DHCP"):
        dhcp_client.calculate_rebinding_delay(BOOTP(), 1000.0)


def test_rebinding_conflicting_options(rebinding_timer_system):
    ack = rebinding_timer_system([
        ("message-type", 5),
        ("lease_time", 120),
        ("rebinding_time", 105),
        ("rebinding_time", 110),
    ])

    with pytest.raises(ValueError, match="conflicting"):
        dhcp_client.calculate_rebinding_delay(ack, 1000.0)

@pytest.fixture
def rebind_system(monkeypatch, rebind_args):
    from unittest.mock import Mock

    capture = Mock(return_value=[])
    matches = Mock(return_value=True)
    classify = Mock(return_value="ack")

    monkeypatch.setattr(dhcp_client, "_send_and_capture", capture)
    monkeypatch.setattr(dhcp_client, "_matches_lab_server", matches)
    monkeypatch.setattr(
        dhcp_client, "classify_request_response", classify
    )

    args = {
        "iface": "eth0",
        **rebind_args,
        "server_mac": "02:00:00:00:00:fe",
        "timeout": 3.0,
    }

    return args, capture, matches, classify


def test_rebind_transmission(rebind_system):
    from scapy.all import Ether, IP

    args, capture, _, _ = rebind_system

    dhcp_client.rebind(**args)

    capture.assert_called_once()

    kwargs = capture.call_args.kwargs
    packet = kwargs["pkt"]

    assert packet[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert packet[IP].dst == "255.255.255.255"
    assert kwargs["iface"] == "eth0"
    assert kwargs["expected_mac"] == args["mac"]
    assert kwargs["expected_cidr"] == "10.99.0.41/24"
    assert kwargs["timeout"] == 3.0


def test_rebind_ack(rebind_system):
    args, capture, matches, classify = rebind_system
    response = object()

    capture.return_value = [response]

    result = dhcp_client.rebind(**args)

    assert result["status"] == "ack"
    assert result["packet"] is response
    assert result["ip"] == args["leased_ip"]

    matches.assert_called_once_with(
        response, args["server_mac"]
    )

    _, chaddr = dhcp_client._validate_mac(args["mac"])

    classify.assert_called_once_with(
        response,
        xid=args["xid"],
        chaddr_bytes=chaddr,
        server_ip=str(dhcp_client.LAB_SERVER_IP),
        requested_ip=args["leased_ip"],
    )


def test_rebind_nak(rebind_system):
    args, capture, _, classify = rebind_system
    response = object()

    capture.return_value = [response]
    classify.return_value = "nak"

    result = dhcp_client.rebind(**args)

    assert result["status"] == "nak"
    assert result["packet"] is response
    assert result["ip"] is None


def test_rebind_timeout(rebind_system):
    args, _, matches, classify = rebind_system

    result = dhcp_client.rebind(**args)

    assert result["status"] == "timeout"
    assert result["packet"] is None
    assert result["ip"] is None

    matches.assert_not_called()
    classify.assert_not_called()


def test_rebind_rejects_unexpected_server(rebind_system):
    args, capture, matches, classify = rebind_system

    capture.return_value = [object()]
    matches.return_value = False

    result = dhcp_client.rebind(**args)

    assert result["status"] == "timeout"
    classify.assert_not_called()


def test_rebind_ignores_unrelated_response(rebind_system):
    args, capture, _, classify = rebind_system

    capture.return_value = [object()]
    classify.return_value = None

    result = dhcp_client.rebind(**args)

    assert result["status"] == "timeout"


def test_rebind_finds_valid_response(rebind_system):
    args, capture, matches, classify = rebind_system

    invalid_server = object()
    unrelated = object()
    valid_response = object()

    capture.return_value = [
        invalid_server, unrelated, valid_response
    ]

    matches.side_effect = [False, True, True]
    classify.side_effect = [None, "ack"]

    result = dhcp_client.rebind(**args)

    assert result["status"] == "ack"
    assert result["packet"] is valid_response
    assert matches.call_count == 3
    assert classify.call_count == 2


@pytest.mark.parametrize(
    "ip", ["10.99.0.10", "10.99.0.30", "10.99.0.50"]
)
def test_rebind_valid_pool(rebind_system, ip):
    args, capture, _, _ = rebind_system
    args["leased_ip"] = ip

    dhcp_client.rebind(**args)

    assert capture.call_args.kwargs["expected_cidr"] == f"{ip}/24"


@pytest.mark.parametrize(
    "ip",
    [
        "10.99.0.1",
        "10.99.0.9",
        "10.99.0.51",
        "10.99.1.20",
        "192.168.1.20",
        "invalid",
    ],
)
def test_rebind_invalid_pool(rebind_system, ip):
    args, capture, _, _ = rebind_system
    args["leased_ip"] = ip

    with pytest.raises(ValueError):
        dhcp_client.rebind(**args)

    capture.assert_not_called()


def test_rebind_invalid_server_mac(rebind_system):
    args, capture, _, _ = rebind_system
    args["server_mac"] = "invalid"

    with pytest.raises(ValueError):
        dhcp_client.rebind(**args)

    capture.assert_not_called()


def test_rebind_isolation_failure(rebind_system):
    args, capture, _, classify = rebind_system

    capture.side_effect = RuntimeError("Isolation failed")

    with pytest.raises(RuntimeError, match="Isolation failed"):
        dhcp_client.rebind(**args)

    classify.assert_not_called()


def test_rebind_capture_failure(rebind_system):
    args, capture, _, _ = rebind_system

    capture.side_effect = OSError("Capture failed")

    with pytest.raises(OSError, match="Capture failed"):
        dhcp_client.rebind(**args)


def test_rebind_lease_timestamp(rebind_system, monkeypatch):
    from types import SimpleNamespace

    args, _, _, _ = rebind_system

    monkeypatch.setattr(
        dhcp_client,
        "time",
        SimpleNamespace(monotonic=lambda: 1000.0),
    )

    result = dhcp_client.rebind(**args)

    assert result["lease_started_at"] == 1000.0

@pytest.fixture
def rebind_once_system(monkeypatch):
    from unittest.mock import Mock
    from types import SimpleNamespace
    from scapy.all import BOOTP, DHCP

    clock = [1000.0]

    def sleep(delay):
        clock[0] += delay

    mock_time = SimpleNamespace(
        monotonic=lambda: clock[0],
        sleep=Mock(side_effect=sleep),
    )

    ack = BOOTP(op=2, yiaddr="10.99.0.41") / DHCP(
        options=[
            ("message-type", 5),
            ("lease_time", 120),
            ("renewal_time", 60),
            ("rebinding_time", 105),
            "end",
        ]
    )

    response = ack.copy()

    rebind_mock = Mock(return_value={
        "status": "ack",
        "packet": response,
        "ip": "10.99.0.41",
        "lease_started_at": 1105.0,
    })

    extend = Mock()
    matches = Mock(return_value=True)

    monkeypatch.setattr(dhcp_client, "time", mock_time)
    monkeypatch.setattr(dhcp_client, "rebind", rebind_mock)
    monkeypatch.setattr(dhcp_client, "extend_lease", extend)
    monkeypatch.setattr(dhcp_client, "_matches_lab_server", matches)

    args = {
        "iface": "eth0",
        "mac": "02:00:00:00:00:01",
        "leased_ip": "10.99.0.41",
        "server_mac": "02:00:00:00:00:fe",
        "ack_packet": ack,
        "lease_started_at": 1000.0,
        "timeout": 3.0,
    }

    return args, clock, mock_time, rebind_mock, extend, matches


def test_rebind_once_success(rebind_once_system):
    args, _, mock_time, rebind_mock, extend, _ = rebind_once_system

    result = dhcp_client.rebind_once(**args)

    mock_time.sleep.assert_called_once_with(105.0)
    rebind_mock.assert_called_once()
    extend.assert_called_once()

    assert result["status"] == "ack"
    assert result["extended"] is True


@pytest.mark.parametrize(
    "elapsed,expected_delay",
    [(60, 45), (90, 15), (104, 1), (105, 0), (110, 0)],
)
def test_rebind_once_waiting(
    rebind_once_system, elapsed, expected_delay
):
    args, clock, mock_time, _, _, _ = rebind_once_system

    clock[0] += elapsed

    dhcp_client.rebind_once(**args)

    if expected_delay:
        mock_time.sleep.assert_called_once_with(expected_delay)
    else:
        mock_time.sleep.assert_not_called()


@pytest.mark.parametrize("status", ["nak", "timeout"])
def test_rebind_once_unsuccessful(rebind_once_system, status):
    args, _, _, rebind_mock, extend, _ = rebind_once_system

    rebind_mock.return_value = {
        "status": status,
        "packet": None,
        "ip": None,
        "lease_started_at": 1105.0,
    }

    result = dhcp_client.rebind_once(**args)

    assert result["status"] == status
    assert result["extended"] is False
    extend.assert_not_called()


def test_rebind_once_expired_lease(rebind_once_system):
    args, clock, _, rebind_mock, extend, _ = rebind_once_system

    clock[0] += 120

    with pytest.raises(RuntimeError, match="expired"):
        dhcp_client.rebind_once(**args)

    rebind_mock.assert_not_called()
    extend.assert_not_called()


def test_rebind_once_expiry_during_wait(rebind_once_system):
    args, clock, mock_time, rebind_mock, _, _ = rebind_once_system

    def oversleep(delay):
        clock[0] += delay + 20

    mock_time.sleep.side_effect = oversleep

    with pytest.raises(RuntimeError, match="expired"):
        dhcp_client.rebind_once(**args)

    rebind_mock.assert_not_called()


def test_rebind_once_limits_timeout(rebind_once_system):
    args, clock, _, rebind_mock, _, _ = rebind_once_system

    clock[0] += 118

    dhcp_client.rebind_once(**args)

    assert rebind_mock.call_args.kwargs["timeout"] == 2.0


def test_rebind_once_wrong_server(rebind_once_system):
    args, _, mock_time, rebind_mock, _, matches = rebind_once_system

    matches.return_value = False

    with pytest.raises(ValueError, match="laboratory server"):
        dhcp_client.rebind_once(**args)

    mock_time.sleep.assert_not_called()
    rebind_mock.assert_not_called()


def test_rebind_once_wrong_leased_ip(rebind_once_system):
    args, _, _, rebind_mock, _, _ = rebind_once_system

    args["leased_ip"] = "10.99.0.42"

    with pytest.raises(ValueError, match="leased IP"):
        dhcp_client.rebind_once(**args)

    rebind_mock.assert_not_called()


@pytest.mark.parametrize(
    "timeout", [0, -1, True, float("nan"), float("inf")]
)
def test_rebind_once_invalid_timeout(rebind_once_system, timeout):
    args, _, _, rebind_mock, _, _ = rebind_once_system

    args["timeout"] = timeout

    with pytest.raises(ValueError):
        dhcp_client.rebind_once(**args)

    rebind_mock.assert_not_called()


def test_rebind_once_extension_failure(rebind_once_system):
    args, _, _, _, extend, _ = rebind_once_system

    extend.side_effect = RuntimeError("Extension failed")

    with pytest.raises(RuntimeError, match="Extension failed"):
        dhcp_client.rebind_once(**args)


def test_rebind_once_transaction_id(rebind_once_system):
    args, _, _, rebind_mock, extend, _ = rebind_once_system

    result = dhcp_client.rebind_once(**args)

    assert result["xid"] == rebind_mock.call_args.kwargs["xid"]
    assert result["xid"] == extend.call_args.kwargs["expected_xid"]

@pytest.fixture
def renewal_transition_system(monkeypatch, rebind_once_system):
    from unittest.mock import Mock

    args = rebind_once_system[0].copy()
    args["server_ip"] = str(dhcp_client.LAB_SERVER_IP)

    renewal = Mock(return_value={
        "status": "ack",
        "extended": True,
    })

    rebinding = Mock(return_value={
        "status": "ack",
        "extended": True,
    })

    monkeypatch.setattr(dhcp_client, "renew_once", renewal)
    monkeypatch.setattr(dhcp_client, "rebind_once", rebinding)
    monkeypatch.setattr(dhcp_client, "remove_lease", Mock())
    monkeypatch.setattr(dhcp_client, "verify_lease_expired",Mock(return_value=True),
)
    return args, renewal, rebinding


@pytest.mark.parametrize("status", ["ack", "nak"])
def test_no_rebinding_after_renewal_response(
    renewal_transition_system, status
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": status,
        "extended": status == "ack",
    }

    result = dhcp_client.renew_with_rebinding(**args)

    assert result["renewal"] == renewal.return_value
    assert result["rebinding"] is None

    renewal.assert_called_once_with(**args)
    rebinding.assert_not_called()


@pytest.mark.parametrize("status", ["ack", "nak", "timeout"])
def test_rebinding_after_renewal_timeout(
    renewal_transition_system, status
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "timeout",
        "extended": False,
    }

    rebinding.return_value = {
        "status": status,
        "extended": status == "ack",
    }

    result = dhcp_client.renew_with_rebinding(**args)

    assert result["renewal"] == renewal.return_value
    assert result["rebinding"] == rebinding.return_value

    expected = args.copy()
    expected.pop("server_ip")

    rebinding.assert_called_once_with(**expected)


def test_rebinding_preserves_original_lease(
    renewal_transition_system
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "timeout",
        "lease_started_at": 1060.0,
        "extended": False,
    }

    dhcp_client.renew_with_rebinding(**args)

    passed = rebinding.call_args.kwargs

    assert passed["ack_packet"] is args["ack_packet"]
    assert passed["lease_started_at"] == args["lease_started_at"]
    assert passed["server_mac"] == args["server_mac"]


def test_renewal_transition_order(renewal_transition_system):
    from unittest.mock import Mock

    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "timeout",
        "extended": False,
    }

    tracker = Mock()
    tracker.attach_mock(renewal, "renewal")
    tracker.attach_mock(rebinding, "rebinding")

    dhcp_client.renew_with_rebinding(**args)

    assert [call[0] for call in tracker.mock_calls] == [
        "renewal", "rebinding"
    ]


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, KeyboardInterrupt]
)
def test_renewal_transition_failure(
    renewal_transition_system, error
):
    args, renewal, rebinding = renewal_transition_system

    renewal.side_effect = error("Renewal failed")

    with pytest.raises(error):
        dhcp_client.renew_with_rebinding(**args)

    rebinding.assert_not_called()


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, KeyboardInterrupt]
)
def test_rebinding_transition_failure(
    renewal_transition_system, error
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "timeout",
        "extended": False,
    }

    rebinding.side_effect = error("Rebinding failed")

    with pytest.raises(error):
        dhcp_client.renew_with_rebinding(**args)

@pytest.mark.parametrize(
    "renewal_status,rebinding_status,expected_removal",
    [
        ("ack", None, False),
        ("nak", None, True),
        ("timeout", "ack", False),
        ("timeout", "nak", True),
        ("timeout", "timeout", False),
    ],
)
def test_nak_recovery(
    renewal_transition_system,
    renewal_status,
    rebinding_status,
    expected_removal,
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": renewal_status,
        "extended": renewal_status == "ack",
    }

    rebinding.return_value = {
        "status": rebinding_status,
        "extended": rebinding_status == "ack",
    }

    result = dhcp_client.renew_with_rebinding(**args)

    assert result["address_removed"] is expected_removal

    if expected_removal:
        dhcp_client.remove_lease.assert_called_once_with(
            iface=args["iface"],
            mac=args["mac"],
            client_ip=args["leased_ip"],
        )
    else:
        dhcp_client.remove_lease.assert_not_called()


def test_nak_removal_failure(renewal_transition_system):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "nak",
        "extended": False,
    }

    dhcp_client.remove_lease.side_effect = RuntimeError(
        "Address removal failed"
    )

    with pytest.raises(RuntimeError, match="Address removal failed"):
        dhcp_client.renew_with_rebinding(**args)

    rebinding.assert_not_called()

@pytest.fixture
def expiration_system(monkeypatch):
    from unittest.mock import Mock

    inspect = Mock(return_value=[{
        "ifname": "eth0",
        "address": "02:00:00:00:00:01",
        "addr_info": [],
    }])

    monkeypatch.setattr(dhcp_client, "_run_ip_json", inspect)

    args = {
        "iface": "eth0",
        "mac": "02:00:00:00:00:01",
        "leased_ip": "10.99.0.41",
    }

    return args, inspect


def test_expired_lease_absent(expiration_system):
    args, inspect = expiration_system

    assert dhcp_client.verify_lease_expired(**args) is True

    inspect.assert_called_once_with(
        ["ip", "-j", "addr", "show", "dev", "eth0"]
    )


def test_expired_lease_still_present(expiration_system):
    args, inspect = expiration_system

    inspect.return_value[0]["addr_info"] = [{
        "family": "inet",
        "local": "10.99.0.41",
        "prefixlen": 24,
    }]

    assert dhcp_client.verify_lease_expired(**args) is False


def test_expired_lease_ipv6_only(expiration_system):
    args, inspect = expiration_system

    inspect.return_value[0]["addr_info"] = [{
        "family": "inet6",
        "local": "fe80::349e:48ff:fedd:4e00",
        "prefixlen": 64,
    }]

    assert dhcp_client.verify_lease_expired(**args) is True


def test_expired_lease_different_ipv4(expiration_system):
    args, inspect = expiration_system

    inspect.return_value[0]["addr_info"] = [{
        "family": "inet",
        "local": "10.99.0.42",
        "prefixlen": 24,
    }]

    assert dhcp_client.verify_lease_expired(**args) is True


def test_expired_lease_multiple_addresses(expiration_system):
    args, inspect = expiration_system

    inspect.return_value[0]["addr_info"] = [
        {"family": "inet6", "local": "fe80::1"},
        {"family": "inet", "local": "10.99.0.42"},
        {"family": "inet", "local": "10.99.0.41"},
    ]

    assert dhcp_client.verify_lease_expired(**args) is False


@pytest.mark.parametrize(
    "response",
    [
        [],
        [None],
        ["invalid"],
        [{}, {}],
    ],
)
def test_expiration_invalid_interface_response(
    expiration_system, response
):
    args, inspect = expiration_system
    inspect.return_value = response

    with pytest.raises(RuntimeError, match="Unexpected interface"):
        dhcp_client.verify_lease_expired(**args)


def test_expiration_wrong_interface(expiration_system):
    args, inspect = expiration_system
    inspect.return_value[0]["ifname"] = "eth1"

    with pytest.raises(RuntimeError, match="interface name"):
        dhcp_client.verify_lease_expired(**args)


@pytest.mark.parametrize(
    "mac", ["00:11:22:33:44:55", None, 123, ""]
)
def test_expiration_mac_mismatch(expiration_system, mac):
    args, inspect = expiration_system
    inspect.return_value[0]["address"] = mac

    with pytest.raises(RuntimeError, match="MAC mismatch"):
        dhcp_client.verify_lease_expired(**args)


@pytest.mark.parametrize("value", [None, {}, "invalid", 123])
def test_expiration_invalid_address_information(
    expiration_system, value
):
    args, inspect = expiration_system
    inspect.return_value[0]["addr_info"] = value

    with pytest.raises(RuntimeError, match="address information"):
        dhcp_client.verify_lease_expired(**args)


@pytest.mark.parametrize("entry", [None, "invalid", 123])
def test_expiration_malformed_address_entry(
    expiration_system, entry
):
    args, inspect = expiration_system
    inspect.return_value[0]["addr_info"] = [entry]

    with pytest.raises(RuntimeError, match="Malformed address"):
        dhcp_client.verify_lease_expired(**args)


@pytest.mark.parametrize("local", [None, 123, []])
def test_expiration_invalid_ipv4_entry(expiration_system, local):
    args, inspect = expiration_system

    inspect.return_value[0]["addr_info"] = [{
        "family": "inet",
        "local": local,
    }]

    with pytest.raises(RuntimeError, match="Invalid IPv4"):
        dhcp_client.verify_lease_expired(**args)


@pytest.mark.parametrize(
    "ip",
    ["10.99.0.9", "10.99.0.51", "192.168.1.1", "invalid"],
)
def test_expiration_invalid_lease_ip(expiration_system, ip):
    args, inspect = expiration_system
    args["leased_ip"] = ip

    with pytest.raises(ValueError):
        dhcp_client.verify_lease_expired(**args)

    inspect.assert_not_called()


def test_expiration_inspection_failure(expiration_system):
    args, inspect = expiration_system

    inspect.side_effect = RuntimeError("Inspection failed")

    with pytest.raises(RuntimeError, match="Inspection failed"):
        dhcp_client.verify_lease_expired(**args)

@pytest.mark.parametrize("address_absent", [True, False])
def test_expiration_after_rebinding_timeout(
    renewal_transition_system, address_absent
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": "timeout",
        "extended": False,
    }

    rebinding.return_value = {
        "status": "timeout",
        "extended": False,
    }

    dhcp_client.verify_lease_expired.return_value = address_absent

    result = dhcp_client.renew_with_rebinding(**args)

    assert result["expiration"] == {
        "status": (
            "expired" if address_absent else "address_still_present"
        ),
        "ip": args["leased_ip"],
        "address_absent": address_absent,
    }

    dhcp_client.verify_lease_expired.assert_called_once_with(
        iface=args["iface"],
        mac=args["mac"],
        leased_ip=args["leased_ip"],
    )

    dhcp_client.remove_lease.assert_not_called()


@pytest.mark.parametrize(
    "renewal_status,rebinding_status",
    [
        ("ack", None),
        ("nak", None),
        ("timeout", "ack"),
        ("timeout", "nak"),
    ],
)
def test_expiration_not_required(
    renewal_transition_system,
    renewal_status,
    rebinding_status,
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {
        "status": renewal_status,
        "extended": renewal_status == "ack",
    }

    rebinding.return_value = {
        "status": rebinding_status,
        "extended": rebinding_status == "ack",
    }

    result = dhcp_client.renew_with_rebinding(**args)

    assert result["expiration"] is None
    dhcp_client.verify_lease_expired.assert_not_called()


@pytest.mark.parametrize(
    "elapsed,expected_wait",
    [(108, 12), (119, 1), (120, 0), (125, 0)],
)
def test_expiration_waiting_period(
    renewal_transition_system,
    rebind_once_system,
    elapsed,
    expected_wait,
):
    args, renewal, rebinding = renewal_transition_system
    _, clock, mock_time, _, _, _ = rebind_once_system

    clock[0] = args["lease_started_at"] + elapsed

    renewal.return_value = {
        "status": "timeout",
        "extended": False,
    }

    rebinding.return_value = {
        "status": "timeout",
        "extended": False,
    }

    dhcp_client.renew_with_rebinding(**args)

    if expected_wait:
        mock_time.sleep.assert_called_once_with(expected_wait)
    else:
        mock_time.sleep.assert_not_called()

    dhcp_client.verify_lease_expired.assert_called_once()


def test_expiration_verification_failure(
    renewal_transition_system,
):
    args, renewal, rebinding = renewal_transition_system

    renewal.return_value = {"status": "timeout"}
    rebinding.return_value = {"status": "timeout"}

    dhcp_client.verify_lease_expired.side_effect = RuntimeError(
        "Verification failed"
    )

    with pytest.raises(RuntimeError, match="Verification failed"):
        dhcp_client.renew_with_rebinding(**args)

@pytest.fixture
def client_cli_system(monkeypatch):
    from unittest.mock import Mock

    mac = "02:00:00:00:00:01"
    server_mac = "02:00:00:00:00:fe"
    leased_ip = "10.99.0.41"
    packet = Mock()

    mocks = {
        "get_if_hwaddr": Mock(return_value=mac),
        "discover": Mock(return_value=[]),
        "_select_valid_offer": Mock(
            return_value=(packet, leased_ip, "10.99.0.1")
        ),
        "request": Mock(return_value={
            "status": "ack",
            "packet": packet,
            "ip": leased_ip,
            "lease_started_at": 1000.0,
        }),
        "apply_lease": Mock(),
        "renew_once": Mock(return_value={
            "status": "ack",
            "xid": 123,
            "ip": leased_ip,
            "extended": True,
            "packet": packet,
        }),
        "renew_with_rebinding": Mock(),
        "release_lease": Mock(return_value={
            "status": "released",
        }),
        "remove_lease": Mock(),
        "_packet_record": Mock(return_value={}),
        "_current_namespace": Mock(return_value="client1"),
    }

    for name, mock in mocks.items():
        monkeypatch.setattr(dhcp_client, name, mock)

    def run(flags):
        monkeypatch.setattr(
            dhcp_client.sys,
            "argv",
            ["dhcp_client.py", "--server-mac", server_mac, *flags],
        )
        dhcp_client.main()

    return run, mocks


@pytest.mark.parametrize(
    "flags,renew_expected,release_expected",
    [
        ([], False, False),
        (["--renew-once"], True, False),
        (["--release-after"], False, True),
        (["--renew-once", "--release-after"], True, True),
    ],
)
def test_client_cli_execution(
    client_cli_system, flags, renew_expected, release_expected
):
    run, mocks = client_cli_system

    run(flags)

    mocks["apply_lease"].assert_called_once()

    assert mocks["renew_once"].called == renew_expected
    assert mocks["release_lease"].called == release_expected

    mocks["renew_with_rebinding"].assert_not_called()


@pytest.mark.parametrize(
    "status,release_expected",
    [
        ("ack", True),
        ("nak", False),
        ("timeout", False),
    ],
)
def test_client_cli_rebinding_outcome(
    client_cli_system, status, release_expected, capsys
):
    import json

    run, mocks = client_cli_system

    renewal = {
        "status": "timeout",
        "xid": 123,
        "ip": None,
        "extended": False,
        "packet": None,
    }

    rebinding = {
        "status": status,
        "xid": 456,
        "ip": "10.99.0.41" if status == "ack" else None,
        "extended": status == "ack",
        "packet": None,
    }

    mocks["renew_with_rebinding"].return_value = {
        "renewal": renewal,
        "rebinding": rebinding,
        "expiration": None,
        "address_removed": status == "nak",
    }

    run([
        "--renew-once",
        "--rebind-on-timeout",
        "--release-after",
    ])

    result = json.loads(capsys.readouterr().out)

    assert result["renewal"]["status"] == "timeout"
    assert result["rebinding"]["status"] == status
    assert result["address_removed"] == (status == "nak")

    assert mocks["release_lease"].called == release_expected

    mocks["renew_once"].assert_not_called()
    mocks["renew_with_rebinding"].assert_called_once()


def test_client_cli_invalid_rebinding(client_cli_system):
    run, mocks = client_cli_system

    with pytest.raises(SystemExit) as exc:
        run(["--rebind-on-timeout"])

    assert exc.value.code == 2

    mocks["discover"].assert_not_called()


def test_client_cli_standalone_nak(client_cli_system):
    run, mocks = client_cli_system

    mocks["renew_once"].return_value = {
        "status": "nak",
        "xid": 123,
        "ip": None,
        "extended": False,
        "packet": None,
    }

    run(["--renew-once", "--release-after"])

    mocks["remove_lease"].assert_called_once_with(
        iface="eth0",
        mac="02:00:00:00:00:01",
        client_ip="10.99.0.41",
    )

    mocks["release_lease"].assert_not_called()