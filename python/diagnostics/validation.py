"""Bound and canonicalize untrusted, offline diagnostic inputs."""
import ipaddress
import json
from typing import Any

from python.integration.diagnostic_runner import validate_report

MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 10_000
MAX_CAPTURE_FRAMES = 50_000
MAX_TIMESTAMP = 2**53 - 1
MAX_U32 = 2**32 - 1
MESSAGE_TYPES = frozenset(("Discover", "Offer", "Request", "Decline", "Ack", "Nak", "Release", "Inform"))


def uint(value: Any, maximum: int, name: str) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"Invalid {name}.")
    return value


def ipv4(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError(f"Invalid {name}.")
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValueError(f"Invalid {name}.") from exc


def mac(value: Any) -> list[int]:
    if not isinstance(value, list) or len(value) != 6:
        raise ValueError("Invalid MAC address.")
    return [uint(part, 255, "MAC octet") for part in value]


def vlan_stack(value: Any) -> list[int]:
    if not isinstance(value, list) or len(value) > 4:
        raise ValueError("Invalid VLAN stack.")
    return [uint(tag, 4095, "VLAN ID") for tag in value]


def canonical_packet(packet: dict) -> dict:
    if not isinstance(packet, dict):
        raise ValueError("Invalid packet structure.")
    message = packet.get("message_type")
    if isinstance(message, str) and message in MESSAGE_TYPES:
        pass
    elif isinstance(message, dict) and set(message) == {"Unknown"}:
        message = {"Unknown": uint(message["Unknown"], 255, "message type")}
    else:
        raise ValueError("Invalid DHCP message type.")
    clean = {
        "timestamp_ms": uint(packet.get("timestamp_ms"), MAX_TIMESTAMP, "timestamp"),
        "xid": uint(packet.get("xid"), MAX_U32, "transaction ID"),
        "message_type": message,
        "client_mac": mac(packet.get("client_mac")),
    }
    for key in ("ciaddr", "yiaddr", "source_ip", "destination_ip"):
        clean[key] = ipv4(packet.get(key), key)
    for key in ("server_id", "requested_ip"):
        value = packet.get(key)
        clean[key] = None if value is None else ipv4(value, key)
    for key in ("lease_time", "renewal_time", "rebinding_time"):
        value = packet.get(key)
        clean[key] = None if value is None else uint(value, MAX_U32, key)
    if "giaddr" in packet:
        clean["giaddr"] = ipv4(packet["giaddr"], "relay address")
    if "hops" in packet:
        clean["hops"] = uint(packet["hops"], 255, "hop count")
    if "relay_agent_option" in packet:
        if type(packet["relay_agent_option"]) is not bool:
            raise ValueError("Invalid relay-agent option indicator.")
        clean["relay_agent_option"] = packet["relay_agent_option"]
    if "vlans" in packet:
        clean["vlans"] = vlan_stack(packet["vlans"])
    if "capture_index" in packet:
        clean["capture_index"] = uint(packet["capture_index"], MAX_CAPTURE_FRAMES - 1, "capture index")
    if "subnet_mask" in packet:
        clean["subnet_mask"] = ipv4(packet["subnet_mask"], "subnet mask")
    for key in ("routers", "dns_servers"):
        if key in packet:
            values = packet[key]
            if not isinstance(values, list) or len(values) > 16:
                raise ValueError(f"Invalid {key} list.")
            clean[key] = [ipv4(value, key) for value in values]
    return clean


def canonical_arp(observation: dict) -> dict:
    if not isinstance(observation, dict):
        raise ValueError("Invalid ARP observation.")
    op = uint(observation.get("operation"), 2, "ARP operation")
    if op not in (1, 2):
        raise ValueError("Unsupported ARP operation.")
    clean = {
        "timestamp_ms": uint(observation.get("timestamp_ms"), MAX_TIMESTAMP, "ARP timestamp"),
        "operation": op,
        "sender_ip": ipv4(observation.get("sender_ip"), "ARP sender IP"),
        "sender_mac": mac(observation.get("sender_mac")),
        "target_ip": ipv4(observation.get("target_ip"), "ARP target IP"),
        "vlans": vlan_stack(observation.get("vlans", [])),
    }
    if "capture_index" in observation:
        clean["capture_index"] = uint(observation["capture_index"], MAX_CAPTURE_FRAMES - 1, "capture index")
    return clean


def canonical_report(report: Any) -> dict:
    validate_report(report)
    diagnostics = report["diagnostics"]
    normalization = diagnostics["normalization"]
    uint(diagnostics["captured_count"], MAX_PACKETS, "captured count")
    uint(diagnostics["dropped_count"], MAX_TIMESTAMP, "dropped count")
    clean_packets = [canonical_packet(packet) for packet in normalization["packets"]]
    errors = []
    for entry in normalization["errors"]:
        if not isinstance(entry, dict):
            raise ValueError("Invalid normalization error entry.")
        index = uint(entry.get("packet_index"), MAX_CAPTURE_FRAMES - 1, "packet index")
        errors.append({"packet_index": index, "error": "Packet could not be normalized."})
    arp = diagnostics.get("arp_observations", [])
    if not isinstance(arp, list) or len(arp) > MAX_PACKETS:
        raise ValueError("Invalid or oversized ARP observations.")
    return {
        "diagnostics": {
            "captured_count": diagnostics["captured_count"],
            "dropped_count": diagnostics["dropped_count"],
            "normalization": {
                "packets": clean_packets,
                "errors": errors,
                "total_packets": normalization["total_packets"],
                "normalized_count": normalization["normalized_count"],
                "rejected_count": normalization["rejected_count"],
            },
            "arp_observations": [canonical_arp(entry) for entry in arp],
        }
    }


def pool_bounds(start: str | None, end: str | None) -> tuple[int, int] | None:
    if start is None and end is None:
        return None
    if not start or not end:
        raise ValueError("Supply both pool start and pool end.")
    first = int(ipaddress.IPv4Address(ipv4(start, "pool start")))
    last = int(ipaddress.IPv4Address(ipv4(end, "pool end")))
    if last < first or last - first + 1 > 65_536:
        raise ValueError("Pool must contain between 1 and 65,536 addresses.")
    return first, last


def parse_json(raw: bytes) -> Any:
    if len(raw) > MAX_BODY_BYTES:
        raise ValueError("Input is too large.")

    def reject_constant(_: str):
        raise ValueError("Non-finite JSON numbers are not supported.")

    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key.")
            result[key] = value
        return result

    try:
        return json.loads(raw, parse_constant=reject_constant, object_pairs_hook=unique_keys)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("Invalid JSON input.") from exc
