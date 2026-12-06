import ipaddress
from decimal import Decimal, InvalidOperation
from scapy.all import BOOTP, DHCP, IP, UDP


DHCP_MESSAGE_TYPES = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "Ack",
    6: "Nak",
    7: "Release",
    8: "Inform",
}


def normalize_message_type(value: int) -> str | dict:
    if type(value) is not int:
        raise ValueError("DHCP message type must be an integer.")

    if not 0 <= value <= 255:
        raise ValueError("DHCP message type must be between 0 and 255.")

    return DHCP_MESSAGE_TYPES.get(value, {"Unknown": value})


def extract_dhcp_options(packet) -> dict:
    if not packet.haslayer(DHCP):
        raise ValueError("Packet does not contain a DHCP layer.")

    options = {}

    for option in packet[DHCP].options:
        if not isinstance(option, tuple) or len(option) != 2:
            continue

        name, value = option

        if name in ("pad", "end"):
            continue

        if name in options and options[name] != value:
            raise ValueError(f"Conflicting DHCP option: {name}")

        options[name] = value

    return options


def normalize_timestamp(packet) -> int:
    try:
        timestamp = Decimal(str(packet.time))
    except (InvalidOperation, AttributeError, ValueError, TypeError) as exc:
        raise ValueError("Invalid packet timestamp.") from exc

    if not timestamp.is_finite() or timestamp < 0:
        raise ValueError("Timestamp must be finite and non-negative.")

    if timestamp >= Decimal(2**64) / 1000:
        raise ValueError("Timestamp exceeds Rust u64 range.")

    result = int(timestamp * 1000)

    if not 0 <= result <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("Timestamp exceeds Rust u64 range.")

    return result


def normalize_ipv4(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("IPv4 address must be a string.")

    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {value!r}") from exc


def normalize_client_mac(packet) -> list[int]:
    if not packet.haslayer(BOOTP):
        raise ValueError("Packet does not contain a BOOTP layer.")

    bootp = packet[BOOTP]

    if bootp.htype != 1 or bootp.hlen != 6:
        raise ValueError("Unsupported hardware address type or length.")

    if not isinstance(bootp.chaddr, (bytes, bytearray)):
        raise ValueError("Invalid BOOTP client hardware address.")

    raw_mac = bytes(bootp.chaddr)[:6]

    if len(raw_mac) != 6:
        raise ValueError("Invalid client MAC address length.")

    return list(raw_mac)


def normalize_u32(value: int) -> int:
    if type(value) is not int:
        raise ValueError("Value must be an integer.")

    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("Value exceeds unsigned 32-bit range.")

    return value


def normalize_optional_u32(value: int | None) -> int | None:
    if value is None:
        return None

    return normalize_u32(value)


def normalize_optional_ipv4(value: str | None) -> str | None:
    if value is None:
        return None

    return normalize_ipv4(value)


def normalize_packet(packet) -> dict:
    for layer in (IP, UDP, BOOTP, DHCP):
        if not packet.haslayer(layer):
            raise ValueError(f"Missing required layer: {layer.__name__}")

    bootp = packet[BOOTP]
    ip = packet[IP]
    options = extract_dhcp_options(packet)

    result = {
        "timestamp_ms": normalize_timestamp(packet),
        "xid": normalize_u32(bootp.xid),
        "message_type": normalize_message_type(
            options.get("message-type")
        ),
        "client_mac": normalize_client_mac(packet),
        "ciaddr": normalize_ipv4(bootp.ciaddr),
        "yiaddr": normalize_ipv4(bootp.yiaddr),
        "server_id": normalize_optional_ipv4(options.get("server_id")),
        "lease_time": normalize_optional_u32(options.get("lease_time")),
        "source_ip": normalize_ipv4(ip.src),
        "destination_ip": normalize_ipv4(ip.dst),
        "requested_ip": normalize_optional_ipv4(options.get("requested_addr")),
        "renewal_time": normalize_optional_u32(options.get("renewal_time")),
        "rebinding_time": normalize_optional_u32(options.get("rebinding_time")),
    }
    for option_name, result_name in (("subnet_mask", "subnet_mask"),
                                     ("router", "routers"),
                                     ("name_server", "dns_servers")):
        for option in packet[DHCP].options:
            if not isinstance(option, tuple) or not option or option[0] != option_name:
                continue
            values = option[1:]
            if len(values) == 1 and isinstance(values[0], (list, tuple)):
                values = values[0]
            if values and all(isinstance(value, str) for value in values):
                normalized = [normalize_ipv4(value) for value in values]
                if result_name == "subnet_mask" and len(normalized) == 1:
                    result[result_name] = normalized[0]
                elif result_name != "subnet_mask" and len(normalized) <= 16:
                    result[result_name] = normalized
            break
    if bootp.giaddr != "0.0.0.0":
        result["giaddr"] = normalize_ipv4(bootp.giaddr)
    if bootp.hops:
        result["hops"] = normalize_u32(bootp.hops)
    if any(isinstance(option, tuple) and option and option[0] in (
        82, "relay_agent_Information", "relay_agent_information"
    ) for option in packet[DHCP].options):
        result["relay_agent_option"] = True
    return result


def normalize_packets(packets) -> dict:
    normalized = []
    errors = []

    for index, packet in enumerate(packets):
        try:
            normalized.append(normalize_packet(packet))
        except ValueError as exc:
            errors.append({
                "packet_index": index,
                "error": str(exc),
            })

    return {
        "packets": normalized,
        "errors": errors,
        "total_packets": len(normalized) + len(errors),
        "normalized_count": len(normalized),
        "rejected_count": len(errors),
    }