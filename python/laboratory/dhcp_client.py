import argparse
import ipaddress
import json
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from scapy.all import (
    BOOTP, DHCP, AsyncSniffer, Ether,
    IP, UDP, get_if_hwaddr, sendp
)

_MAC_RE = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
CLIENT_NAMESPACES = frozenset({"client1", "client2"})
LAB_INTERFACES = frozenset({"eth0"})
DEFAULT_LEASE_TIME_SECONDS = 120
LAB_SUBNET = ipaddress.IPv4Network("10.99.0.0/24")
LAB_POOL_START = ipaddress.IPv4Address("10.99.0.10")
LAB_POOL_END = ipaddress.IPv4Address("10.99.0.50")
LAB_SERVER_IP = ipaddress.IPv4Address("10.99.0.1")
CAPTURED_OBSERVATIONS = []
COLLECT_OBSERVATIONS = False
MAX_CAPTURED_OBSERVATIONS = 10000
DROPPED_OBSERVATIONS = 0

def _validate_mac(mac: str) -> tuple[str, bytes]:
    if not isinstance(mac, str) or not _MAC_RE.fullmatch(mac):
        raise ValueError(f"Invalid MAC address: {mac!r}")

    normalized = mac.lower()
    return normalized, bytes.fromhex(normalized.replace(":", ""))

def start_observation_collection() -> None:
    global COLLECT_OBSERVATIONS, DROPPED_OBSERVATIONS

    CAPTURED_OBSERVATIONS.clear()
    DROPPED_OBSERVATIONS = 0
    COLLECT_OBSERVATIONS = True

def dropped_observations_count() -> int:
    return DROPPED_OBSERVATIONS


def stop_observation_collection() -> list:
    global COLLECT_OBSERVATIONS

    COLLECT_OBSERVATIONS = False
    observations = CAPTURED_OBSERVATIONS.copy()
    CAPTURED_OBSERVATIONS.clear()

    return observations

def _validate_xid(xid: int) -> int:
    if isinstance(xid, bool) or not isinstance(xid, int) or not (0 <= xid <= 0xFFFFFFFF):
        raise ValueError(f"Invalid transaction ID: {xid!r}")

    return xid


def _validate_ipv4(addr: str, label: str) -> str:
    if not isinstance(addr, str):
        raise ValueError(f"{label} must be an IPv4 string.")

    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError as exc:
        raise ValueError(f"Invalid {label}: {addr!r}") from exc

    if (
        ip.is_unspecified
        or ip.is_multicast
        or ip.is_loopback
        or ip == ipaddress.IPv4Address("255.255.255.255")
    ):
        raise ValueError(f"Disallowed {label}: {addr!r}")

    return str(ip)


def _format_mac(raw_chaddr: bytes) -> str:
    mac_bytes = bytes(raw_chaddr)[:6]
    if len(mac_bytes) != 6:
        raise ValueError("Invalid BOOTP chaddr length.")
    return ":".join(f"{b:02x}" for b in mac_bytes)


def build_discover(mac: str, xid: int):
    src_mac, chaddr = _validate_mac(mac)
    valid_xid = _validate_xid(xid)

    return (
        Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(
            op=1,
            htype=1,
            hlen=6,
            xid=valid_xid,
            flags=0x8000,
            chaddr=chaddr,
        )
        / DHCP(options=[
            ("message-type", "discover"),
            "end",
        ])
    )


def build_request(mac: str, xid: int, requested_ip: str, server_ip: str):
    src_mac, chaddr = _validate_mac(mac)
    valid_xid = _validate_xid(xid)
    requested_ip = _validate_ipv4(requested_ip, "requested_ip")
    server_ip = _validate_ipv4(server_ip, "server_ip")

    return (
        Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(
            op=1,
            htype=1,
            hlen=6,
            xid=valid_xid,
            flags=0x8000,
            ciaddr="0.0.0.0",
            chaddr=chaddr,
        )
        / DHCP(options=[
            ("message-type", "request"),
            ("requested_addr", requested_ip),
            ("server_id", server_ip),
            "end",
        ])
    )


def _run_ip_json(args: list[str]) -> list:
    res = subprocess.run(
        args, check=True, text=True, capture_output=True
    )

    data = json.loads(res.stdout)

    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected JSON structure: {args}")

    return data


def _current_namespace() -> str | None:
    res = subprocess.run(
        ["ip", "netns", "identify"],
        check=True,
        text=True,
        capture_output=True,
    )

    return res.stdout.strip() or None


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("Timeout must be numeric.")

    value = float(timeout)

    if not math.isfinite(value) or value <= 0:
        raise ValueError("Timeout must be finite and positive.")

    return value


def discover(iface: str, mac: str, xid: int, timeout: float = 3.0) -> list:
    pkt = build_discover(mac, xid)
    normalized_mac, chaddr_bytes = _validate_mac(mac)
    captured = _send_and_capture(
        pkt, iface, normalized_mac, timeout
    )
    return [
        pkt for pkt in captured
        if _is_matching_offer(pkt, xid, chaddr_bytes)
    ]


def request(
    iface: str,
    mac: str,
    xid: int,
    requested_ip: str,
    server_ip: str,
    timeout: float = 3.0,
    expected_server_mac: str | None = None,
):
    pkt = build_request(mac, xid, requested_ip, server_ip)
    normalized_mac, chaddr_bytes = _validate_mac(mac)
    valid_requested_ip = _validate_ipv4(requested_ip, "requested_ip")
    valid_server_ip = _validate_ipv4(server_ip, "server_ip")

    if expected_server_mac is not None:
        expected_server_mac, _ = _validate_mac(expected_server_mac)
        if ipaddress.IPv4Address(valid_server_ip) != LAB_SERVER_IP:
            raise ValueError("Unexpected laboratory server IP.")
        _validate_lab_cidr(f"{valid_requested_ip}/{LAB_SUBNET.prefixlen}")

    sent_at = time.monotonic()
    captured = _send_and_capture(pkt, iface, normalized_mac, timeout)

    for candidate in captured:
        if expected_server_mac is not None and not _matches_lab_server(candidate, expected_server_mac):
            continue
        verdict = classify_request_response(
            candidate,
            xid=xid,
            chaddr_bytes=chaddr_bytes,
            server_ip=valid_server_ip,
            requested_ip=valid_requested_ip,
        )
        if verdict == "ack":
            return {
                "status": "ack",
                "packet": candidate,
                "ip": valid_requested_ip,
                "lease_started_at": sent_at,
            }
        if verdict == "nak":
            return {
                "status": "nak",
                "packet": candidate,
                "ip": None,
                "lease_started_at": sent_at,
            }

    return {"status": "timeout", "packet": None, "ip": None, "lease_started_at": sent_at}


def _extract_dhcp_options(pkt) -> dict[str, object] | None:
    options: dict[str, object] = {}
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and len(opt) == 2:
            name, value = opt
            if isinstance(name, str):
                if name in options and options[name] != value:
                    return None
                options[name] = value
    return options


def _is_matching_bootp_reply(pkt, xid: int, chaddr_bytes: bytes) -> bool:
    if pkt is None or not pkt.haslayer(Ether) or not pkt.haslayer(IP) or not pkt.haslayer(UDP):
        return False
    if not pkt.haslayer(BOOTP) or not pkt.haslayer(DHCP):
        return False

    udp = pkt[UDP]
    if udp.sport != 67 or udp.dport != 68:
        return False

    bootp = pkt[BOOTP]
    if bootp.op != 2 or bootp.xid != xid:
        return False
    if bootp.htype != 1 or bootp.hlen != 6:
        return False
    if bytes(bootp.chaddr)[:6] != chaddr_bytes:
        return False

    return True


def _is_matching_offer(pkt, xid: int, chaddr_bytes: bytes) -> bool:
    if not _is_matching_bootp_reply(pkt, xid, chaddr_bytes):
        return False

    opts = _extract_dhcp_options(pkt)
    if opts is None:
        return False
    if opts.get("message-type") != 2:
        return False

    server_id = opts.get("server_id")
    yiaddr = pkt[BOOTP].yiaddr
    if not isinstance(server_id, str) or not isinstance(yiaddr, str):
        return False

    try:
        _validate_ipv4(server_id, "server_id")
        _validate_ipv4(yiaddr, "yiaddr")
    except ValueError:
        return False

    return True


def _select_valid_offer(offers: list) -> tuple[object, str, str] | None:
    for offer in offers:
        opts = _extract_dhcp_options(offer)
        if opts is None:
            continue
        raw_server_id = opts.get("server_id")
        raw_yiaddr = offer[BOOTP].yiaddr
        if not isinstance(raw_server_id, str) or not isinstance(raw_yiaddr, str):
            continue
        try:
            valid_server_ip = _validate_ipv4(raw_server_id, "server_id")
            valid_offered_ip = _validate_ipv4(raw_yiaddr, "yiaddr")
        except ValueError:
            continue
        return offer, valid_offered_ip, valid_server_ip
    return None


def classify_request_response(
    pkt,
    xid: int,
    chaddr_bytes: bytes,
    server_ip: str,
    requested_ip: str,
) -> str | None:
    if not isinstance(chaddr_bytes, (bytes, bytearray)) or len(chaddr_bytes) != 6:
        raise ValueError(f"chaddr_bytes must be 6 bytes, got {chaddr_bytes!r}")
    expected_server_ip = _validate_ipv4(server_ip, "server_ip")
    expected_requested_ip = _validate_ipv4(requested_ip, "requested_ip")
    expected_chaddr = bytes(chaddr_bytes)

    if not _is_matching_bootp_reply(pkt, xid, expected_chaddr):
        return None

    opts = _extract_dhcp_options(pkt)
    if opts is None:
        return None

    msg_type = opts.get("message-type")
    if msg_type not in (5, 6):
        return None

    server_id = opts.get("server_id")
    if not isinstance(server_id, str):
        return None
    try:
        actual_server_ip = _validate_ipv4(server_id, "server_id")
    except ValueError:
        return None
    if actual_server_ip != expected_server_ip:
        return None

    if msg_type == 5:
        yiaddr = pkt[BOOTP].yiaddr
        if not isinstance(yiaddr, str):
            return None
        try:
            actual_yiaddr = _validate_ipv4(yiaddr, "yiaddr")
        except ValueError:
            return None
        if actual_yiaddr != expected_requested_ip:
            return None
        return "ack"

    return "nak"


def build_renew(
    mac: str,
    xid: int,
    leased_ip: str,
    server_ip: str,
    server_mac: str,
):
    src_mac, chaddr = _validate_mac(mac)
    dst_mac, _ = _validate_mac(server_mac)
    valid_xid = _validate_xid(xid)
    valid_leased_ip = _validate_ipv4(leased_ip, "leased_ip")
    valid_server_ip = _validate_ipv4(server_ip, "server_ip")

    return (
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=valid_leased_ip, dst=valid_server_ip)
        / UDP(sport=68, dport=67)
        / BOOTP(
            op=1,
            htype=1,
            hlen=6,
            xid=valid_xid,
            flags=0x0000,
            ciaddr=valid_leased_ip,
            chaddr=chaddr,
        )
        / DHCP(
            options=[
                ("message-type", "request"),
                "end",
            ]
        )
    )
def _validate_lab_cidr(cidr: str, label: str = "expected_cidr") -> str:
    if not isinstance(cidr, str):
        raise ValueError(f"{label} must be a CIDR string, got {cidr!r}")
    try:
        iface_obj = ipaddress.IPv4Interface(cidr)
    except ValueError as exc:
        raise ValueError(f"Invalid {label} CIDR: {cidr!r}") from exc

    if "/" not in cidr:
        raise ValueError(f"{label} must include a prefix length: {cidr!r}")

    _validate_ipv4(str(iface_obj.ip), label)

    if iface_obj.network != LAB_SUBNET:
        raise ValueError(
            f"{label} subnet {iface_obj.network} is outside allowed lab subnet {LAB_SUBNET}."
        )
    if not (LAB_POOL_START <= iface_obj.ip <= LAB_POOL_END):
        raise ValueError(
            f"{label} IP {iface_obj.ip} is outside allowed lab pool {LAB_POOL_START}-{LAB_POOL_END}."
        )
    if (
        iface_obj.ip == iface_obj.network.network_address
        or iface_obj.ip == iface_obj.network.broadcast_address
    ):
        raise ValueError(f"{label} IP {iface_obj.ip} cannot be network or broadcast address.")

    return str(iface_obj)


def _verify_namespace_isolation(
    ns: str,
    iface: str,
    expected_cidr: str | None = None,
) -> None:
    valid_expected_cidr = (
        _validate_lab_cidr(expected_cidr, "expected_cidr")
        if expected_cidr is not None
        else None
    )

    interfaces = _run_ip_json(["ip", "-j", "addr", "show"])
    ifnames = {entry["ifname"] for entry in interfaces}

    if ifnames != {"lo", "eth0"}:
        raise RuntimeError(
            f"Unexpected interfaces in {ns}: {sorted(ifnames)}"
        )

    entry = next(
        item for item in interfaces if item["ifname"] == iface
    )

    if "UP" not in entry.get("flags", []):
        raise RuntimeError(f"Interface {iface} is not UP.")

    ipv4_cidrs: list[str] = []
    unexpected_addresses: list[dict] = []
    for addr in entry.get("addr_info", []):
        family = addr.get("family")
        if family == "inet":
            local = addr.get("local")
            prefixlen = addr.get("prefixlen")
            ipv4_cidrs.append(f"{local}/{prefixlen}")
        elif family == "inet6" and addr.get("scope") == "link":
            continue
        else:
            unexpected_addresses.append(addr)

    if unexpected_addresses:
        raise RuntimeError(
            f"Unexpected addresses on {iface}: {unexpected_addresses}"
        )

    if valid_expected_cidr is None:
        if ipv4_cidrs:
            raise RuntimeError(
                f"Unexpected IPv4 addresses on {iface} for initial acquisition: {ipv4_cidrs}"
            )
    else:
        if len(ipv4_cidrs) != 1 or ipv4_cidrs[0] != valid_expected_cidr:
            raise RuntimeError(
                f"Interface {iface} IPv4 configuration {ipv4_cidrs} does not match expected {valid_expected_cidr!r}."
            )

    for family in ("-4", "-6"):
        routes = _run_ip_json(
            ["ip", "-j", family, "route", "show"]
        )

        if any(route.get("dst") == "default" for route in routes):
            raise RuntimeError(
                f"Unexpected default route ({family}) in {ns}"
            )


def _verify_lab_target(
    iface: str,
    expected_mac: str,
    expected_cidr: str | None = None,
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("Root privileges required.")

    if iface not in LAB_INTERFACES:
        raise ValueError(f"Unauthorized interface: {iface!r}")

    ns = _current_namespace()

    if ns not in CLIENT_NAMESPACES:
        raise RuntimeError(f"Unauthorized namespace: {ns!r}")

    _verify_namespace_isolation(ns, iface, expected_cidr=expected_cidr)

    if get_if_hwaddr(iface).lower() != expected_mac:
        raise ValueError("Interface MAC address mismatch.")


def _send_and_capture(
    pkt,
    iface: str,
    expected_mac: str,
    timeout: float,
    expected_cidr: str | None = None,
) -> list:
    global DROPPED_OBSERVATIONS

    timeout = _validate_timeout(timeout)
    _verify_lab_target(iface, expected_mac, expected_cidr=expected_cidr)

    ready_event = threading.Event()

    sniffer = AsyncSniffer(
        iface=iface,
        filter="udp and port 67 and port 68",
        store=True,
        started_callback=ready_event.set,
    )

    sniffer.start()

    try:
        if not ready_event.wait(timeout=2.0):
            raise RuntimeError("Packet sniffer failed to become ready.")

        sendp(pkt, iface=iface, verbose=False)
        time.sleep(timeout)

    except BaseException:
        try:
            if sniffer.running and ready_event.is_set():
                sniffer.stop()
        except Exception:
            pass
        raise

    try:
        captured = sniffer.stop()
    except Exception as exc:
        raise RuntimeError("Packet capture failed.") from exc

    packets = list(captured) if captured else []

    if COLLECT_OBSERVATIONS:
        remaining = max(
            0, MAX_CAPTURED_OBSERVATIONS - len(CAPTURED_OBSERVATIONS)
        )

        retained = packets[:remaining]
        CAPTURED_OBSERVATIONS.extend(retained)

        DROPPED_OBSERVATIONS += len(packets) - len(retained)

    return packets



def _validate_lease_ack(
    iface: str,
    ack_packet,
    expected_xid: int,
    expected_mac: str,
    expected_server_ip: str,
    expected_ip: str,
    lease_started_at: float,
) -> tuple[str, str, int]:
    if not isinstance(iface, str) or iface not in LAB_INTERFACES:
        raise ValueError(f"Unauthorized interface: {iface!r}")

    if (
        ack_packet is None
        or not ack_packet.haslayer(BOOTP)
        or not ack_packet.haslayer(DHCP)
    ):
        raise ValueError("ACK packet must contain BOOTP and DHCP layers.")

    if (
        type(lease_started_at) not in (int, float)
        or not math.isfinite(float(lease_started_at))
    ):
        raise ValueError("Invalid lease_started_at timestamp.")

    valid_xid = _validate_xid(expected_xid)
    normalized_expected_mac, _ = _validate_mac(expected_mac)
    valid_expected_server_ip = _validate_ipv4(
        expected_server_ip, "expected_server_ip"
    )
    valid_expected_ip = _validate_ipv4(expected_ip, "expected_ip")

    bootp = ack_packet[BOOTP]

    if bootp.op != 2 or bootp.htype != 1 or bootp.hlen != 6:
        raise ValueError("ACK packet BOOTP header fields are invalid.")

    if bootp.xid != valid_xid:
        raise ValueError(
            f"ACK transaction ID {bootp.xid} does not match expected {valid_xid}."
        )

    ack_mac = _format_mac(bytes(bootp.chaddr))
    normalized_ack_mac, _ = _validate_mac(ack_mac)

    if normalized_ack_mac != normalized_expected_mac:
        raise ValueError(
            f"ACK client MAC {normalized_ack_mac!r} does not match "
            f"expected {normalized_expected_mac!r}."
        )

    opts = _extract_dhcp_options(ack_packet)

    if opts is None or opts.get("message-type") != 5:
        raise ValueError("Packet is not a valid DHCPACK.")

    server_id = opts.get("server_id")

    if not isinstance(server_id, str):
        raise ValueError(
            "Missing or invalid DHCP server identifier (option 54)."
        )

    valid_server_ip = _validate_ipv4(server_id, "server_id")

    if valid_server_ip != valid_expected_server_ip:
        raise ValueError(
            f"ACK server_id {valid_server_ip!r} does not match "
            f"expected {valid_expected_server_ip!r}."
        )

    assigned_ip_str = _validate_ipv4(bootp.yiaddr, "yiaddr")

    if assigned_ip_str != valid_expected_ip:
        raise ValueError(
            f"ACK yiaddr {assigned_ip_str!r} does not match "
            f"expected {valid_expected_ip!r}."
        )

    subnet_mask = opts.get("subnet_mask")

    if not isinstance(subnet_mask, str):
        raise ValueError(
            f"Missing or invalid subnet_mask in DHCPACK: {subnet_mask!r}"
        )

    try:
        iface_obj = ipaddress.IPv4Interface(
            (assigned_ip_str, subnet_mask)
        )
    except ValueError as exc:
        raise ValueError(
            f"Invalid IP/subnet mask combination "
            f"({assigned_ip_str!r}, {subnet_mask!r}): {exc}"
        ) from exc

    cidr = _validate_lab_cidr(str(iface_obj), "lease_cidr")

    raw_lease_time = opts.get("lease_time")

    if type(raw_lease_time) is not int:
        raise ValueError("Missing or invalid DHCP lease duration.")

    if raw_lease_time <= 0 or raw_lease_time > DEFAULT_LEASE_TIME_SECONDS:
        raise ValueError(
            f"Invalid lease lifetime {raw_lease_time}s for lab."
        )

    return normalized_ack_mac, cidr, raw_lease_time


def _apply_or_extend_lease_addr(
    subcommand: str,
    iface: str,
    ack_packet,
    expected_xid: int,
    expected_mac: str,
    expected_server_ip: str,
    expected_ip: str,
    lease_started_at: float,
    expected_cidr: str | None,
) -> None:
    if subcommand not in {"add", "change"}:
        raise ValueError(f"Unsupported address operation: {subcommand!r}")

    normalized_ack_mac, cidr, raw_lease_time = _validate_lease_ack(
        iface=iface,
        ack_packet=ack_packet,
        expected_xid=expected_xid,
        expected_mac=expected_mac,
        expected_server_ip=expected_server_ip,
        expected_ip=expected_ip,
        lease_started_at=lease_started_at,
    )

    if subcommand == "add" and expected_cidr is not None:
        raise ValueError("Initial acquisition must use an unconfigured interface.")

    if subcommand == "change":
        if expected_cidr is None:
            raise ValueError("Lease extension requires an existing CIDR.")

        if _validate_lab_cidr(expected_cidr) != cidr:
            raise ValueError("Renewed lease does not match existing CIDR.")

    if expected_cidr is None:
        _verify_lab_target(iface, normalized_ack_mac)
    else:
        _verify_lab_target(
            iface,
            normalized_ack_mac,
            expected_cidr=expected_cidr,
        )

    now = time.monotonic()

    if lease_started_at > now:
        raise ValueError("Lease timestamp cannot be in the future.")

    elapsed = now - float(lease_started_at)
    remaining_lft = math.floor(raw_lease_time - elapsed)

    if remaining_lft <= 0:
        raise RuntimeError(
            "DHCP lease already expired before configuration could be applied."
        )

    lft_str = str(remaining_lft)

    subprocess.run(
        [
            "ip",
            "addr",
            subcommand,
            cidr,
            "dev",
            iface,
            "valid_lft",
            lft_str,
            "preferred_lft",
            lft_str,
        ],
        check=True,
        text=True,
        capture_output=True,
    )

    addr_entries = _run_ip_json(
        ["ip", "-j", "-4", "addr", "show", "dev", iface]
    )

    configured_cidrs = {
        f"{addr.get('local')}/{addr.get('prefixlen')}"
        for entry in addr_entries
        if isinstance(entry, dict)
        for addr in entry.get("addr_info", [])
        if isinstance(addr, dict)
    }

    if cidr not in configured_cidrs:
        raise RuntimeError(
            f"Failed to verify {cidr} on {iface} "
            f"(found {sorted(configured_cidrs)})."
        )


def apply_lease(
    iface: str,
    ack_packet,
    expected_xid: int,
    expected_mac: str,
    expected_server_ip: str,
    expected_ip: str,
    lease_started_at: float,
) -> None:
    _apply_or_extend_lease_addr(
        subcommand="add",
        iface=iface,
        ack_packet=ack_packet,
        expected_xid=expected_xid,
        expected_mac=expected_mac,
        expected_server_ip=expected_server_ip,
        expected_ip=expected_ip,
        lease_started_at=lease_started_at,
        expected_cidr=None,
    )

def extend_lease(
    iface: str,
    ack_packet,
    expected_xid: int,
    expected_mac: str,
    expected_server_ip: str,
    expected_ip: str,
    lease_started_at: float,
) -> None:
    valid_ip = _validate_ipv4(expected_ip, "expected_ip")

    expected_cidr = _validate_lab_cidr(
        f"{valid_ip}/{LAB_SUBNET.prefixlen}",
        "expected_ip",
    )

    _apply_or_extend_lease_addr(
        subcommand="change",
        iface=iface,
        ack_packet=ack_packet,
        expected_xid=expected_xid,
        expected_mac=expected_mac,
        expected_server_ip=expected_server_ip,
        expected_ip=valid_ip,
        lease_started_at=lease_started_at,
        expected_cidr=expected_cidr,
    )

def _matches_lab_server(pkt, expected_server_mac: str) -> bool:
    if pkt is None or not all(pkt.haslayer(layer) for layer in (Ether, IP, DHCP)):
        return False
    normalized_server_mac, _ = _validate_mac(expected_server_mac)
    opts = _extract_dhcp_options(pkt)
    return (
        str(pkt[Ether].src).lower() == normalized_server_mac
        and pkt[IP].src == str(LAB_SERVER_IP)
        and opts is not None
        and opts.get("server_id") == str(LAB_SERVER_IP)
    )


def _packet_record(pkt) -> dict:
    return {
        "yiaddr": pkt[BOOTP].yiaddr,
        "source_ip": pkt[IP].src,
        "source_mac": pkt[Ether].src,
        "dhcp_options": [str(option) for option in pkt[DHCP].options],
    }

def calculate_renewal_delay(ack_packet, lease_started_at: float) -> float:
    if (
        ack_packet is None
        or not ack_packet.haslayer(BOOTP)
        or not ack_packet.haslayer(DHCP)
    ):
        raise ValueError("ACK packet must contain BOOTP and DHCP layers.")

    if (
        type(lease_started_at) not in (int, float)
        or not math.isfinite(float(lease_started_at))
    ):
        raise ValueError("Invalid lease_started_at timestamp.")

    opts = _extract_dhcp_options(ack_packet)
    if opts is None:
        raise ValueError("Invalid or conflicting DHCP options in ACK packet.")

    if opts.get("message-type") != 5:
        raise ValueError("Packet is not a DHCPACK.")

    raw_lease_time = opts.get("lease_time")
    if (
        type(raw_lease_time) is not int
        or not 0 < raw_lease_time <= DEFAULT_LEASE_TIME_SECONDS
    ):
        raise ValueError("Missing or invalid DHCP lease duration.")

    raw_renewal_time = opts.get("renewal_time")
    if raw_renewal_time is None:
        renewal_time: float = raw_lease_time * 0.5
    else:
        if type(raw_renewal_time) is not int:
            raise ValueError("Invalid DHCP renewal_time (T1) option.")
        renewal_time = float(raw_renewal_time)

    if not (0.0 < renewal_time < raw_lease_time):
        raise ValueError(
            f"Renewal time T1 ({renewal_time}) must be greater than 0 and less than lease_time ({raw_lease_time})."
        )

    now = time.monotonic()
    if lease_started_at > now:
        raise ValueError("Lease timestamp cannot be in the future.")
    elapsed = now - float(lease_started_at)
    if elapsed >= raw_lease_time:
        raise RuntimeError("DHCP lease has already expired.")
    return max(0.0, renewal_time - elapsed)



def renew(
    iface: str,
    mac: str,
    xid: int,
    leased_ip: str,
    server_ip: str,
    server_mac: str,
    timeout: float = 3.0,
) -> dict:
    pkt = build_renew(
        mac=mac,
        xid=xid,
        leased_ip=leased_ip,
        server_ip=server_ip,
        server_mac=server_mac,
    )
    normalized_mac, chaddr_bytes = _validate_mac(mac)
    normalized_server_mac, _ = _validate_mac(server_mac)
    valid_server_ip = _validate_ipv4(server_ip, "server_ip")
    if ipaddress.IPv4Address(valid_server_ip) != LAB_SERVER_IP:
        raise ValueError(
            f"Renewal server IP {valid_server_ip!r} does not match laboratory server {LAB_SERVER_IP}."
        )

    expected_cidr = _validate_lab_cidr(
        f"{leased_ip}/{LAB_SUBNET.prefixlen}",
        "leased_ip",
    )
    valid_leased_ip = str(ipaddress.IPv4Interface(expected_cidr).ip)

    sent_at = time.monotonic()
    captured = _send_and_capture(
        pkt=pkt,
        iface=iface,
        expected_mac=normalized_mac,
        timeout=timeout,
        expected_cidr=expected_cidr,
    )

    for candidate in captured:
        if not _matches_lab_server(candidate, normalized_server_mac):
            continue
        verdict = classify_request_response(
            candidate,
            xid=xid,
            chaddr_bytes=chaddr_bytes,
            server_ip=valid_server_ip,
            requested_ip=valid_leased_ip,
        )
        if verdict == "ack":
            return {
                "status": "ack",
                "packet": candidate,
                "ip": valid_leased_ip,
                "lease_started_at": sent_at,
            }
        if verdict == "nak":
            return {
                "status": "nak",
                "packet": candidate,
                "ip": None,
                "lease_started_at": sent_at,
            }

    return {
        "status": "timeout",
        "packet": None,
        "ip": None,
        "lease_started_at": sent_at,
    }
def rebind(
    iface: str,
    mac: str,
    xid: int,
    leased_ip: str,
    server_mac: str,
    timeout: float = 3.0,
) -> dict:
    pkt = build_rebind(
        mac=mac,
        xid=xid,
        leased_ip=leased_ip,
    )

    normalized_mac, chaddr_bytes = _validate_mac(mac)
    normalized_server_mac, _ = _validate_mac(server_mac)

    expected_cidr = _validate_lab_cidr(
        f"{leased_ip}/{LAB_SUBNET.prefixlen}",
        "leased_ip",
    )

    valid_leased_ip = str(ipaddress.IPv4Interface(expected_cidr).ip)

    sent_at = time.monotonic()

    captured = _send_and_capture(
        pkt=pkt,
        iface=iface,
        expected_mac=normalized_mac,
        timeout=timeout,
        expected_cidr=expected_cidr,
    )

    for candidate in captured:
        if not _matches_lab_server(candidate, normalized_server_mac):
            continue

        verdict = classify_request_response(
            candidate,
            xid=xid,
            chaddr_bytes=chaddr_bytes,
            server_ip=str(LAB_SERVER_IP),
            requested_ip=valid_leased_ip,
        )

        if verdict == "ack":
            return {
                "status": "ack",
                "packet": candidate,
                "ip": valid_leased_ip,
                "lease_started_at": sent_at,
            }

        if verdict == "nak":
            return {
                "status": "nak",
                "packet": candidate,
                "ip": None,
                "lease_started_at": sent_at,
            }

    return {
        "status": "timeout",
        "packet": None,
        "ip": None,
        "lease_started_at": sent_at,
    }

def renew_once(
    iface: str,
    mac: str,
    leased_ip: str,
    server_ip: str,
    server_mac: str,
    ack_packet,
    lease_started_at: float,
    timeout: float,
) -> dict:
    timeout = _validate_timeout(timeout)

    if (
        ack_packet is None
        or not ack_packet.haslayer(BOOTP)
        or not ack_packet.haslayer(DHCP)
    ):
        raise ValueError("ACK packet must contain BOOTP and DHCP layers.")

    if (
        type(lease_started_at) not in (int, float)
        or not math.isfinite(float(lease_started_at))
    ):
        raise ValueError("Invalid lease_started_at timestamp.")

    if not _matches_lab_server(ack_packet, server_mac):
        raise ValueError("Original ACK does not match laboratory server.")

    if ack_packet[BOOTP].yiaddr != leased_ip:
        raise ValueError("Original ACK does not match leased IP.")

    opts = _extract_dhcp_options(ack_packet)
    if opts is None:
        raise ValueError("Invalid or conflicting DHCP options in ACK packet.")

    raw_lease_time = opts.get("lease_time")
    if (
        type(raw_lease_time) is not int
        or not 0 < raw_lease_time <= DEFAULT_LEASE_TIME_SECONDS
    ):
        raise ValueError("Missing or invalid DHCP lease duration.")

    delay = calculate_renewal_delay(ack_packet, lease_started_at)

    if delay > 0.0:
        print(
            f"[DHCP] Waiting {delay:.1f} seconds until T1 renewal.",
            file=sys.stderr,
            flush=True,
    )
        time.sleep(delay)

    now = time.monotonic()
    if lease_started_at > now:
        raise ValueError("Lease timestamp cannot be in the future.")
    if (now - float(lease_started_at)) >= raw_lease_time:
        raise RuntimeError("DHCP lease expired before renewal could be sent.")

    renew_xid = secrets.randbits(32)
    renew_outcome = renew(
        iface=iface,
        mac=mac,
        xid=renew_xid,
        leased_ip=leased_ip,
        server_ip=server_ip,
        server_mac=server_mac,
        timeout=timeout,
    )

    extended = False
    resp_pkt = renew_outcome.get("packet")
    if renew_outcome.get("status") == "ack" and resp_pkt is not None:
        extend_lease(
            iface=iface,
            ack_packet=resp_pkt,
            expected_xid=renew_xid,
            expected_mac=mac,
            expected_server_ip=server_ip,
            expected_ip=leased_ip,
            lease_started_at=renew_outcome["lease_started_at"],
        )
        extended = True

    return {
        **renew_outcome,
        "xid": renew_xid,
        "extended": extended,
    }

def rebind_once(
    iface: str,
    mac: str,
    leased_ip: str,
    server_mac: str,
    ack_packet,
    lease_started_at: float,
    timeout: float,
) -> dict:
    timeout = _validate_timeout(timeout)

    delay = calculate_rebinding_delay(
        ack_packet, lease_started_at
    )

    if not _matches_lab_server(ack_packet, server_mac):
        raise ValueError("Original ACK does not match laboratory server.")

    if ack_packet[BOOTP].yiaddr != leased_ip:
        raise ValueError("Original ACK does not match leased IP.")

    opts = _extract_dhcp_options(ack_packet)
    lease_time = opts["lease_time"]

    if delay > 0.0:
        print(
            f"[DHCP] Waiting {delay:.1f} seconds until T2 rebinding.",
            file=sys.stderr,
            flush=True,
        )
        time.sleep(delay)

    remaining = lease_time - (
        time.monotonic() - lease_started_at
    )

    if remaining <= 0:
        raise RuntimeError("DHCP lease expired before rebinding.")

    rebind_xid = secrets.randbits(32)

    outcome = rebind(
        iface=iface,
        mac=mac,
        xid=rebind_xid,
        leased_ip=leased_ip,
        server_mac=server_mac,
        timeout=min(timeout, remaining),
    )

    extended = False
    response = outcome.get("packet")

    if outcome.get("status") == "ack" and response is not None:
        extend_lease(
            iface=iface,
            ack_packet=response,
            expected_xid=rebind_xid,
            expected_mac=mac,
            expected_server_ip=str(LAB_SERVER_IP),
            expected_ip=leased_ip,
            lease_started_at=outcome["lease_started_at"],
        )
        extended = True

    return {
        **outcome,
        "xid": rebind_xid,
        "extended": extended,
    }
def renew_with_rebinding(
    iface: str,
    mac: str,
    leased_ip: str,
    server_ip: str,
    server_mac: str,
    ack_packet,
    lease_started_at: float,
    timeout: float,
) -> dict:
    """Attempt unicast renewal first, falling back to broadcast rebinding on timeout."""
    renewal_result = renew_once(
        iface=iface,
        mac=mac,
        leased_ip=leased_ip,
        server_ip=server_ip,
        server_mac=server_mac,
        ack_packet=ack_packet,
        lease_started_at=lease_started_at,
        timeout=timeout,
    )

    rebinding_result = None
    if renewal_result["status"] == "timeout":
        rebinding_result = rebind_once(
            iface=iface,
            mac=mac,
            leased_ip=leased_ip,
            server_mac=server_mac,
            ack_packet=ack_packet,
            lease_started_at=lease_started_at,
            timeout=timeout,
        )
    nak_received = (
        renewal_result["status"] == "nak"
        or (
            rebinding_result is not None
            and rebinding_result["status"] == "nak"
        )
    )

    address_removed = False

    if nak_received:
        remove_lease(
            iface=iface,
            mac=mac,
            client_ip=leased_ip,
        )
        address_removed = True

    expiration_result = None

    if (
        rebinding_result is not None
        and rebinding_result["status"] == "timeout"
    ):
        opts = _extract_dhcp_options(ack_packet)
        lease_time = opts["lease_time"]

        deadline = lease_started_at + lease_time
        remaining = max(0.0, deadline - time.monotonic())

        if remaining > 0:
            print(
                f"[DHCP] Waiting {remaining:.1f} seconds until lease expiry.",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(remaining)

        expired = verify_lease_expired(
            iface=iface,
            mac=mac,
            leased_ip=leased_ip,
        )

        expiration_result = {
            "status": "expired" if expired else "address_still_present",
            "ip": leased_ip,
            "address_absent": expired,
        }

    return {
        "renewal": renewal_result,
        "rebinding": rebinding_result,
        "address_removed": address_removed,
        "expiration": expiration_result,
    }

def main():
    parser = argparse.ArgumentParser(description="DHCP laboratory client")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--server-mac", required=True)
    parser.add_argument("--renew-once", action="store_true")
    parser.add_argument("--release-after", action="store_true")
    parser.add_argument("--rebind-on-timeout", action="store_true")
    parser.add_argument(
        "--diagnostics",
        action="store_true",
        help="Collect DHCP observations for diagnostic analysis.",
    )

    args = parser.parse_args()

    if args.rebind_on_timeout and not args.renew_once:
        parser.error("--rebind-on-timeout requires --renew-once")

    expected_server_mac, _ = _validate_mac(args.server_mac)
    iface = "eth0"
    mac = get_if_hwaddr(iface)
    xid = secrets.randbits(32)

    if args.diagnostics:
        start_observation_collection()
    offers = discover(iface, mac, xid, args.timeout)
    offer_records = []
    eligible = []

    for pkt in offers:
        record = _packet_record(pkt)
        record["offered_ip"] = record.pop("yiaddr")
        offer_records.append(record)

        if not _matches_lab_server(pkt, expected_server_mac):
            continue

        try:
            _validate_lab_cidr(
                f"{pkt[BOOTP].yiaddr}/{LAB_SUBNET.prefixlen}"
            )
        except ValueError:
            continue

        eligible.append(pkt)

    selected = _select_valid_offer(eligible)
    request_result = None
    renewal_result = None
    release_result = None
    rebinding_result = None
    expiration_result = None
    address_removed = False

    if selected is not None:
        _, valid_offered_ip, valid_server_ip = selected

        req_outcome = request(
            iface=iface,
            mac=mac,
            xid=xid,
            requested_ip=valid_offered_ip,
            server_ip=valid_server_ip,
            timeout=args.timeout,
            expected_server_mac=expected_server_mac,
        )

        resp_pkt = req_outcome["packet"]
        applied_ip = None

        if req_outcome["status"] == "ack" and resp_pkt is not None:
            apply_lease(
                iface=iface,
                ack_packet=resp_pkt,
                expected_xid=xid,
                expected_mac=mac,
                expected_server_ip=valid_server_ip,
                expected_ip=valid_offered_ip,
                lease_started_at=req_outcome["lease_started_at"],
            )

            applied_ip = req_outcome["ip"]

            if args.renew_once:
                if args.rebind_on_timeout:
                    transition = renew_with_rebinding(
                        iface=iface,
                        mac=mac,
                        leased_ip=applied_ip,
                        server_ip=valid_server_ip,
                        server_mac=expected_server_mac,
                        ack_packet=resp_pkt,
                        lease_started_at=req_outcome["lease_started_at"],
                        timeout=args.timeout,
                    )

                    renewal = transition["renewal"]
                    rebinding = transition["rebinding"]
                    expiration_result = transition["expiration"]
                    address_removed = transition["address_removed"]

                    if rebinding is not None:
                        rebinding_result = {
                            "status": rebinding["status"],
                            "xid": rebinding["xid"],
                            "ip": rebinding["ip"],
                            "extended": rebinding["extended"],
                            "response": (
                                _packet_record(rebinding["packet"])
                                if rebinding["packet"] is not None
                                else None
                            ),
                        }
                else:
                    renewal = renew_once(
                        iface=iface,
                        mac=mac,
                        leased_ip=applied_ip,
                        server_ip=valid_server_ip,
                        server_mac=expected_server_mac,
                        ack_packet=resp_pkt,
                        lease_started_at=req_outcome["lease_started_at"],
                        timeout=args.timeout,
                    )

                    if renewal["status"] == "nak":
                        remove_lease(
                            iface=iface,
                            mac=mac,
                            client_ip=applied_ip,
                        )
                        address_removed = True

                renewal_result = {
                    "status": renewal["status"],
                    "xid": renewal["xid"],
                    "ip": renewal["ip"],
                    "extended": renewal["extended"],
                    "response": (
                        _packet_record(renewal["packet"])
                        if renewal["packet"] is not None
                        else None
                    ),
                }

            if args.release_after:
                final_lease_result = (
                    rebinding_result
                    if rebinding_result is not None
                    else renewal_result
                )

                if args.renew_once and (
                    final_lease_result is None
                    or final_lease_result["status"] != "ack"
                    or not final_lease_result["extended"]
                ):
                    release_result = {
                        "status": "skipped",
                        "reason": "Lease extension unsuccessful",
                    }
                else:
                    release_result = release_lease(
                        iface=iface,
                        mac=mac,
                        xid=secrets.randbits(32),
                        client_ip=applied_ip,
                        server_ip=valid_server_ip,
                        server_mac=expected_server_mac,
                    )

        request_result = {
            "status": req_outcome["status"],
            "requested_ip": valid_offered_ip,
            "server_ip": valid_server_ip,
            "ip": req_outcome["ip"],
            "applied_ip": applied_ip,
            "response": (
                _packet_record(resp_pkt)
                if resp_pkt is not None
                else None
            ),
        }

    if args.release_after and release_result is None:
        release_result = {
            "status": "skipped",
            "reason": "No acquired lease",
        }

    result = {
        "namespace": _current_namespace(),
        "client_mac": mac,
        "xid": xid,
        "offer_count": len(offers),
        "eligible_offer_count": len(eligible),
        "offers": offer_records,
        "request": request_result,
        "renewal": renewal_result,
        "release": release_result,
        "rebinding": rebinding_result,
        "expiration": expiration_result,
        "address_removed": address_removed,
    }
    if args.diagnostics:
        observations = stop_observation_collection()

        from python.integration.packet_normalizer import normalize_packets

        result["diagnostics"] = {
            "captured_count": len(observations),
            "dropped_count": dropped_observations_count(),
            "normalization": normalize_packets(observations),
        }

    print(json.dumps(result, indent=2))
    
def build_release(
    mac: str,
    xid: int,
    client_ip: str,
    server_ip: str,
    server_mac: str,
):
    client_mac, chaddr = _validate_mac(mac)
    valid_server_mac, _ = _validate_mac(server_mac)
    valid_xid = _validate_xid(xid)
    valid_client_ip = _validate_ipv4(client_ip, "client_ip")
    valid_server_ip = _validate_ipv4(server_ip, "server_ip")

    return (
        Ether(src=client_mac, dst=valid_server_mac)
        / IP(src=valid_client_ip, dst=valid_server_ip)
        / UDP(sport=68, dport=67)
        / BOOTP(
            op=1,
            xid=valid_xid,
            ciaddr=valid_client_ip,
            chaddr=chaddr,
        )
        / DHCP(
            options=[
                ("message-type", "release"),
                ("server_id", valid_server_ip),
                "end",
            ]
        )
    )


def release(
    iface: str,
    mac: str,
    xid: int,
    client_ip: str,
    server_ip: str,
    server_mac: str,
) -> None:
    packet = build_release(
        mac=mac,
        xid=xid,
        client_ip=client_ip,
        server_ip=server_ip,
        server_mac=server_mac,
    )

    valid_client_ip = ipaddress.IPv4Address(
        _validate_ipv4(client_ip, "client_ip")
    )

    if not (
        ipaddress.IPv4Address("10.99.0.10")
        <= valid_client_ip
        <= ipaddress.IPv4Address("10.99.0.50")
    ):
        raise ValueError("Client IP is outside the laboratory DHCP pool.")

    valid_server_ip = _validate_ipv4(server_ip, "server_ip")

    if valid_server_ip != str(LAB_SERVER_IP):
        raise ValueError("Unexpected DHCP server IP.")

    expected_cidr = f"{valid_client_ip}/24"

    _verify_lab_target(
        iface,
        mac,
        expected_cidr=expected_cidr,
    )

    sendp(packet, iface=iface, verbose=False)


def remove_lease(
    iface: str,
    mac: str,
    client_ip: str,
) -> None:
    valid_client_ip = ipaddress.IPv4Address(
        _validate_ipv4(client_ip, "client_ip")
    )

    if not (
        ipaddress.IPv4Address("10.99.0.10")
        <= valid_client_ip
        <= ipaddress.IPv4Address("10.99.0.50")
    ):
        raise ValueError("Client IP is outside the laboratory DHCP pool.")

    expected_cidr = f"{valid_client_ip}/24"

    _verify_lab_target(
        iface,
        mac,
        expected_cidr=expected_cidr,
    )

    subprocess.run(
        [
            "ip", "-4", "addr", "del",
            expected_cidr, "dev", iface,
        ],
        check=True,
    )

    entries = _run_ip_json([
    "ip", "-j", "addr", "show", "dev", iface,
])

    if len(entries) != 1 or entries[0].get("ifname") != iface:
        raise RuntimeError(
            "Unexpected interface response after lease removal."
        )

    for entry in entries[0].get("addr_info", []):
        if entry.get("local") == str(valid_client_ip):
            raise RuntimeError(
                f"Lease removal failed: {expected_cidr} is still present."
            )


def release_lease(
    iface: str,
    mac: str,
    xid: int,
    client_ip: str,
    server_ip: str,
    server_mac: str,
) -> dict:
    release(
        iface=iface,
        mac=mac,
        xid=xid,
        client_ip=client_ip,
        server_ip=server_ip,
        server_mac=server_mac,
    )

    remove_lease(
        iface=iface,
        mac=mac,
        client_ip=client_ip,
    )

    return {
        "status": "released",
        "xid": xid,
        "ip": client_ip,
        "release_sent": True,
        "address_removed": True,
        "server_confirmed": False,
    }

def build_rebind(
    mac: str,
    xid: int,
    leased_ip: str,
):
    src_mac, chaddr = _validate_mac(mac)
    valid_xid = _validate_xid(xid)
    valid_leased_ip = _validate_ipv4(leased_ip, "leased_ip")

    return (
        Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src=valid_leased_ip, dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(
            op=1,
            htype=1,
            hlen=6,
            xid=valid_xid,
            flags=0x0000,
            ciaddr=valid_leased_ip,
            chaddr=chaddr,
        )
        / DHCP(
            options=[
                ("message-type", "request"),
                "end",
            ]
        )
    )
def calculate_rebinding_delay(
    ack_packet,
    lease_started_at: float,
) -> float:
    if (
        ack_packet is None
        or not ack_packet.haslayer(BOOTP)
        or not ack_packet.haslayer(DHCP)
    ):
        raise ValueError("ACK packet must contain BOOTP and DHCP layers.")

    if (
        type(lease_started_at) not in (int, float)
        or not math.isfinite(float(lease_started_at))
    ):
        raise ValueError("Invalid lease_started_at timestamp.")

    opts = _extract_dhcp_options(ack_packet)

    if opts is None:
        raise ValueError("Invalid or conflicting DHCP options.")

    if opts.get("message-type") != 5:
        raise ValueError("Packet is not a DHCPACK.")

    lease_time = opts.get("lease_time")

    if (
        type(lease_time) is not int
        or not 0 < lease_time <= DEFAULT_LEASE_TIME_SECONDS
    ):
        raise ValueError("Missing or invalid DHCP lease duration.")

    raw_t1 = opts.get("renewal_time")
    raw_t2 = opts.get("rebinding_time")

    if raw_t1 is not None and type(raw_t1) is not int:
        raise ValueError("Invalid DHCP renewal_time (T1) option.")

    if raw_t2 is not None and type(raw_t2) is not int:
        raise ValueError("Invalid DHCP rebinding_time (T2) option.")

    renewal_time = lease_time * 0.5 if raw_t1 is None else float(raw_t1)
    rebinding_time = lease_time * 0.875 if raw_t2 is None else float(raw_t2)

    if not 0 < renewal_time < rebinding_time < lease_time:
        raise ValueError("Invalid DHCP lease timer ordering.")

    now = time.monotonic()

    if lease_started_at > now:
        raise ValueError("Lease timestamp cannot be in the future.")

    elapsed = now - lease_started_at

    if elapsed >= lease_time:
        raise RuntimeError("DHCP lease has already expired.")

    return max(0.0, rebinding_time - elapsed)

def verify_lease_expired(
    iface: str,
    mac: str,
    leased_ip: str,
) -> bool:
    normalized_mac, _ = _validate_mac(mac)

    expected_cidr = _validate_lab_cidr(
        f"{leased_ip}/{LAB_SUBNET.prefixlen}",
        "leased_ip",
    )

    expected_ip = str(
        ipaddress.IPv4Interface(expected_cidr).ip
    )

    entries = _run_ip_json([
        "ip", "-j", "addr", "show", "dev", iface,
    ])

    if len(entries) != 1 or not isinstance(entries[0], dict):
        raise RuntimeError("Unexpected interface response.")

    iface_info = entries[0]

    if iface_info.get("ifname") != iface:
        raise RuntimeError("Unexpected interface name.")

    actual_mac = iface_info.get("address")

    if (
        not isinstance(actual_mac, str)
        or actual_mac.lower() != normalized_mac
    ):
        raise RuntimeError("Interface MAC mismatch.")

    addr_info = iface_info.get("addr_info")

    if not isinstance(addr_info, list):
        raise RuntimeError("Invalid interface address information.")

    address_present = False

    for entry in addr_info:
        if not isinstance(entry, dict):
            raise RuntimeError("Malformed address entry.")

        if entry.get("family") == "inet":
            local = entry.get("local")

            if not isinstance(local, str):
                raise RuntimeError("Invalid IPv4 address entry.")

            if local == expected_ip:
                address_present = True

    return not address_present

if __name__ == "__main__":
    try:
        main()
    finally:
        if COLLECT_OBSERVATIONS:
            stop_observation_collection()
