"""Read bounded classic PCAP files; never send traffic or open live interfaces."""
from decimal import Decimal
import struct

from scapy.all import ARP, BOOTP, DHCP, Dot1Q, Ether, IP, UDP, CookedLinux

from python.diagnostics.validation import MAX_BODY_BYTES, MAX_CAPTURE_FRAMES, MAX_PACKETS
from python.integration.packet_normalizer import normalize_packet

_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_LINKS = {1: Ether, 101: IP, 113: CookedLinux}


def frames(raw: bytes):
    if len(raw) > MAX_BODY_BYTES:
        raise ValueError("PCAP exceeds the file size limit.")
    if len(raw) < 24 or raw[:4] not in _MAGIC:
        raise ValueError("Expected classic PCAP (not PCAPNG or compressed input).")
    endian, units = _MAGIC[raw[:4]]
    major, minor, _, _, snaplen, linktype = struct.unpack_from(endian + "HHIIII", raw, 4)
    if (major, minor) != (2, 4) or not 1 <= snaplen <= 262_144:
        raise ValueError("Unsupported PCAP header.")
    decoder = _LINKS.get(linktype)
    if decoder is None:
        raise ValueError("Unsupported PCAP link type; use Ethernet, raw IPv4 or Linux cooked v1.")
    offset = 24
    count = 0
    while offset < len(raw):
        if count >= MAX_CAPTURE_FRAMES:
            raise ValueError("PCAP frame limit exceeded; use a smaller capture.")
        if len(raw) - offset < 16:
            raise ValueError("Truncated PCAP record header.")
        seconds, fraction, incl_len, orig_len = struct.unpack_from(endian + "IIII", raw, offset)
        offset += 16
        if (fraction >= units or incl_len > snaplen or incl_len > orig_len
                or incl_len > len(raw) - offset or incl_len == 0):
            raise ValueError("Invalid or truncated PCAP record.")
        payload = raw[offset:offset + incl_len]
        offset += incl_len
        stamp = Decimal(seconds) + Decimal(fraction) / Decimal(units)
        yield count, stamp, decoder, payload
        count += 1


def observed_vlans(packet) -> list[int]:
    tags = []
    layer = packet
    for _ in range(32):
        if isinstance(layer, Dot1Q):
            tags.append(int(layer.vlan))
            if len(tags) > 4:
                raise ValueError("Excessive VLAN nesting.")
        nxt = getattr(layer, "payload", None)
        if nxt is None or nxt is layer or not getattr(nxt, "name", None):
            break
        layer = nxt
    return tags


def _arp_record(packet, stamp, tags):
    arp = packet[ARP]
    if (arp.hwtype != 1 or arp.ptype != 0x0800 or arp.hwlen != 6
            or arp.plen != 4 or int(arp.op) not in (1, 2)):
        return None
    return {
        "timestamp_ms": int(stamp * 1000),
        "operation": int(arp.op),
        "sender_ip": str(arp.psrc),
        "sender_mac": list(bytes.fromhex(str(arp.hwsrc).replace(":", ""))),
        "target_ip": str(arp.pdst),
        "vlans": tags,
    }


def import_pcap(raw: bytes) -> tuple[dict, dict]:
    packets, errors, arp = [], [], []
    total_frames = ignored = decode_errors = dhcp_count = 0
    for index, stamp, decoder, payload in frames(raw):
        total_frames += 1
        try:
            packet = decoder(payload)
            packet.time = stamp
            tags = observed_vlans(packet)
        except Exception:
            decode_errors += 1
            continue
        if packet.haslayer(ARP):
            try:
                record = _arp_record(packet, stamp, tags)
                if record is None:
                    ignored += 1
                elif len(arp) >= MAX_PACKETS:
                    raise ValueError("ARP observation limit exceeded; use a smaller capture.")
                else:
                    record["capture_index"] = index
                    arp.append(record)
            except (TypeError, AttributeError):
                decode_errors += 1
            continue
        if not (packet.haslayer(IP) and packet.haslayer(UDP)):
            ignored += 1
            continue
        udp = packet[UDP]
        if (int(udp.sport), int(udp.dport)) not in ((68, 67), (67, 68), (67, 67)):
            ignored += 1
            continue
        dhcp_count += 1
        if dhcp_count > MAX_PACKETS:
            raise ValueError("DHCP observation limit exceeded; use a smaller capture.")
        try:
            record = normalize_packet(packet)
            if tags:
                record["vlans"] = tags
            record["capture_index"] = index
            packets.append(record)
        except (ValueError, TypeError, AttributeError):
            errors.append({"packet_index": index, "error": "DHCP candidate could not be normalized."})
    report = {"diagnostics": {
        "captured_count": dhcp_count,
        "dropped_count": 0,
        "normalization": {
            "packets": packets, "errors": errors,
            "total_packets": dhcp_count, "normalized_count": len(packets),
            "rejected_count": len(errors),
        },
        "arp_observations": arp,
    }}
    return report, {
        "total_frames": total_frames,
        "ignored_frames": ignored,
        "decode_errors": decode_errors,
        "dhcp_candidates": dhcp_count,
        "arp_observations": len(arp),
        "capture_loss": "unknown",
    }
