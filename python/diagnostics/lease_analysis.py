"""Evidence-based analysis across DHCP transactions, not an authoritative lease database."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import heapq
import ipaddress

MAX_FINDINGS = 500
REQUEST_MATCH_MS = 600_000
INFINITE_LEASE = 0xFFFFFFFF
ZERO = "0.0.0.0"


def mac_text(value: list[int]) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def usable_ip(value: str | None) -> bool:
    if value is None:
        return False
    addr = ipaddress.IPv4Address(value)
    return not (addr.is_unspecified or addr.is_multicast or addr.is_loopback or value == "255.255.255.255")


def usable_mac(value: list[int]) -> bool:
    return bool(any(value)) and not bool(value[0] & 1)


def scope_for(record: dict) -> str:
    tags = record.get("vlans", [])
    vlan = "VLAN " + "/".join(map(str, tags)) if tags else "Untagged/unknown VLAN"
    relay = record.get("giaddr", ZERO)
    return f"{vlan} · relay {relay}" if relay != ZERO else f"{vlan} · no relay address observed"


def request_kind(packet: dict) -> str:
    if packet.get("giaddr", ZERO) != ZERO or packet.get("hops", 0) > 0:
        return "Relayed / ambiguous"
    ciaddr = packet["ciaddr"]
    destination = packet["destination_ip"]
    requested = packet.get("requested_ip")
    server = packet.get("server_id")
    if ciaddr == ZERO and destination == "255.255.255.255" and requested:
        return "Selecting" if server else "Init-reboot"
    if usable_ip(ciaddr) and not requested and not server:
        if destination == "255.255.255.255":
            return "Rebinding"
        if usable_ip(destination):
            return "Renewing"
    return "Unknown / ambiguous"


class LeaseEvidence:
    def __init__(self, pool: tuple[int, int] | None):
        self.pool = pool
        self.active = {}
        self.owners = defaultdict(lambda: defaultdict(set))
        self.expiry_heap = []
        self.history = []
        self.findings = []
        self.finding_counts = Counter()
        self.counts = Counter()
        self.last_owner = {}
        self.pool_current = Counter()
        self.pool_peak = Counter()
        self.scopes = set()
        self.latest_request = {}
        self.discovers = {}
        self.probes = defaultdict(list)
        self.probe_context = []
        self.relays = {}
        self.request_kinds = Counter()
        self.ack_options = []

    def finding(self, kind, timestamp, scope, ip, detail, **extra):
        self.finding_counts[kind] += 1
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append({
                "kind": kind, "severity": "warning", "timestamp_ms": timestamp,
                "scope": scope, "ip": ip, "detail": detail, **extra,
            })

    def in_pool(self, ip):
        if self.pool is None:
            return False
        address = int(ipaddress.IPv4Address(ip))
        return self.pool[0] <= address <= self.pool[1]

    def close(self, key, timestamp, reason):
        record = self.active.pop(key, None)
        if record is None:
            return False
        scope, ip, client, server = key
        record["end_ms"] = timestamp
        record["state"] = reason
        owners = self.owners[(scope, ip)]
        owners[client].discard(server)
        if not owners[client]:
            del owners[client]
        if not owners:
            del self.owners[(scope, ip)]
            if self.in_pool(ip):
                self.pool_current[scope] -= 1
        return True

    def expire(self, timestamp):
        while self.expiry_heap and self.expiry_heap[0][0] <= timestamp:
            expiry, serial, key = heapq.heappop(self.expiry_heap)
            if key in self.active and self.active[key]["episode"] == serial:
                if self.close(key, expiry, "inferred_expired"):
                    self.counts["inferred_expirations"] += 1

    def acknowledge(self, packet, scope, client, request):
        timestamp, ip, server = packet["timestamp_ms"], packet["yiaddr"], packet.get("server_id")
        lease_seconds = packet.get("lease_time")
        if request is not None and request["message_type"] == "Inform":
            self.counts["inform_acks_skipped"] += 1
            return
        if (not usable_ip(ip) or not usable_ip(server) or not usable_mac(packet["client_mac"])
                or lease_seconds is None or lease_seconds == 0):
            self.counts["acks_without_usable_lease_evidence"] += 1
            return
        key = (scope, ip, client, server)
        was_active = key in self.active
        if was_active:
            self.counts["renewal_or_repeat_acks"] += 1
            self.close(key, timestamp, "superseded_by_ack")
        else:
            self.counts["new_observed_lease_windows"] += 1
        current_owners = self.owners.get((scope, ip), {})
        if current_owners and (client not in current_owners or len(current_owners) > 1):
            other = next((owner for owner in current_owners if owner != client), None)
            if other is not None:
                self.finding("overlapping_lease_windows", timestamp, scope, ip,
                    "Different client MAC addresses have overlapping ACK-derived lease windows in the same inferred scope. This is not proof of an on-wire duplicate address.",
                    client_mac=client, other_mac=other, server_id=server)
        if not was_active:
            previous = self.last_owner.get((scope, ip))
            if previous is not None and previous != client:
                self.counts["observed_ip_owner_changes"] += 1
        self.last_owner[(scope, ip)] = client
        if (scope, ip) not in self.owners and self.in_pool(ip):
            self.pool_current[scope] += 1
            self.pool_peak[scope] = max(self.pool_peak[scope], self.pool_current[scope])
        expiry = None if lease_seconds == INFINITE_LEASE else timestamp + lease_seconds * 1000
        record = {
            "episode": len(self.history), "scope": scope, "ip": ip, "client_mac": client,
            "server_id": server, "xid": packet["xid"], "start_ms": timestamp,
            "lease_seconds": lease_seconds, "expected_end_ms": expiry, "end_ms": None,
            "state": "observed_active_window", "request_observed": request is not None,
        }
        self.history.append(record)
        self.active[key] = record
        self.owners[(scope, ip)][client].add(server)
        if expiry is not None:
            heapq.heappush(self.expiry_heap, (expiry, record["episode"], key))
        timers = packet.get("renewal_time"), packet.get("rebinding_time")
        if lease_seconds != INFINITE_LEASE and all(timer is not None for timer in timers):
            if not 0 < timers[0] < timers[1] < lease_seconds:
                self.finding("unusual_lease_timers", timestamp, scope, ip,
                    "Observed T1/T2 values do not satisfy 0 < T1 < T2 < lease duration.", client_mac=client)
        self.ack_options.append({
            "timestamp_ms": timestamp, "client_mac": client, "scope": scope, "ip": ip,
            "subnet_mask": packet.get("subnet_mask"), "routers": packet.get("routers"),
            "dns_servers": packet.get("dns_servers"),
        })

    def relay(self, packet, scope, client):
        relay = packet.get("giaddr", ZERO)
        hops = packet.get("hops", 0)
        option82 = packet.get("relay_agent_option", False)
        if relay == ZERO and not hops and not option82:
            return
        key = (scope, relay)
        item = self.relays.setdefault(key, {
            "scope": scope, "giaddr": relay, "packet_count": 0, "option82_packets": 0,
            "max_hops_observed": 0, "clients": set(), "servers": set(), "messages": Counter(),
        })
        item["packet_count"] += 1
        item["option82_packets"] += int(option82)
        item["max_hops_observed"] = max(item["max_hops_observed"], hops)
        item["clients"].add(client)
        if usable_ip(packet.get("server_id")):
            item["servers"].add(packet["server_id"])
        message = packet["message_type"]
        item["messages"][message if isinstance(message, str) else "Unknown"] += 1

    def packet(self, packet):
        timestamp = packet["timestamp_ms"]
        scope = scope_for(packet)
        self.scopes.add(scope)
        client = mac_text(packet["client_mac"])
        message = packet["message_type"]
        self.counts["dhcp_packets"] += 1
        self.relay(packet, scope, client)
        if not isinstance(message, str):
            self.counts["unknown_message_types"] += 1
            return
        self.counts[message.lower() + "_packets"] += 1
        key = (scope, client, packet["xid"])
        last_request = self.latest_request.get(key)
        if last_request is not None and timestamp - last_request["timestamp_ms"] > REQUEST_MATCH_MS:
            last_request = None
        if message == "Discover":
            self.discovers[key] = timestamp
            self.latest_request.pop(key, None)
        elif message == "Offer":
            discover = self.discovers.get(key)
            if discover is not None and timestamp - discover <= REQUEST_MATCH_MS:
                for server in dict.fromkeys((packet.get("server_id"), packet["source_ip"])):
                    candidates = self.probes.get((scope, packet["yiaddr"], server), [])
                    first = bisect_left(candidates, discover)
                    last = bisect_right(candidates, timestamp)
                    if last > first:
                        if len(self.probe_context) < MAX_FINDINGS:
                            self.probe_context.append({
                                "scope": scope, "xid": packet["xid"], "client_mac": client,
                                "offered_ip": packet["yiaddr"], "server_ip": server,
                                "discover_offer_ms": timestamp - discover, "arp_requests_observed": last - first,
                                "first_probe_ms": candidates[first], "last_probe_ms": candidates[last - 1],
                            })
                        break
        elif message in ("Request", "Inform"):
            self.latest_request[key] = packet
            if message == "Request":
                self.request_kinds[request_kind(packet)] += 1
        elif message == "Ack":
            self.acknowledge(packet, scope, client, last_request)
        elif message in ("Release", "Decline", "Nak"):
            target = packet["ciaddr"] if message == "Release" else packet.get("requested_ip")
            if message == "Nak":
                target = None
                if last_request is not None and last_request["message_type"] == "Request":
                    target = last_request.get("requested_ip") or last_request["ciaddr"]
            server = packet.get("server_id")
            if usable_ip(target) and usable_ip(server):
                reason = {"Release": "observed_release", "Decline": "observed_decline", "Nak": "observed_nak"}[message]
                if self.close((scope, target, client, server), timestamp, reason):
                    self.counts["matched_" + message.lower() + "s"] += 1
                else:
                    self.counts["unmatched_" + message.lower() + "s"] += 1
            else:
                self.counts["unmatched_" + message.lower() + "s"] += 1

    def arp(self, record):
        timestamp = record["timestamp_ms"]
        scope = scope_for(record)
        self.scopes.add(scope)
        sender, target = record["sender_ip"], record["target_ip"]
        client = mac_text(record["sender_mac"])
        self.counts["arp_observations"] += 1
        if record["operation"] == 1 and usable_ip(sender) and usable_ip(target):
            self.probes[(scope, target, sender)].append(timestamp)
        if not usable_ip(sender) or not usable_mac(record["sender_mac"]):
            return
        owners = self.owners.get((scope, sender), {})
        if owners and client not in owners:
            self.finding("arp_lease_mismatch", timestamp, scope, sender,
                "An ARP sender claimed an address associated with a different observed DHCP lease MAC in the same inferred scope. Proxy ARP, incomplete captures and other explanations remain possible.",
                client_mac=client, other_mac=next(iter(owners)))

    def result(self, timeline):
        start = timeline[0][0] if timeline else None
        end = timeline[-1][0] if timeline else None
        pools = []
        if self.pool is not None:
            capacity = self.pool[1] - self.pool[0] + 1
            for scope in sorted(self.scopes):
                current, peak = self.pool_current[scope], self.pool_peak[scope]
                pools.append({
                    "scope": scope, "start": str(ipaddress.IPv4Address(self.pool[0])),
                    "end": str(ipaddress.IPv4Address(self.pool[1])), "capacity": capacity,
                    "observed_active_ips": current, "peak_observed_active_ips": peak,
                    "observed_coverage_pct": round(current * 100 / capacity, 2),
                    "peak_coverage_pct": round(peak * 100 / capacity, 2),
                })
        relays = []
        for item in self.relays.values():
            relays.append({**item, "clients": sorted(item["clients"]), "servers": sorted(item["servers"]),
                           "messages": dict(item["messages"])})
        counts = dict(self.counts)
        counts["active_lease_windows_at_capture_end"] = len(self.active)
        counts["active_distinct_ips_by_scope"] = len(self.owners)
        duration = end - start if start is not None else 0
        counts["new_lease_windows_per_minute"] = round(counts.get("new_observed_lease_windows", 0) * 60_000 / duration, 2) if duration else None
        return {
            "capture_start_ms": start, "capture_end_ms": end, "duration_ms": duration,
            "counts": counts, "findings": self.findings, "finding_counts": dict(self.finding_counts),
            "findings_omitted": sum(self.finding_counts.values()) - len(self.findings),
            "lease_history": self.history, "pool_observations": pools, "relay_observations": relays,
            "request_kinds": dict(self.request_kinds), "address_probe_context": self.probe_context,
            "ack_options": self.ack_options,
            "limitations": [
                "Lease windows are inferred from observed ACKs, durations and matching termination messages; they are not the server's authoritative lease table.",
                "Pool coverage is based only on observed, still-active lease windows. It cannot prove actual pool occupancy, exhaustion or availability.",
                "Scopes use observed VLAN tags and giaddr. Untagged or stripped VLANs, mixed capture sites, relay paths and MAC reuse can invalidate scope assumptions.",
                "MAC addresses are not definitive DHCP client identities. DHCP client identifiers, option overload and full relay topology are not reconstructed.",
                "ACKs following an observed INFORM are excluded from lease windows; an isolated ACK without enough context remains incomplete evidence.",
                "Matching request context uses a ten-minute window; the Rust transaction tracker groups by XID and MAC and may merge reused identifiers.",
                "ARP claims and DHCP observations are not proof of spoofing or malicious activity. Equal millisecond timestamps may not establish ordering.",
                "No connectivity, gateway reachability, DNS resolution or industrial-device health is verified by an ACK alone.",
            ],
        }


def analyze_evidence(packets: list[dict], arp: list[dict], pool: tuple[int, int] | None = None) -> dict:
    evidence = LeaseEvidence(pool)
    timeline = [(record["timestamp_ms"], record.get("capture_index", index), 0, index, record)
                for index, record in enumerate(packets)]
    timeline += [(record["timestamp_ms"], record.get("capture_index", index), 1, index, record)
                 for index, record in enumerate(arp)]
    timeline.sort(key=lambda row: row[:4])
    seen = set()
    for timestamp, _, kind, _, record in timeline:
        evidence.expire(timestamp)
        if kind == 0:
            message = record["message_type"]
            fingerprint = (timestamp, scope_for(record), record["xid"], str(message), tuple(record["client_mac"]),
                           record["yiaddr"], record["ciaddr"], record.get("server_id"), record.get("requested_ip"),
                           record["source_ip"], record["destination_ip"], record.get("lease_time"),
                           record.get("renewal_time"), record.get("rebinding_time"), record.get("hops"),
                           record.get("relay_agent_option"), record.get("subnet_mask"),
                           tuple(record.get("routers", [])), tuple(record.get("dns_servers", [])))
            if fingerprint in seen:
                evidence.counts["identical_normalized_dhcp_observations_skipped"] += 1
                continue
            seen.add(fingerprint)
            evidence.packet(record)
        else:
            evidence.arp(record)
    return evidence.result(timeline)
