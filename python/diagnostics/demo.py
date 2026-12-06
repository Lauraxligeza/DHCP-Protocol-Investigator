"""Synthetic, documentation-only traffic using RFC 5737 addresses and local MACs."""


def demo_report() -> dict:
    base = 1_700_000_000_000
    client1, client2, client3 = [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]
    server = "192.0.2.1"
    address = "192.0.2.10"
    packets = []

    def packet(offset, xid, message, client, *, relay=None, current="0.0.0.0", lease=120):
        reply = message in ("Offer", "Ack", "Nak")
        record = {
            "timestamp_ms": base + offset, "xid": xid, "message_type": message,
            "client_mac": client, "ciaddr": current,
            "yiaddr": address if message in ("Offer", "Ack") else "0.0.0.0",
            "server_id": server if message != "Discover" else None,
            "lease_time": lease if message in ("Offer", "Ack") else None,
            "source_ip": server if reply else current,
            "destination_ip": "255.255.255.255" if message != "Release" else server,
            "requested_ip": address if message == "Request" and current == "0.0.0.0" else None,
            "renewal_time": lease // 2 if message in ("Offer", "Ack") else None,
            "rebinding_time": lease * 7 // 8 if message in ("Offer", "Ack") else None,
        }
        if reply and message != "Nak":
            record["subnet_mask"] = "255.255.255.0"
            record["routers"] = [server]
            record["dns_servers"] = ["192.0.2.53"]
        if relay:
            record.update({"giaddr": relay, "hops": 1, "relay_agent_option": True, "vlans": [20]})
        packets.append(record)

    for offset, msg in ((0, "Discover"), (3005, "Offer"), (5123, "Request"), (5124, "Ack")):
        packet(offset, 1001, msg, client1)
    for offset, msg in ((12000, "Discover"), (12100, "Offer"), (12200, "Request"), (12201, "Ack")):
        packet(offset, 1002, msg, client2)
    for offset, msg in ((18000, "Discover"), (18050, "Offer"), (18100, "Request"), (18101, "Ack")):
        packet(offset, 1003, msg, client3, relay="198.51.100.1")
    packet(60000, 1004, "Release", client1, current=address)
    arp = [{"timestamp_ms": base + offset, "operation": 1, "sender_ip": server,
            "sender_mac": [2, 0, 0, 0, 0, 254], "target_ip": address, "vlans": []}
           for offset in (1, 1022, 2050)]
    arp.append({"timestamp_ms": base + 15000, "operation": 2, "sender_ip": address,
                "sender_mac": [2, 0, 0, 0, 0, 9], "target_ip": server, "vlans": []})
    return {"diagnostics": {
        "captured_count": len(packets), "dropped_count": 0,
        "normalization": {"packets": packets, "errors": [], "total_packets": len(packets),
                          "normalized_count": len(packets), "rejected_count": 0},
        "arp_observations": arp,
    }}
