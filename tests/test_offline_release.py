import copy
import json
import struct
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from scapy.all import ARP, BOOTP, DHCP, Ether, IP, UDP

from python.api import app as api
from python.capture.pcap_import import import_pcap
from python.diagnostics import service
from python.diagnostics.demo import demo_report
from python.diagnostics.lease_analysis import analyze_evidence
from python.diagnostics.validation import canonical_report, parse_json, pool_bounds
from python.integration import diagnostic_runner, rust_bridge


def test_demo_evidence():
    report = canonical_report(demo_report())["diagnostics"]
    result = analyze_evidence(report["normalization"]["packets"], report["arp_observations"], pool_bounds("192.0.2.10", "192.0.2.20"))
    assert result["finding_counts"]["overlapping_lease_windows"] == 1
    assert result["finding_counts"]["arp_lease_mismatch"] == 1
    assert result["address_probe_context"][0]["arp_requests_observed"] == 3
    assert result["address_probe_context"][0]["discover_offer_ms"] == 3005
    assert len(result["relay_observations"]) == 1
    assert result["relay_observations"][0]["giaddr"] == "198.51.100.1"
    assert result["counts"]["matched_releases"] == 1
    assert all(p["capacity"] == 11 for p in result["pool_observations"])


def test_empty_evidence():
    result = analyze_evidence([], [])
    assert result["capture_start_ms"] is None
    assert result["findings"] == []
    assert result["counts"]["active_lease_windows_at_capture_end"] == 0


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{', b'\xff'])
def test_bad_json(raw):
    with pytest.raises(ValueError):
        parse_json(raw)


@pytest.mark.parametrize("start,end", [("192.0.2.1",None),("bad","192.0.2.1"),("192.0.2.10","192.0.2.1"),("1.0.0.0","2.0.0.0")])
def test_bad_pool(start,end):
    with pytest.raises(ValueError):
        pool_bounds(start,end)


@pytest.mark.parametrize("key,value", [("timestamp_ms",True),("xid",2**32),("client_mac",[256]*6),("source_ip","not an IP"),("message_type","bad"),("lease_time",-1),("vlans",[4096])])
def test_bad_packet(key,value):
    report = demo_report()
    report["diagnostics"]["normalization"]["packets"][0][key] = value
    with pytest.raises(ValueError):
        canonical_report(report)


def test_canonical_strips_unknown_payload():
    report = demo_report()
    report["private"] = "secret"
    report["diagnostics"]["normalization"]["packets"][0]["untrusted"] = "secret"
    assert "secret" not in json.dumps(canonical_report(report))


def pcap(*packets):
    raw = struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)
    for i,p in enumerate(packets):
        frame = bytes(p)
        raw += struct.pack("<IIII",1700000000+i,123000,len(frame),len(frame))+frame
    return raw


def test_pcap_import():
    client = "02:00:00:00:00:01"
    dhcp = Ether(src=client,dst="ff:ff:ff:ff:ff:ff")/IP(src="0.0.0.0",dst="255.255.255.255")/UDP(sport=68,dport=67)/BOOTP(chaddr=bytes.fromhex(client.replace(":","")),xid=42)/DHCP(options=[("message-type","discover"),"end"])
    arp = Ether(src=client,dst="ff:ff:ff:ff:ff:ff")/ARP(op=1,hwsrc=client,psrc="192.0.2.1",pdst="192.0.2.10")
    report, metadata = import_pcap(pcap(dhcp,arp))
    clean = canonical_report(report)["diagnostics"]
    assert metadata["total_frames"] == 2
    assert clean["normalization"]["packets"][0]["message_type"] == "Discover"
    assert clean["normalization"]["packets"][0]["timestamp_ms"] == 1700000000123
    assert clean["arp_observations"][0]["target_ip"] == "192.0.2.10"


@pytest.mark.parametrize("raw", [b'',b'\x0a\x0d\x0d\x0a'+b'\0'*24,pcap()+b'x'])
def test_bad_pcap(raw):
    with pytest.raises(ValueError):
        import_pcap(raw)


def test_validation_before_subprocess(monkeypatch):
    monkeypatch.setattr(diagnostic_runner.os,"geteuid",lambda:1000)
    engine=Mock()
    monkeypatch.setattr(diagnostic_runner,"analyze_packets",engine)
    with pytest.raises(ValueError):
        diagnostic_runner.analyze_report({})
    engine.assert_not_called()


def test_bridge_rejects_root(monkeypatch):
    monkeypatch.setattr(rust_bridge.os,"geteuid",lambda:0)
    engine=Mock()
    monkeypatch.setattr(rust_bridge.subprocess,"run",engine)
    with pytest.raises(PermissionError):
        rust_bridge.analyze_packets([])
    engine.assert_not_called()


@pytest.fixture
def api_client(monkeypatch):
    monkeypatch.setattr(api,"require_unprivileged",lambda:None)
    with TestClient(api.app,base_url="http://localhost",client=("127.0.0.1",50000)) as client:
        yield client


def test_dashboard_assets(api_client):
    for path in ("/","/assets/app.js","/assets/style.css"):
        response=api_client.get(path)
        assert response.status_code==200
        assert response.headers["x-content-type-options"]=="nosniff"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


@pytest.mark.parametrize("headers,status", [({},403),({"X-DHCP-Investigator":"1","Origin":"http://evil.example"},403),({"X-DHCP-Investigator":"1","Content-Type":"text/plain"},415)])
def test_api_rejects_unsafe_requests(api_client,headers,status):
    assert api_client.post("/api/analyze/demo",headers=headers,content=b'{}').status_code==status


def test_api_demo_with_mocked_engine(api_client,monkeypatch):
    monkeypatch.setattr(service,"require_unprivileged",lambda:None)
    monkeypatch.setattr(service,"analyze_report",lambda report:{"statistics":{"total_packets":13,"total_transactions":4,"acknowledged":3},"transactions":[],"captured_count":13,"dropped_count":0,"normalization":{"total_packets":13,"normalized_count":13,"rejected_count":0,"errors":[]}})
    r=api_client.post("/api/analyze/demo",headers={"X-DHCP-Investigator":"1","Content-Type":"application/json"},content=b'{}')
    assert r.status_code==200
    assert r.json()["source"]=="synthetic_demo"
    assert r.json()["evidence"]["finding_counts"]["overlapping_lease_windows"]==1
    assert api_client.post("/api/lab/run").status_code==404
