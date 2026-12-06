import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
import math

if __package__:
    from .dhcp_client import _validate_mac
    from .setup import verify_topology
    from .server_manager import managed_server
else:
    from dhcp_client import _validate_mac
    from setup import verify_topology
    from server_manager import managed_server

CLIENT_NAMESPACES = ("client1", "client2")

VETH_MAP = {
    "dhcp-srv": "veth-srv",
    "client1": "veth-c1",
    "client2": "veth-c2",
}


def run_json(args: list[str]) -> list:
    result = subprocess.run(
        args,
        check=True,
        text=True,
        capture_output=True,
    )

    data = json.loads(result.stdout)

    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected JSON response: {args}")

    return data


def verify_host_namespace() -> None:
    if os.geteuid() != 0:
        raise PermissionError("Root privileges required.")

    if not os.path.samefile(
        "/proc/self/ns/net",
        "/proc/1/ns/net",
    ):
        raise RuntimeError(
            "Controller must run in the host network namespace."
        )


def verify_veth_connections() -> None:
    result = subprocess.run(
        ["ip", "netns", "list"],
        check=True,
        text=True,
        capture_output=True,
    )

    namespace_ids = {}

    for line in result.stdout.splitlines():
        match = re.fullmatch(r"(\S+) \(id: (\d+)\)", line.strip())

        if match:
            namespace_ids[match.group(1)] = int(match.group(2))

    for namespace, host_iface in VETH_MAP.items():
        host = run_json([
            "ip", "-j", "-d", "link", "show",
            "dev", host_iface,
        ])[0]

        peer = run_json([
            "ip", "netns", "exec", namespace,
            "ip", "-j", "-d", "link", "show", "dev", "eth0",
        ])[0]

        if host.get("linkinfo", {}).get("info_kind") != "veth":
            raise RuntimeError(f"{host_iface} is not a veth interface.")

        if peer.get("linkinfo", {}).get("info_kind") != "veth":
            raise RuntimeError(f"{namespace}:eth0 is not a veth interface.")

        if host.get("link_index") != peer["ifindex"]:
            raise RuntimeError(f"Peer index mismatch: {host_iface}")

        if peer.get("link_index") != host["ifindex"]:
            raise RuntimeError(f"Reverse peer index mismatch: {namespace}")

        if namespace not in namespace_ids:
            raise RuntimeError(f"Cannot verify namespace ID: {namespace}")

        if host.get("link_netnsid") != namespace_ids[namespace]:
            raise RuntimeError(f"Peer namespace mismatch: {host_iface}")
def get_lab_server_mac() -> str:
    entries = run_json([
        "ip", "netns", "exec", "dhcp-srv",
        "ip", "-j", "link", "show", "dev", "eth0",
    ])

    if len(entries) != 1 or not isinstance(entries[0], dict):
        raise RuntimeError("Invalid server interface response.")

    entry = entries[0]

    if entry.get("ifname") != "eth0":
        raise RuntimeError("Unexpected server interface.")

    if entry.get("link_type") != "ether":
        raise RuntimeError("Server interface is not Ethernet.")

    if "UP" not in entry.get("flags", []):
        raise RuntimeError("Server interface is not UP.")

    normalized_mac, _ = _validate_mac(entry.get("address"))

    return normalized_mac

def run_discovery(
    namespace: str,
    timeout: float,
    renew_once: bool = False,
    release_after: bool = False,
    rebind_on_timeout: bool = False,
    diagnostics: bool = False,
) -> None:
    if namespace not in CLIENT_NAMESPACES:
        raise ValueError(f"Unauthorized namespace: {namespace}")

    if rebind_on_timeout and not renew_once:
        raise ValueError("Rebinding requires renewal to be enabled.")

    validate_timeout(timeout)
    verify_host_namespace()
    verify_topology()
    verify_veth_connections()

    server_mac = get_lab_server_mac()
    project_root = Path(__file__).resolve().parents[2]

    command = [
        "ip",
        "netns",
        "exec",
        namespace,
        sys.executable,
        "-m",
        "python.laboratory.dhcp_client",
        "--timeout",
        str(timeout),
        "--server-mac",
        server_mac,
    ]

    if renew_once:
        command.append("--renew-once")

    if release_after:
        command.append("--release-after")

    if rebind_on_timeout:
        command.append("--rebind-on-timeout")

    if diagnostics:
        command.append("--diagnostics")

    with managed_server():
        subprocess.run(command, check=True, cwd=project_root)

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("namespace", choices=CLIENT_NAMESPACES)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--renew-once", action="store_true")
    parser.add_argument("--release-after", action="store_true")
    parser.add_argument("--rebind-on-timeout", action="store_true")
    parser.add_argument("--diagnostics", action="store_true")

    args = parser.parse_args()

    if args.rebind_on_timeout and not args.renew_once:
        parser.error("--rebind-on-timeout requires --renew-once")

    run_discovery(
        namespace=args.namespace,
        timeout=args.timeout,
        renew_once=args.renew_once,
        release_after=args.release_after,
        rebind_on_timeout=args.rebind_on_timeout,
        diagnostics=args.diagnostics,
    )

def validate_timeout(timeout: float) -> None:
    """Validate that timeout is a finite positive number and not a boolean."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")
    
if __name__ == "__main__":
    main()