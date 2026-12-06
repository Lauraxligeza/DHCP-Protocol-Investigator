from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass


BRIDGE_NAME = "br-dhcp"
SERVER_NS = "dhcp-srv"
CLIENT_NSES = ("client1", "client2")
ALL_NSES = (SERVER_NS, *CLIENT_NSES)
SERVER_IP = "10.99.0.1/24"
VETH_PAIRS = (
    ("veth-srv", SERVER_NS),
    ("veth-c1", "client1"),
    ("veth-c2", "client2"),
)


class SetupError(RuntimeError):
    pass


@dataclass
class CreatedResources:
    namespaces: list[str]
    veth_host_ifs: list[str]
    bridge: str | None = None


def run_cmd(args: list[str], operation: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            check=True,
            text=True,
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise SetupError(f"[{operation}] Required command not found: {args[0]}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        stdout = (exc.stdout or "").strip()
        detail = stderr or stdout or f"exit code {exc.returncode}"
        raise SetupError(
            f"[{operation}] Command failed ({' '.join(args)}): {detail}"
        ) from exc


def parse_json_output(raw: str, operation: str) -> object:
    try:
        return json.loads(raw or "[]")
    except json.JSONDecodeError as exc:
        raise SetupError(f"[{operation}] Invalid JSON output: {exc}") from exc


def require_root() -> None:
    if os.geteuid() != 0:
        raise SetupError(
            "Preflight check failed: root privileges are required (run as root or with sudo)."
        )


def list_existing_namespaces() -> set[str]:
    res = run_cmd(["ip", "-j", "netns", "list"], "Detect existing namespaces")
    entries = parse_json_output(res.stdout, "Parse namespace list")
    if not isinstance(entries, list):
        raise SetupError("[Parse namespace list] Expected JSON list.")
    names: set[str] = set()
    for entry in entries:
        if isinstance(entry, dict) and "name" in entry:
            names.add(str(entry["name"]))
        elif isinstance(entry, str):
            names.add(entry.split()[0])
    return names


def interface_exists(ifname: str, ns: str | None = None) -> bool:
    base = ["ip", "netns", "exec", ns] if ns else ["ip"]
    cmd = [*base, "link", "show", "dev", ifname]
    operation = f"Check interface '{ifname}'" + (f" in '{ns}'" if ns else "")
    try:
        subprocess.run(
            cmd,
            check=True,
            text=True,
            capture_output=True,
        )
        return True
    except FileNotFoundError as exc:
        raise SetupError(f"[{operation}] Required command not found: {cmd[0]}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip().lower()
        if exc.returncode == 1 and ("does not exist" in stderr or "cannot find device" in stderr):
            return False
        detail = (exc.stderr or "").strip() or (exc.stdout or "").strip() or f"exit code {exc.returncode}"
        raise SetupError(f"[{operation}] Command failed ({' '.join(cmd)}): {detail}") from exc


def disable_ipv6_on_interface(ifname: str) -> None:
    run_cmd(
        ["sysctl", "-w", f"net.ipv6.conf.{ifname}.disable_ipv6=1"],
        f"Disable IPv6 on '{ifname}'",
    )


def check_collisions() -> None:
    existing_ns = list_existing_namespaces()
    ns_collisions = [ns for ns in ALL_NSES if ns in existing_ns]
    if ns_collisions:
        raise SetupError(
            f"Collision check failed: namespace(s) already exist: {', '.join(ns_collisions)}"
        )

    if interface_exists(BRIDGE_NAME):
        raise SetupError(
            f"Collision check failed: bridge/interface '{BRIDGE_NAME}' already exists."
        )

    host_collisions = [host_if for host_if, _ in VETH_PAIRS if interface_exists(host_if)]
    if host_collisions:
        raise SetupError(
            f"Collision check failed: host veth interface(s) already exist: {', '.join(host_collisions)}"
        )


def rollback(created: CreatedResources) -> list[str]:
    cleanup_errors: list[str] = []

    for host_if in reversed(created.veth_host_ifs):
        try:
            exists = interface_exists(host_if)
        except SetupError as exc:
            cleanup_errors.append(str(exc))
            continue
        if exists:
            res = subprocess.run(
                ["ip", "link", "del", "dev", host_if],
                text=True,
                capture_output=True,
            )
            if res.returncode != 0:
                cleanup_errors.append(f"delete {host_if}: {(res.stderr or '').strip()}")

    if created.bridge:
        try:
            br_exists = interface_exists(created.bridge)
        except SetupError as exc:
            cleanup_errors.append(str(exc))
            br_exists = False
        if br_exists:
            res = subprocess.run(
                ["ip", "link", "del", "dev", created.bridge],
                text=True,
                capture_output=True,
            )
            if res.returncode != 0:
                cleanup_errors.append(f"delete {created.bridge}: {(res.stderr or '').strip()}")

    existing_ns: set[str] = set()
    try:
        existing_ns = list_existing_namespaces()
    except SetupError as exc:
        cleanup_errors.append(str(exc))

    for ns in reversed(created.namespaces):
        if ns in existing_ns:
            res = subprocess.run(
                ["ip", "netns", "del", ns],
                text=True,
                capture_output=True,
            )
            if res.returncode != 0:
                cleanup_errors.append(f"delete netns {ns}: {(res.stderr or '').strip()}")

    return cleanup_errors


def create_topology(created: CreatedResources) -> None:
    for ns in ALL_NSES:
        run_cmd(["ip", "netns", "add", ns], f"Create namespace '{ns}'")
        created.namespaces.append(ns)

    run_cmd(["ip", "link", "add", "name", BRIDGE_NAME, "type", "bridge"], f"Create bridge '{BRIDGE_NAME}'")
    created.bridge = BRIDGE_NAME

    disable_ipv6_on_interface(BRIDGE_NAME)

    for host_if, ns in VETH_PAIRS:
        run_cmd(
            ["ip", "link", "add", "name", host_if, "type", "veth", "peer", "name", "eth0", "netns", ns],
            f"Create veth pair '{host_if}' <-> '{ns}:eth0'",
        )
        created.veth_host_ifs.append(host_if)
        disable_ipv6_on_interface(host_if)

    for host_if, _ in VETH_PAIRS:
        run_cmd(
            ["ip", "link", "set", "dev", host_if, "master", BRIDGE_NAME],
            f"Attach '{host_if}' to bridge '{BRIDGE_NAME}'",
        )

    run_cmd(
        ["ip", "netns", "exec", SERVER_NS, "ip", "addr", "add", SERVER_IP, "dev", "eth0"],
        f"Assign {SERVER_IP} to '{SERVER_NS}:eth0'",
    )

    run_cmd(["ip", "link", "set", "dev", BRIDGE_NAME, "up"], f"Bring up '{BRIDGE_NAME}'")
    for host_if, _ in VETH_PAIRS:
        run_cmd(["ip", "link", "set", "dev", host_if, "up"], f"Bring up '{host_if}'")

    for ns in ALL_NSES:
        run_cmd(["ip", "netns", "exec", ns, "ip", "link", "set", "dev", "lo", "up"], f"Bring up '{ns}:lo'")
        run_cmd(["ip", "netns", "exec", ns, "ip", "link", "set", "dev", "eth0", "up"], f"Bring up '{ns}:eth0'")


def verify_topology() -> None:
    existing_ns = list_existing_namespaces()
    missing_ns = [ns for ns in ALL_NSES if ns not in existing_ns]
    if missing_ns:
        raise SetupError(f"Verification failed: missing namespaces: {', '.join(missing_ns)}")

    ipv6_disabled = run_cmd(
        ["sysctl", "-n", f"net.ipv6.conf.{BRIDGE_NAME}.disable_ipv6"],
        f"Verify IPv6 disabled on '{BRIDGE_NAME}'",
    ).stdout.strip()
    if ipv6_disabled != "1":
        raise SetupError(
            f"Verification failed: expected net.ipv6.conf.{BRIDGE_NAME}.disable_ipv6=1, got '{ipv6_disabled}'"
        )

    br_res = run_cmd(["ip", "-j", "addr", "show", "dev", BRIDGE_NAME], f"Inspect '{BRIDGE_NAME}' addresses")
    br_info = parse_json_output(br_res.stdout, f"Parse '{BRIDGE_NAME}' address info")
    if not isinstance(br_info, list) or not br_info:
        raise SetupError(f"Verification failed: bridge '{BRIDGE_NAME}' not found.")
    br_flags = br_info[0].get("flags", [])
    if "UP" not in br_flags:
        raise SetupError(f"Verification failed: bridge '{BRIDGE_NAME}' is not UP.")
    br_addrs = br_info[0].get("addr_info", [])
    if br_addrs:
        raise SetupError(
            f"Verification failed: bridge '{BRIDGE_NAME}' must stay unnumbered, found addresses: {br_addrs}"
        )

    slaves_res = run_cmd(
        ["ip", "-j", "link", "show", "master", BRIDGE_NAME],
        f"Verify bridge slaves on '{BRIDGE_NAME}'",
    )
    slaves_data = parse_json_output(slaves_res.stdout, f"Parse '{BRIDGE_NAME}' slave links")
    if not isinstance(slaves_data, list):
        raise SetupError(f"[Parse '{BRIDGE_NAME}' slave links] Expected JSON list.")
    slaves = {entry.get("ifname") for entry in slaves_data if isinstance(entry, dict)}
    expected_slaves = {host_if for host_if, _ in VETH_PAIRS}
    if slaves != expected_slaves:
        raise SetupError(
            f"Verification failed: expected bridge slaves {sorted(expected_slaves)}, got {sorted(slaves)}"
        )

    for host_if, _ in VETH_PAIRS:
        veth_ipv6_disabled = run_cmd(
            ["sysctl", "-n", f"net.ipv6.conf.{host_if}.disable_ipv6"],
            f"Verify IPv6 disabled on '{host_if}'",
        ).stdout.strip()
        if veth_ipv6_disabled != "1":
            raise SetupError(
                f"Verification failed: expected net.ipv6.conf.{host_if}.disable_ipv6=1, got '{veth_ipv6_disabled}'"
            )

        veth_res = run_cmd(["ip", "-j", "addr", "show", "dev", host_if], f"Inspect '{host_if}' addresses")
        veth_info = parse_json_output(veth_res.stdout, f"Parse '{host_if}' address info")
        if not isinstance(veth_info, list) or not veth_info:
            raise SetupError(f"Verification failed: interface '{host_if}' not found.")
        veth_addrs = veth_info[0].get("addr_info", [])
        if veth_addrs:
            raise SetupError(
                f"Verification failed: host veth '{host_if}' must stay unnumbered, found addresses: {veth_addrs}"
            )

    expected_ns_ifs = {"lo", "eth0"}
    for ns in ALL_NSES:
        ns_links_res = run_cmd(
            ["ip", "netns", "exec", ns, "ip", "-j", "link", "show"],
            f"Verify interfaces in '{ns}'",
        )
        ns_links = parse_json_output(ns_links_res.stdout, f"Parse interfaces in '{ns}'")
        if not isinstance(ns_links, list):
            raise SetupError(f"[Parse interfaces in '{ns}'] Expected JSON list.")
        actual_ifs = {entry.get("ifname") for entry in ns_links if isinstance(entry, dict)}
        if actual_ifs != expected_ns_ifs:
            raise SetupError(
                f"Verification failed: expected interfaces {sorted(expected_ns_ifs)} in '{ns}', got {sorted(actual_ifs)}"
            )

        rt4_res = run_cmd(
            ["ip", "netns", "exec", ns, "ip", "-j", "-4", "route", "show"],
            f"Verify IPv4 routes in '{ns}'",
        )
        routes4 = parse_json_output(rt4_res.stdout, f"Parse IPv4 routes in '{ns}'")
        if not isinstance(routes4, list):
            raise SetupError(f"[Parse IPv4 routes in '{ns}'] Expected JSON list.")
        default4 = [r for r in routes4 if isinstance(r, dict) and r.get("dst") == "default"]
        if default4:
            raise SetupError(
                f"Verification failed: unexpected IPv4 default route in '{ns}': {default4}"
            )

        rt6_res = run_cmd(
            ["ip", "netns", "exec", ns, "ip", "-j", "-6", "route", "show"],
            f"Verify IPv6 routes in '{ns}'",
        )
        routes6 = parse_json_output(rt6_res.stdout, f"Parse IPv6 routes in '{ns}'")
        if not isinstance(routes6, list):
            raise SetupError(f"[Parse IPv6 routes in '{ns}'] Expected JSON list.")
        default6 = [r for r in routes6 if isinstance(r, dict) and r.get("dst") == "default"]
        if default6:
            raise SetupError(
                f"Verification failed: unexpected IPv6 default route in '{ns}': {default6}"
            )

    srv_res = run_cmd(
        ["ip", "netns", "exec", SERVER_NS, "ip", "-j", "-4", "addr", "show", "dev", "eth0"],
        f"Verify IPv4 on '{SERVER_NS}:eth0'",
    )
    srv_info = parse_json_output(srv_res.stdout, f"Parse '{SERVER_NS}:eth0' address info")
    if not isinstance(srv_info, list) or not srv_info:
        raise SetupError(f"Verification failed: interface '{SERVER_NS}:eth0' not found.")
    srv_cidrs = {
        f"{a.get('local')}/{a.get('prefixlen')}"
        for iface in srv_info
        if isinstance(iface, dict)
        for a in iface.get("addr_info", [])
        if isinstance(a, dict)
    }
    if SERVER_IP not in srv_cidrs:
        raise SetupError(
            f"Verification failed: expected {SERVER_IP} on '{SERVER_NS}:eth0', found {sorted(srv_cidrs)}"
        )


def main() -> int:
    created = CreatedResources(namespaces=[], veth_host_ifs=[])
    try:
        require_root()
        check_collisions()
        create_topology(created)
        verify_topology()
    except SetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        rollback_errors = rollback(created)
        if rollback_errors:
            print(
                f"Rollback warnings: {'; '.join(rollback_errors)}",
                file=sys.stderr,
            )
        elif created.bridge or created.namespaces or created.veth_host_ifs:
            print("Rollback completed: partially created lab resources removed.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"UNEXPECTED ERROR: {exc}", file=sys.stderr)
        rollback_errors = rollback(created)
        if rollback_errors:
            print(
                f"Rollback warnings: {'; '.join(rollback_errors)}",
                file=sys.stderr,
            )
        elif created.bridge or created.namespaces or created.veth_host_ifs:
            print("Rollback completed: partially created lab resources removed.", file=sys.stderr)
        return 1

    print(f"Laboratory topology '{BRIDGE_NAME}' created and verified successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())