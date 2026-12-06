import math
import os
from pathlib import Path
import re
import subprocess
import time
import fcntl
import stat
from contextlib import contextmanager
from typing import Iterator
import sys

_DHCP_NETNS = "dhcp-srv"
_DNSMASQ_CONF_PATH = Path(__file__).resolve().parent / "dnsmasq.conf"
_DNSMASQ_PID_RE = re.compile(r'"dnsmasq",pid=(\d+)')
_SERVER_LOCK_PATH = Path("/run/dhcp-investigator/server.lock")
_PID_RE = re.compile(r"pid=(\d+)")


def _inspect_dhcp_sockets() -> list[str]:
    """Run socket inspection in the dhcp-srv namespace and return matching UNCONN lines."""
    result = subprocess.run(
        ["ip", "netns", "exec", _DHCP_NETNS, "ss", "-lunp"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to inspect DHCP server sockets: {result.stderr.strip()}"
        )
    if not result.stdout.strip():
        return []

    sockets = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "UNCONN":
            continue
        if fields[3].endswith(":67"):
            sockets.append(line)
    return sockets


def is_dhcp_port_occupied() -> bool:
    """Return True if any process is listening on UDP port 67 in dhcp-srv."""
    return bool(_inspect_dhcp_sockets())


def get_dhcp_server_pids() -> list[int]:
    """Return sorted unique PIDs of dnsmasq processes listening on UDP port 67."""
    pids: set[int] = set()
    for line in _inspect_dhcp_sockets():
        for match in _DNSMASQ_PID_RE.finditer(line):
            pids.add(int(match.group(1)))

    return sorted(pids)


def verify_startup_conditions() -> None:
    """Verify privileges, config file presence, and availability of UDP port 67."""
    if os.geteuid() != 0:
        raise PermissionError("Root privileges (euid 0) are required to start the DHCP server.")

    if not _DNSMASQ_CONF_PATH.is_file():
        raise FileNotFoundError(f"Missing dnsmasq configuration file: {_DNSMASQ_CONF_PATH}")

    if is_dhcp_port_occupied():
        raise RuntimeError("UDP port 67 is already occupied in the dhcp-srv namespace.")


def start_server() -> subprocess.Popen:
    """Verify startup conditions and launch dnsmasq in the dhcp-srv namespace."""
    verify_startup_conditions()

    command = [
        "ip",
        "netns",
        "exec",
        _DHCP_NETNS,
        "dnsmasq",
        "--no-daemon",
        f"--conf-file={_DNSMASQ_CONF_PATH}",
    ]
    return subprocess.Popen(
        command,
        stdout=sys.stderr,
        stderr=sys.stderr,
)


def wait_for_server_ready(
    process: subprocess.Popen,
    timeout: float = 5.0,
) -> None:
    """Wait until process is the sole owner of UDP port 67 in the dhcp-srv namespace."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")

    deadline = time.monotonic() + timeout

    while True:
        exit_code = process.poll()
        if exit_code is not None:
            raise RuntimeError(
                f"DHCP server process exited prematurely with code {exit_code}."
            )

        sockets = _inspect_dhcp_sockets()
        if sockets:
            for line in sockets:
                socket_pids = {
                    int(match.group(1))
                    for match in _PID_RE.finditer(line)
                }
                if socket_pids != {process.pid}:
                    raise RuntimeError(
                        f"Unexpected UDP port 67 socket ownership: {line}"
                    )
            if process.poll() is not None:
                raise RuntimeError("DHCP server exited during readiness verification.")
            return

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"DHCP server did not become ready within {timeout} seconds."
            )

        time.sleep(min(0.1, remaining))

def stop_server(
    process: subprocess.Popen,
    timeout: float = 5.0,
) -> None:
    """Stop the given server process gracefully, escalating to SIGKILL on timeout."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")

    if process.poll() is not None:
        return

    process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()

@contextmanager
def managed_server(timeout: float = 5.0) -> Iterator[subprocess.Popen]:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")

    with server_lock():
        process = start_server()
        try:
            wait_for_server_ready(process, timeout=timeout)
            yield process
        finally:
            stop_server(process, timeout=timeout)

@contextmanager
def server_lock() -> Iterator[None]:
    """Acquire an exclusive non-blocking lock on the DHCP server lock file."""
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required to acquire the server lock.")

    verify_runtime_directory()

    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(_SERVER_LOCK_PATH, flags, 0o600)
    try:
        verify_lock_file(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(
                f"Another DHCP server controller already holds {_SERVER_LOCK_PATH}."
            ) from exc

        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)

def verify_runtime_directory() -> None:
    """Ensure the runtime directory is root-owned and not writable by other users."""
    runtime_dir = _SERVER_LOCK_PATH.parent
    try:
        runtime_dir.mkdir(mode=0o700)
    except FileExistsError:
        pass

    st = runtime_dir.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Runtime directory must not be a symlink: {runtime_dir}")

    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(f"Runtime path is not a directory: {runtime_dir}")

    if st.st_uid != 0:
        raise PermissionError(
            f"Runtime directory must be owned by root (uid 0), got uid {st.st_uid}: {runtime_dir}"
        )

    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PermissionError(
            f"Runtime directory must not be group- or world-writable: {runtime_dir}"
        )

def verify_lock_file(fd: int) -> None:
    """Verify that an open lock file descriptor points to a safe root-owned regular file."""
    st = os.fstat(fd)

    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError("Lock file must be a regular file.")

    if st.st_uid != 0:
        raise PermissionError(
            f"Lock file must be owned by root (uid 0), got uid {st.st_uid}."
        )

    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PermissionError("Lock file must not be group- or world-writable.")

    if st.st_nlink != 1:
        raise RuntimeError(
            f"Lock file must have exactly one hard link, got {st.st_nlink}."
        )