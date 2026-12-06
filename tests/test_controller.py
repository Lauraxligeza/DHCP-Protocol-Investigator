import math
import subprocess
import sys
from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from python.laboratory import controller


@pytest.mark.parametrize(
    "timeout", [0.1, 1, 3.0, 5, 60, 120.5]
)
def test_valid_timeout(timeout):
    assert controller.validate_timeout(timeout) is None


@pytest.mark.parametrize(
    "timeout",
    [
        0, -1, -0.5,
        math.inf, -math.inf, math.nan,
        True, False, None, "3", [], {},
    ],
)
def test_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="finite positive"):
        controller.validate_timeout(timeout)


@pytest.fixture
def controller_system(monkeypatch):
    operations = []

    host = Mock(side_effect=lambda: operations.append("host"))
    topology = Mock(side_effect=lambda: operations.append("topology"))
    veth = Mock(side_effect=lambda: operations.append("veth"))

    def get_mac():
        operations.append("mac")
        return "02:00:00:00:00:fe"

    mac = Mock(side_effect=get_mac)

    @contextmanager
    def managed():
        operations.append("server_start")
        try:
            yield
        finally:
            operations.append("server_stop")

    run = Mock(side_effect=lambda *a, **kw: operations.append("client"))

    mock_subprocess = Mock()
    mock_subprocess.run = run

    monkeypatch.setattr(controller, "verify_host_namespace", host)
    monkeypatch.setattr(controller, "verify_topology", topology)
    monkeypatch.setattr(controller, "verify_veth_connections", veth)
    monkeypatch.setattr(controller, "get_lab_server_mac", mac)
    monkeypatch.setattr(controller, "managed_server", managed)
    monkeypatch.setattr(controller, "subprocess", mock_subprocess)

    return operations, host, topology, veth, mac, run


@pytest.mark.parametrize("namespace", ["client1", "client2"])
def test_authorized_namespace(controller_system, namespace):
    operations, _, _, _, _, _ = controller_system

    controller.run_discovery(namespace, 3.0)

    assert operations == [
        "host", "topology", "veth", "mac",
        "server_start", "client", "server_stop",
    ]


@pytest.mark.parametrize(
    "namespace",
    ["dhcp-srv", "default", "ssh-client", "ssh-server", "", "client3"],
)
def test_unauthorized_namespace(controller_system, namespace):
    operations, _, _, _, _, run = controller_system

    with pytest.raises(ValueError, match="Unauthorized namespace"):
        controller.run_discovery(namespace, 3.0)

    assert operations == []
    run.assert_not_called()


@pytest.mark.parametrize("timeout", [0, -1, math.nan, True])
def test_invalid_timeout_prevents_execution(controller_system, timeout):
    operations, _, _, _, _, run = controller_system

    with pytest.raises(ValueError):
        controller.run_discovery("client1", timeout)

    assert operations == []
    run.assert_not_called()


@pytest.mark.parametrize("renew_once", [True, False])
def test_client_command(controller_system, renew_once):
    _, _, _, _, _, run = controller_system

    controller.run_discovery("client1", 3.0, renew_once)

    project_root = controller.Path(
        controller.__file__
    ).resolve().parents[2]

    expected = [
        "ip", "netns", "exec", "client1",
        sys.executable,
        "-m", "python.laboratory.dhcp_client",
        "--timeout", "3.0",
        "--server-mac", "02:00:00:00:00:fe",
    ]

    if renew_once:
        expected.append("--renew-once")

    run.assert_called_once_with(expected, check=True, cwd=project_root)


@pytest.mark.parametrize("stage", [1, 2, 3, 4])
def test_failed_safety_check_prevents_start(controller_system, stage):
    operations, _, _, _, _, run = controller_system

    check = controller_system[stage]
    check.side_effect = RuntimeError("Safety check failed")

    with pytest.raises(RuntimeError, match="Safety check failed"):
        controller.run_discovery("client1", 3.0)

    assert "server_start" not in operations
    run.assert_not_called()


def test_server_cleanup_after_client_failure(controller_system):
    operations, _, _, _, _, run = controller_system

    def fail(*args, **kwargs):
        operations.append("client")
        raise subprocess.CalledProcessError(1, args[0])

    run.side_effect = fail

    with pytest.raises(subprocess.CalledProcessError):
        controller.run_discovery("client1", 3.0)

    assert operations[-3:] == [
        "server_start", "client", "server_stop",
    ]


def test_server_cleanup_after_interrupt(controller_system):
    operations, _, _, _, _, run = controller_system

    run.side_effect = KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        controller.run_discovery("client1", 3.0)

    assert operations[-1] == "server_stop"


def test_server_start_failure(controller_system, monkeypatch):
    operations, _, _, _, _, run = controller_system

    @contextmanager
    def failed_server():
        raise RuntimeError("Server startup failed")
        yield

    monkeypatch.setattr(
        controller, "managed_server", failed_server
    )

    with pytest.raises(RuntimeError, match="Server startup failed"):
        controller.run_discovery("client1", 3.0)

    run.assert_not_called()

@pytest.mark.parametrize(
    "renew_once,release_after,expected_flags",
    [
        (False, False, []),
        (True, False, ["--renew-once"]),
        (False, True, ["--release-after"]),
        (True, True, ["--renew-once", "--release-after"]),
    ],
)
def test_controller_experiment_flags(
    controller_system,
    renew_once,
    release_after,
    expected_flags,
):
    _, _, _, _, _, run = controller_system

    controller.run_discovery(
        "client1",
        3.0,
        renew_once=renew_once,
        release_after=release_after,
    )

    command = run.call_args.args[0]

    actual_flags = [
        flag for flag in command
        if flag in ("--renew-once", "--release-after")
    ]

    assert actual_flags == expected_flags
    assert run.call_args.kwargs == {
        "check": True,
        "cwd": controller.Path(controller.__file__).resolve().parents[2],
    }

@pytest.mark.parametrize(
    "flags,expected",
    [
        ([], (False, False, False)),
        (["--renew-once"], (True, False, False)),
        (["--release-after"], (False, True, False)),
        (
            ["--renew-once", "--rebind-on-timeout"],
            (True, False, True),
        ),
        (
            [
                "--renew-once",
                "--release-after",
                "--rebind-on-timeout",
            ],
            (True, True, True),
        ),
    ],
)
def test_controller_cli_flags(monkeypatch, flags, expected):
    from unittest.mock import Mock

    runner = Mock()

    monkeypatch.setattr(controller, "run_discovery", runner)
    monkeypatch.setattr(
        controller.sys,
        "argv",
        ["controller.py", "client1", *flags],
    )

    controller.main()

    runner.assert_called_once_with(
        namespace="client1",
        timeout=3.0,
        renew_once=expected[0],
        release_after=expected[1],
        rebind_on_timeout=expected[2],
        diagnostics=False,
    )


def test_controller_cli_rebinding_requires_renewal(monkeypatch):
    from unittest.mock import Mock

    runner = Mock()

    monkeypatch.setattr(controller, "run_discovery", runner)
    monkeypatch.setattr(
        controller.sys,
        "argv",
        ["controller.py", "client1", "--rebind-on-timeout"],
    )

    with pytest.raises(SystemExit) as exc:
        controller.main()

    assert exc.value.code == 2
    runner.assert_not_called()


def test_controller_direct_rebinding_requires_renewal(monkeypatch):
    from unittest.mock import Mock

    verify = Mock()
    monkeypatch.setattr(controller, "verify_host_namespace", verify)

    with pytest.raises(ValueError, match="Rebinding requires renewal"):
        controller.run_discovery(
            namespace="client1",
            timeout=3.0,
            rebind_on_timeout=True,
        )

    verify.assert_not_called()

@pytest.mark.parametrize("diagnostics", [False, True])
def test_controller_diagnostics_command(controller_system, diagnostics):
    _, _, _, _, _, run = controller_system
    controller.run_discovery("client1", 3.0, diagnostics=diagnostics)
    command = run.call_args.args[0]
    assert command.count("--diagnostics") == int(diagnostics)
    assert run.call_args.kwargs == {
        "check": True,
        "cwd": controller.Path(controller.__file__).resolve().parents[2],
    }


def test_controller_cli_diagnostics(monkeypatch):
    runner = Mock()
    monkeypatch.setattr(controller, "run_discovery", runner)
    monkeypatch.setattr(
        controller.sys, "argv",
        ["controller.py", "client1", "--diagnostics", "--renew-once"],
    )
    controller.main()
    runner.assert_called_once_with(
        namespace="client1",
        timeout=3.0,
        renew_once=True,
        release_after=False,
        rebind_on_timeout=False,
        diagnostics=True,
    )
