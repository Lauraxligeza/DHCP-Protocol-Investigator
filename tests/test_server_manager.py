import subprocess
from sys import stdout
import pytest
from contextlib import nullcontext
from python.laboratory import server_manager


@pytest.fixture
def mock_ss(monkeypatch):
    def configure(stdout="", returncode=0, stderr=""):
        def mock_run(*args, **kwargs):
            return subprocess.CompletedProcess(
                args=args[0],
                returncode=returncode,
                stdout=stdout,
                stderr=stderr,
            )

        monkeypatch.setattr(
            server_manager.subprocess, "run", mock_run
        )

    return configure


def test_no_running_server(mock_ss):
    mock_ss(
        "State Recv-Q Send-Q Local Address:Port "
        "Peer Address:Port Process"
    )

    assert server_manager.get_dhcp_server_pids() == []


def test_empty_output(mock_ss):
    mock_ss("")

    assert server_manager.get_dhcp_server_pids() == []


def test_whitespace_output(mock_ss):
    mock_ss("  \n  ")

    assert server_manager.get_dhcp_server_pids() == []


def test_single_server(mock_ss):
    mock_ss(
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=1039384,fd=4))'
    )

    assert server_manager.get_dhcp_server_pids() == [1039384]


def test_multiple_servers(mock_ss):
    mock_ss(
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=300,fd=4))\n'
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=100,fd=4))\n'
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=200,fd=4))'
    )

    assert server_manager.get_dhcp_server_pids() == [100, 200, 300]


def test_duplicate_pid(mock_ss):
    line = (
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=100,fd=4))'
    )

    mock_ss(f"{line}\n{line}")

    assert server_manager.get_dhcp_server_pids() == [100]


def test_multiple_pids_on_single_socket(mock_ss):
    mock_ss(
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=300,fd=4),'
        '("dnsmasq",pid=100,fd=5))'
    )

    assert server_manager.get_dhcp_server_pids() == [100, 300]


@pytest.mark.parametrize("port", [53, 68, 167, 6767, 670])
def test_unrelated_port(mock_ss, port):
    mock_ss(
        f'UNCONN 0 0 0.0.0.0%eth0:{port} 0.0.0.0:* '
        'users:(("dnsmasq",pid=100,fd=4))'
    )

    assert server_manager.get_dhcp_server_pids() == []


@pytest.mark.parametrize(
    "process", ["dhclient", "python", "systemd-network"]
)
def test_unrelated_process(mock_ss, process):
    mock_ss(
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        f'users:(("{process}",pid=100,fd=4))'
    )

    assert server_manager.get_dhcp_server_pids() == []


def test_leading_whitespace(mock_ss):
    mock_ss(
        '    UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=100,fd=4))'
    )

    assert server_manager.get_dhcp_server_pids() == [100]


def test_missing_process_information(mock_ss):
    mock_ss(
        "UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:*"
    )

    assert server_manager.get_dhcp_server_pids() == []


def test_failed_inspection(mock_ss):
    mock_ss(
        returncode=1,
        stderr="Cannot open network namespace",
    )

    with pytest.raises(
        RuntimeError, match="Failed to inspect DHCP server sockets"
    ):
        server_manager.get_dhcp_server_pids()


def test_failed_inspection_with_stdout(mock_ss):
    mock_ss(
        stdout="Incomplete socket information",
        returncode=1,
        stderr="Permission denied",
    )

    with pytest.raises(RuntimeError, match="Permission denied"):
        server_manager.get_dhcp_server_pids()


def test_subprocess_arguments(monkeypatch):
    def mock_run(args, **kwargs):
        assert args == [
            "ip", "netns", "exec", "dhcp-srv", "ss", "-lunp"
        ]

        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["check"] is False

        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(
        server_manager.subprocess, "run", mock_run
    )

    assert server_manager.get_dhcp_server_pids() == []

@pytest.mark.parametrize(
    "process", ["dnsmasq", "python", "dhclient"]
)
def test_port_occupied(mock_ss, process):
    mock_ss(
        'UNCONN 0 0 0.0.0.0%eth0:67 0.0.0.0:* '
        f'users:(("{process}",pid=100,fd=4))'
    )

    assert server_manager.is_dhcp_port_occupied() is True


def test_port_occupied_without_process_info(mock_ss):
    mock_ss("UNCONN 0 0 0.0.0.0:67 0.0.0.0:*")

    assert server_manager.is_dhcp_port_occupied() is True


@pytest.mark.parametrize("port", [53, 68, 167, 670, 6767])
def test_port_unoccupied(mock_ss, port):
    mock_ss(
        f'UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:* '
        'users:(("dnsmasq",pid=100,fd=4))'
    )

    assert server_manager.is_dhcp_port_occupied() is False


def test_remote_port_67_ignored(mock_ss):
    mock_ss("UNCONN 0 0 0.0.0.0:68 10.99.0.1:67")

    assert server_manager.is_dhcp_port_occupied() is False


@pytest.mark.parametrize("output", ["", "  ", "State Recv-Q Send-Q"])
def test_port_empty_output(mock_ss, output):
    mock_ss(output)

    assert server_manager.is_dhcp_port_occupied() is False


def test_port_inspection_failure(mock_ss):
    mock_ss(returncode=1, stderr="Permission denied")

    with pytest.raises(RuntimeError, match="Permission denied"):
        server_manager.is_dhcp_port_occupied()


def test_unknown_process_occupies_port(mock_ss):
    mock_ss(
        'UNCONN 0 0 0.0.0.0:67 0.0.0.0:* '
        'users:(("python",pid=100,fd=4))'
    )

    assert server_manager.is_dhcp_port_occupied() is True
    assert server_manager.get_dhcp_server_pids() == []

@pytest.fixture
def startup_system(monkeypatch, tmp_path):
    config = tmp_path / "dnsmasq.conf"
    config.touch()

    monkeypatch.setattr(
        server_manager.os, "geteuid", lambda: 0
    )
    monkeypatch.setattr(
        server_manager, "_DNSMASQ_CONF_PATH", config
    )
    monkeypatch.setattr(
        server_manager, "is_dhcp_port_occupied", lambda: False
    )

    return config


def test_startup_conditions_valid(startup_system):
    assert server_manager.verify_startup_conditions() is None


@pytest.mark.parametrize("uid", [1, 1000, 65534])
def test_startup_requires_root(startup_system, monkeypatch, uid):
    monkeypatch.setattr(
        server_manager.os, "geteuid", lambda: uid
    )

    with pytest.raises(PermissionError, match="Root privileges"):
        server_manager.verify_startup_conditions()


def test_startup_missing_config(startup_system):
    startup_system.unlink()

    with pytest.raises(FileNotFoundError, match="Missing dnsmasq"):
        server_manager.verify_startup_conditions()


def test_startup_config_is_directory(startup_system):
    startup_system.unlink()
    startup_system.mkdir()

    with pytest.raises(FileNotFoundError):
        server_manager.verify_startup_conditions()


def test_startup_port_occupied(startup_system, monkeypatch):
    monkeypatch.setattr(
        server_manager, "is_dhcp_port_occupied", lambda: True
    )

    with pytest.raises(RuntimeError, match="already occupied"):
        server_manager.verify_startup_conditions()


def test_startup_inspection_failure(startup_system, monkeypatch):
    def fail():
        raise RuntimeError("Socket inspection failed")

    monkeypatch.setattr(
        server_manager, "is_dhcp_port_occupied", fail
    )

    with pytest.raises(RuntimeError, match="Socket inspection failed"):
        server_manager.verify_startup_conditions()


def test_startup_nonroot_skips_inspection(
    startup_system, monkeypatch
):
    monkeypatch.setattr(
        server_manager.os, "geteuid", lambda: 1000
    )

    def unexpected_inspection():
        pytest.fail("Socket inspection should not occur.")

    monkeypatch.setattr(
        server_manager,
        "is_dhcp_port_occupied",
        unexpected_inspection,
    )

    with pytest.raises(PermissionError):
        server_manager.verify_startup_conditions()


def test_startup_missing_config_skips_inspection(
    startup_system, monkeypatch
):
    startup_system.unlink()

    def unexpected_inspection():
        pytest.fail("Socket inspection should not occur.")

    monkeypatch.setattr(
        server_manager,
        "is_dhcp_port_occupied",
        unexpected_inspection,
    )

    with pytest.raises(FileNotFoundError):
        server_manager.verify_startup_conditions()

@pytest.fixture
def readiness_system(monkeypatch):
    from unittest.mock import Mock

    process = Mock()
    process.pid = 12345
    process.poll.return_value = None

    clock = {"now": 1000.0}
    sleeps = []
    sockets = []

    def mock_sleep(delay):
        sleeps.append(delay)
        clock["now"] += delay

    monkeypatch.setattr(
        server_manager.time, "monotonic", lambda: clock["now"]
    )
    monkeypatch.setattr(
        server_manager.time, "sleep", mock_sleep
    )
    monkeypatch.setattr(
        server_manager, "_inspect_dhcp_sockets", lambda: sockets
    )

    return process, clock, sleeps, sockets


def test_start_server(monkeypatch):
    from unittest.mock import Mock

    process = Mock()
    calls = []

    monkeypatch.setattr(
        server_manager,
        "verify_startup_conditions",
        lambda: calls.append("validated"),
    )

    def mock_popen(command, **kwargs):
        assert kwargs == {
            "stdout": server_manager.sys.stderr,
            "stderr": server_manager.sys.stderr,
        }

        calls.append(command)
        return process

    monkeypatch.setattr(
        server_manager.subprocess, "Popen", mock_popen
    )

    assert server_manager.start_server() is process

    assert calls == [
        "validated",
        [
            "ip",
            "netns",
            "exec",
            "dhcp-srv",
            "dnsmasq",
            "--no-daemon",
            f"--conf-file={server_manager._DNSMASQ_CONF_PATH}",
        ],
    ]


def test_start_server_validation_failure(monkeypatch):
    def fail():
        raise RuntimeError("Port occupied")

    def unexpected_start(*args, **kwargs):
        pytest.fail("Process must not start.")

    monkeypatch.setattr(
        server_manager, "verify_startup_conditions", fail
    )
    monkeypatch.setattr(
        server_manager.subprocess, "Popen", unexpected_start
    )

    with pytest.raises(RuntimeError, match="Port occupied"):
        server_manager.start_server()


def test_start_server_popen_failure(monkeypatch):
    monkeypatch.setattr(
        server_manager, "verify_startup_conditions", lambda: None
    )

    def fail(*args, **kwargs):
        raise FileNotFoundError("dnsmasq not found")

    monkeypatch.setattr(
        server_manager.subprocess, "Popen", fail
    )

    with pytest.raises(FileNotFoundError, match="dnsmasq"):
        server_manager.start_server()


def test_server_immediately_ready(readiness_system):
    process, _, sleeps, sockets = readiness_system

    sockets.append(
        'UNCONN 0 0 0.0.0.0:67 0.0.0.0:* '
        'users:(("dnsmasq",pid=12345,fd=4))'
    )

    assert server_manager.wait_for_server_ready(process) is None
    assert sleeps == []


def test_server_delayed_readiness(readiness_system, monkeypatch):
    process, _, sleeps, _ = readiness_system

    responses = iter([
        [],
        [],
        ['users:(("dnsmasq",pid=12345,fd=4))'],
    ])

    monkeypatch.setattr(
        server_manager,
        "_inspect_dhcp_sockets",
        lambda: next(responses),
    )

    server_manager.wait_for_server_ready(process)

    assert sleeps == pytest.approx([0.1, 0.1])


@pytest.mark.parametrize("exit_code", [0, 1, 2, -15])
def test_server_premature_exit(readiness_system, exit_code):
    process, _, sleeps, _ = readiness_system
    process.poll.return_value = exit_code

    with pytest.raises(RuntimeError, match="exited prematurely"):
        server_manager.wait_for_server_ready(process)

    assert sleeps == []


@pytest.mark.parametrize("timeout", [0.1, 0.25, 0.5, 1.0])
def test_server_readiness_timeout(readiness_system, timeout):
    process, clock, sleeps, _ = readiness_system

    with pytest.raises(TimeoutError, match="did not become ready"):
        server_manager.wait_for_server_ready(process, timeout)

    assert clock["now"] == pytest.approx(1000.0 + timeout)
    assert sum(sleeps) == pytest.approx(timeout)
    assert all(0 < delay <= 0.1 for delay in sleeps)


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        True,
        False,
        None,
        "5",
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_invalid_readiness_timeout(readiness_system, timeout):
    process, _, sleeps, _ = readiness_system

    with pytest.raises(ValueError, match="finite positive"):
        server_manager.wait_for_server_ready(process, timeout)

    process.poll.assert_not_called()
    assert sleeps == []


@pytest.mark.parametrize(
    "owner",
    [
        'users:(("dnsmasq",pid=99999,fd=4))',
        'users:(("python",pid=99999,fd=4))',
        'users:(("dnsmasq",pid=12345,fd=4),'
        '("dnsmasq",pid=99999,fd=5))',
        "",
    ],
)
def test_unexpected_socket_owner(readiness_system, owner):
    process, _, _, sockets = readiness_system

    sockets.append(
        f"UNCONN 0 0 0.0.0.0:67 0.0.0.0:* {owner}"
    )

    with pytest.raises(RuntimeError, match="socket ownership"):
        server_manager.wait_for_server_ready(process)


def test_multiple_expected_sockets(readiness_system):
    process, _, _, sockets = readiness_system

    sockets.extend([
        'users:(("dnsmasq",pid=12345,fd=4))',
        'users:(("dnsmasq",pid=12345,fd=5))',
    ])

    assert server_manager.wait_for_server_ready(process) is None


def test_expected_and_unknown_socket(readiness_system):
    process, _, _, sockets = readiness_system

    sockets.extend([
        'users:(("dnsmasq",pid=12345,fd=4))',
        "UNCONN 0 0 0.0.0.0:67 0.0.0.0:*",
    ])

    with pytest.raises(RuntimeError, match="socket ownership"):
        server_manager.wait_for_server_ready(process)


def test_server_exits_during_verification(readiness_system):
    process, _, _, sockets = readiness_system

    process.poll.side_effect = [None, 1]
    sockets.append('users:(("dnsmasq",pid=12345,fd=4))')

    with pytest.raises(
        RuntimeError, match="exited during readiness"
    ):
        server_manager.wait_for_server_ready(process)


def test_readiness_inspection_failure(
    readiness_system, monkeypatch
):
    process, _, _, _ = readiness_system

    def fail():
        raise RuntimeError("Socket inspection failed")

    monkeypatch.setattr(
        server_manager, "_inspect_dhcp_sockets", fail
    )

    with pytest.raises(RuntimeError, match="Socket inspection failed"):
        server_manager.wait_for_server_ready(process)


@pytest.fixture
def shutdown_process():
    from unittest.mock import Mock

    process = Mock()
    process.pid = 12345
    process.poll.return_value = None
    process.wait.return_value = 0

    return process


@pytest.mark.parametrize("exit_code", [0, 1, -15, -9])
def test_stop_already_terminated(shutdown_process, exit_code):
    shutdown_process.poll.return_value = exit_code

    server_manager.stop_server(shutdown_process)

    shutdown_process.terminate.assert_not_called()
    shutdown_process.kill.assert_not_called()
    shutdown_process.wait.assert_not_called()


def test_graceful_shutdown(shutdown_process):
    server_manager.stop_server(shutdown_process)

    shutdown_process.terminate.assert_called_once_with()
    shutdown_process.wait.assert_called_once_with(timeout=5.0)
    shutdown_process.kill.assert_not_called()


def test_shutdown_custom_timeout(shutdown_process):
    server_manager.stop_server(shutdown_process, timeout=2.5)

    shutdown_process.wait.assert_called_once_with(timeout=2.5)


def test_forced_shutdown(shutdown_process):
    shutdown_process.wait.side_effect = [
        subprocess.TimeoutExpired("dnsmasq", 5.0),
        -9,
    ]

    server_manager.stop_server(shutdown_process)

    shutdown_process.terminate.assert_called_once_with()
    shutdown_process.kill.assert_called_once_with()

    assert shutdown_process.wait.call_count == 2


def test_shutdown_operation_order(shutdown_process):
    from unittest.mock import call

    server_manager.stop_server(shutdown_process)

    assert shutdown_process.mock_calls == [
        call.poll(),
        call.terminate(),
        call.wait(timeout=5.0),
    ]


def test_forced_shutdown_operation_order(shutdown_process):
    from unittest.mock import call

    shutdown_process.wait.side_effect = [
        subprocess.TimeoutExpired("dnsmasq", 5.0),
        -9,
    ]

    server_manager.stop_server(shutdown_process)

    assert shutdown_process.mock_calls == [
        call.poll(),
        call.terminate(),
        call.wait(timeout=5.0),
        call.kill(),
        call.wait(),
    ]


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        True,
        False,
        None,
        "5",
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_invalid_shutdown_timeout(shutdown_process, timeout):
    with pytest.raises(ValueError, match="finite positive"):
        server_manager.stop_server(shutdown_process, timeout)

    shutdown_process.poll.assert_not_called()
    shutdown_process.terminate.assert_not_called()
    shutdown_process.kill.assert_not_called()
    shutdown_process.wait.assert_not_called()


def test_termination_failure(shutdown_process):
    shutdown_process.terminate.side_effect = PermissionError(
        "Permission denied"
    )

    with pytest.raises(PermissionError, match="Permission denied"):
        server_manager.stop_server(shutdown_process)

    shutdown_process.kill.assert_not_called()
    shutdown_process.wait.assert_not_called()


def test_forced_termination_failure(shutdown_process):
    shutdown_process.wait.side_effect = subprocess.TimeoutExpired(
        "dnsmasq", 5.0
    )

    shutdown_process.kill.side_effect = PermissionError(
        "Cannot kill process"
    )

    with pytest.raises(PermissionError, match="Cannot kill"):
        server_manager.stop_server(shutdown_process)


def test_unexpected_wait_failure(shutdown_process):
    shutdown_process.wait.side_effect = RuntimeError(
        "Unexpected wait failure"
    )

    with pytest.raises(RuntimeError, match="Unexpected wait failure"):
        server_manager.stop_server(shutdown_process)

    shutdown_process.kill.assert_not_called()

@pytest.fixture
def lifecycle_system(monkeypatch):
    from unittest.mock import Mock

    process = Mock()
    process.pid = 12345

    start = Mock(return_value=process)
    ready = Mock()
    stop = Mock()

    monkeypatch.setattr(server_manager, "start_server", start)
    monkeypatch.setattr(server_manager, "wait_for_server_ready", ready)
    monkeypatch.setattr(server_manager, "stop_server", stop)
    monkeypatch.setattr(
        server_manager, "server_lock", nullcontext
    )
    return process, start, ready, stop


def test_managed_server_success(lifecycle_system):
    process, start, ready, stop = lifecycle_system

    with server_manager.managed_server() as running:
        assert running is process
        start.assert_called_once_with()
        ready.assert_called_once_with(process, timeout=5.0)
        stop.assert_not_called()

    stop.assert_called_once_with(process, timeout=5.0)


@pytest.mark.parametrize("timeout", [0.5, 2.5, 10.0])
def test_managed_server_custom_timeout(lifecycle_system, timeout):
    process, _, ready, stop = lifecycle_system

    with server_manager.managed_server(timeout=timeout):
        pass

    ready.assert_called_once_with(process, timeout=timeout)
    stop.assert_called_once_with(process, timeout=timeout)


def test_managed_server_experiment_failure(lifecycle_system):
    process, _, _, stop = lifecycle_system

    with pytest.raises(RuntimeError, match="Experiment failed"):
        with server_manager.managed_server():
            raise RuntimeError("Experiment failed")

    stop.assert_called_once_with(process, timeout=5.0)


def test_managed_server_readiness_failure(lifecycle_system):
    process, _, ready, stop = lifecycle_system

    ready.side_effect = TimeoutError("Server not ready")

    with pytest.raises(TimeoutError, match="Server not ready"):
        with server_manager.managed_server():
            pytest.fail("Experiment must not execute.")

    stop.assert_called_once_with(process, timeout=5.0)


def test_managed_server_startup_failure(lifecycle_system):
    _, start, ready, stop = lifecycle_system

    start.side_effect = RuntimeError("Startup failed")

    with pytest.raises(RuntimeError, match="Startup failed"):
        with server_manager.managed_server():
            pytest.fail("Experiment must not execute.")

    ready.assert_not_called()
    stop.assert_not_called()


def test_managed_server_cleanup_failure(lifecycle_system):
    _, _, _, stop = lifecycle_system

    stop.side_effect = RuntimeError("Shutdown failed")

    with pytest.raises(RuntimeError, match="Shutdown failed"):
        with server_manager.managed_server():
            pass


def test_managed_server_keyboard_interrupt(lifecycle_system):
    process, _, _, stop = lifecycle_system

    with pytest.raises(KeyboardInterrupt):
        with server_manager.managed_server():
            raise KeyboardInterrupt

    stop.assert_called_once_with(process, timeout=5.0)


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        True,
        False,
        None,
        "5",
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_managed_server_invalid_timeout(lifecycle_system, timeout):
    _, start, ready, stop = lifecycle_system

    with pytest.raises(ValueError, match="finite positive"):
        with server_manager.managed_server(timeout=timeout):
            pytest.fail("Experiment must not execute.")

    start.assert_not_called()
    ready.assert_not_called()
    stop.assert_not_called()


def test_managed_server_operation_order(lifecycle_system):
    process, start, ready, stop = lifecycle_system
    operations = []

    start.side_effect = lambda: (
        operations.append("start"), process
    )[1]

    ready.side_effect = lambda *args, **kwargs: (
        operations.append("ready")
    )

    stop.side_effect = lambda *args, **kwargs: (
        operations.append("stop")
    )

    with server_manager.managed_server():
        operations.append("experiment")

    assert operations == [
        "start",
        "ready",
        "experiment",
        "stop",
    ]
@pytest.fixture
def lock_system(monkeypatch, tmp_path):
    lock_path = tmp_path / "server.lock"

    monkeypatch.setattr(
        server_manager.os, "geteuid", lambda: 0
    )
    monkeypatch.setattr(
        server_manager, "_SERVER_LOCK_PATH", lock_path
    )
    monkeypatch.setattr(
    server_manager, "verify_runtime_directory", lambda: None
)
    monkeypatch.setattr(
    server_manager, "verify_lock_file", lambda fd: None
)
    return lock_path


def test_server_lock_acquisition(lock_system):
    with server_manager.server_lock():
        assert lock_system.is_file()


def test_server_lock_concurrent_access(lock_system):
    with server_manager.server_lock():
        with pytest.raises(RuntimeError, match="already holds"):
            with server_manager.server_lock():
                pytest.fail("Second lock must not be acquired.")


def test_server_lock_released_after_exit(lock_system):
    with server_manager.server_lock():
        pass

    with server_manager.server_lock():
        pass


def test_server_lock_released_after_exception(lock_system):
    with pytest.raises(RuntimeError, match="Experiment failed"):
        with server_manager.server_lock():
            raise RuntimeError("Experiment failed")

    with server_manager.server_lock():
        pass


def test_server_lock_file_preserved(lock_system):
    with server_manager.server_lock():
        pass

    assert lock_system.exists()


def test_server_lock_requires_root(lock_system, monkeypatch):
    monkeypatch.setattr(
        server_manager.os, "geteuid", lambda: 1000
    )

    with pytest.raises(PermissionError, match="Root privileges"):
        with server_manager.server_lock():
            pytest.fail("Lock must not be acquired.")

    assert not lock_system.exists()


def test_server_lock_creates_directory(
    lock_system, monkeypatch, tmp_path
):
    nested_path = tmp_path / "runtime" / "server.lock"

    monkeypatch.setattr(
        server_manager, "_SERVER_LOCK_PATH", nested_path
    )

    monkeypatch.setattr(
        server_manager,
        "verify_runtime_directory",
        lambda: nested_path.parent.mkdir(mode=0o700),
    )

    with server_manager.server_lock():
        assert nested_path.parent.is_dir()
        assert nested_path.is_file()


def test_server_lock_keyboard_interrupt(lock_system):
    with pytest.raises(KeyboardInterrupt):
        with server_manager.server_lock():
            raise KeyboardInterrupt

    with server_manager.server_lock():
        pass


def test_failed_lock_does_not_release_original(lock_system):
    with server_manager.server_lock():
        for _ in range(3):
            with pytest.raises(RuntimeError, match="already holds"):
                with server_manager.server_lock():
                    pytest.fail("Original lock must remain held.")

@pytest.fixture
def runtime_directory(monkeypatch, tmp_path):
    runtime_dir = tmp_path / "runtime"

    monkeypatch.setattr(
        server_manager,
        "_SERVER_LOCK_PATH",
        runtime_dir / "server.lock",
    )

    return runtime_dir


@pytest.fixture
def mock_root_ownership(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace

    original_lstat = Path.lstat

    def mock_lstat(path, *args, **kwargs):
        result = original_lstat(path, *args, **kwargs)
        return SimpleNamespace(
            st_mode=result.st_mode,
            st_uid=0,
        )

    monkeypatch.setattr(Path, "lstat", mock_lstat)


def test_runtime_directory_creation(
    runtime_directory, mock_root_ownership
):
    server_manager.verify_runtime_directory()

    assert runtime_directory.is_dir()
    assert runtime_directory.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("mode", [0o700, 0o750, 0o755])
def test_secure_runtime_permissions(
    runtime_directory, mock_root_ownership, mode
):
    runtime_directory.mkdir()
    runtime_directory.chmod(mode)

    server_manager.verify_runtime_directory()


@pytest.mark.parametrize(
    "mode", [0o770, 0o775, 0o777, 0o702, 0o720, 0o757]
)
def test_insecure_runtime_permissions(
    runtime_directory, mock_root_ownership, mode
):
    runtime_directory.mkdir()
    runtime_directory.chmod(mode)

    with pytest.raises(PermissionError, match="writable"):
        server_manager.verify_runtime_directory()


def test_runtime_directory_symlink(
    runtime_directory, tmp_path
):
    target = tmp_path / "target"
    target.mkdir()

    runtime_directory.symlink_to(
        target, target_is_directory=True
    )

    with pytest.raises(RuntimeError, match="symlink"):
        server_manager.verify_runtime_directory()


def test_runtime_directory_dangling_symlink(
    runtime_directory, tmp_path
):
    runtime_directory.symlink_to(
        tmp_path / "missing", target_is_directory=True
    )

    with pytest.raises(RuntimeError, match="symlink"):
        server_manager.verify_runtime_directory()


def test_runtime_path_is_file(runtime_directory):
    runtime_directory.touch()

    with pytest.raises(NotADirectoryError):
        server_manager.verify_runtime_directory()


@pytest.mark.parametrize("uid", [1, 1000, 65534])
def test_runtime_directory_invalid_owner(
    runtime_directory, monkeypatch, uid
):
    from pathlib import Path
    from types import SimpleNamespace

    runtime_directory.mkdir(mode=0o700)

    monkeypatch.setattr(
        Path,
        "lstat",
        lambda self: SimpleNamespace(
            st_mode=server_manager.stat.S_IFDIR | 0o700,
            st_uid=uid,
        ),
    )

    with pytest.raises(PermissionError, match="owned by root"):
        server_manager.verify_runtime_directory()

@pytest.fixture
def lock_file_system(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_os = Mock(wraps=server_manager.os)
    monkeypatch.setattr(server_manager, "os", mock_os)

    def configure(
        mode=server_manager.stat.S_IFREG | 0o600,
        uid=0,
        nlink=1,
    ):
        mock_os.fstat.return_value = SimpleNamespace(
            st_mode=mode,
            st_uid=uid,
            st_nlink=nlink,
        )

    return configure


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o400])
def test_secure_lock_file(lock_file_system, mode):
    lock_file_system(
        mode=server_manager.stat.S_IFREG | mode
    )

    assert server_manager.verify_lock_file(10) is None


@pytest.mark.parametrize("uid", [1, 1000, 65534])
def test_lock_file_invalid_owner(lock_file_system, uid):
    lock_file_system(uid=uid)

    with pytest.raises(PermissionError, match="owned by root"):
        server_manager.verify_lock_file(10)


@pytest.mark.parametrize(
    "mode", [0o660, 0o666, 0o602, 0o620, 0o777]
)
def test_lock_file_insecure_permissions(lock_file_system, mode):
    lock_file_system(
        mode=server_manager.stat.S_IFREG | mode
    )

    with pytest.raises(PermissionError, match="writable"):
        server_manager.verify_lock_file(10)


@pytest.mark.parametrize(
    "file_type",
    [
        server_manager.stat.S_IFDIR,
        server_manager.stat.S_IFLNK,
        server_manager.stat.S_IFIFO,
        server_manager.stat.S_IFSOCK,
        server_manager.stat.S_IFCHR,
        server_manager.stat.S_IFBLK,
    ],
)
def test_lock_file_invalid_type(lock_file_system, file_type):
    lock_file_system(mode=file_type | 0o600)

    with pytest.raises(RuntimeError, match="regular file"):
        server_manager.verify_lock_file(10)


@pytest.mark.parametrize("nlink", [0, 2, 3, 10])
def test_lock_file_invalid_link_count(lock_file_system, nlink):
    lock_file_system(nlink=nlink)

    with pytest.raises(RuntimeError, match="exactly one hard link"):
        server_manager.verify_lock_file(10)


def test_lock_file_invalid_descriptor(monkeypatch):
    from unittest.mock import Mock

    mock_os = Mock(wraps=server_manager.os)
    mock_os.fstat.side_effect = OSError("Bad file descriptor")

    monkeypatch.setattr(server_manager, "os", mock_os)

    with pytest.raises(OSError, match="Bad file descriptor"):
        server_manager.verify_lock_file(-1)


def test_lock_file_descriptor_forwarded(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    mock_os = Mock(wraps=server_manager.os)

    mock_os.fstat.return_value = SimpleNamespace(
        st_mode=server_manager.stat.S_IFREG | 0o600,
        st_uid=0,
        st_nlink=1,
    )

    monkeypatch.setattr(server_manager, "os", mock_os)

    server_manager.verify_lock_file(42)

    mock_os.fstat.assert_called_once_with(42)

@pytest.fixture
def secure_lock_system(monkeypatch, tmp_path):
    from unittest.mock import Mock

    lock_path = tmp_path / "server.lock"

    mock_os = Mock()
    mock_os.geteuid.return_value = 0
    mock_os.open.return_value = 42

    mock_os.O_CREAT = server_manager.os.O_CREAT
    mock_os.O_RDWR = server_manager.os.O_RDWR
    mock_os.O_NOFOLLOW = server_manager.os.O_NOFOLLOW
    mock_os.O_CLOEXEC = server_manager.os.O_CLOEXEC

    mock_fcntl = Mock()
    mock_fcntl.LOCK_EX = server_manager.fcntl.LOCK_EX
    mock_fcntl.LOCK_NB = server_manager.fcntl.LOCK_NB
    mock_fcntl.LOCK_UN = server_manager.fcntl.LOCK_UN

    directory_check = Mock()
    file_check = Mock()

    monkeypatch.setattr(server_manager, "os", mock_os)
    monkeypatch.setattr(server_manager, "fcntl", mock_fcntl)
    monkeypatch.setattr(server_manager, "_SERVER_LOCK_PATH", lock_path)
    monkeypatch.setattr(
        server_manager, "verify_runtime_directory", directory_check
    )
    monkeypatch.setattr(
        server_manager, "verify_lock_file", file_check
    )

    return mock_os, mock_fcntl, directory_check, file_check


def test_secure_lock_open_flags(secure_lock_system):
    mock_os, _, _, _ = secure_lock_system

    with server_manager.server_lock():
        pass

    flags = (
        mock_os.O_CREAT
        | mock_os.O_RDWR
        | mock_os.O_NOFOLLOW
        | mock_os.O_CLOEXEC
    )

    mock_os.open.assert_called_once_with(
        server_manager._SERVER_LOCK_PATH, flags, 0o600
    )


def test_secure_lock_directory_validation(secure_lock_system):
    mock_os, _, directory_check, _ = secure_lock_system

    directory_check.side_effect = PermissionError("Unsafe directory")

    with pytest.raises(PermissionError, match="Unsafe directory"):
        with server_manager.server_lock():
            pytest.fail("Unsafe directory accepted")

    mock_os.open.assert_not_called()


def test_secure_lock_file_validation(secure_lock_system):
    mock_os, mock_fcntl, _, file_check = secure_lock_system

    file_check.side_effect = PermissionError("Unsafe lock file")

    with pytest.raises(PermissionError, match="Unsafe lock file"):
        with server_manager.server_lock():
            pytest.fail("Unsafe lock file accepted")

    mock_fcntl.flock.assert_not_called()
    mock_os.close.assert_called_once_with(42)


def test_secure_lock_acquisition_failure(secure_lock_system):
    mock_os, mock_fcntl, _, _ = secure_lock_system

    mock_fcntl.flock.side_effect = BlockingIOError()

    with pytest.raises(RuntimeError, match="already holds"):
        with server_manager.server_lock():
            pytest.fail("Conflicting lock accepted")

    mock_fcntl.flock.assert_called_once_with(
        42, mock_fcntl.LOCK_EX | mock_fcntl.LOCK_NB
    )

    mock_os.close.assert_called_once_with(42)


def test_secure_lock_open_failure(secure_lock_system):
    mock_os, mock_fcntl, _, file_check = secure_lock_system

    mock_os.open.side_effect = OSError("Opening failed")

    with pytest.raises(OSError, match="Opening failed"):
        with server_manager.server_lock():
            pytest.fail("Failed opening accepted")

    file_check.assert_not_called()
    mock_fcntl.flock.assert_not_called()
    mock_os.close.assert_not_called()


def test_secure_lock_release_failure(secure_lock_system):
    mock_os, mock_fcntl, _, _ = secure_lock_system

    mock_fcntl.flock.side_effect = [
        None, OSError("Unlock failed")
    ]

    with pytest.raises(OSError, match="Unlock failed"):
        with server_manager.server_lock():
            pass

    mock_os.close.assert_called_once_with(42)


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, KeyboardInterrupt]
)
def test_secure_lock_body_failure(secure_lock_system, error):
    mock_os, mock_fcntl, _, _ = secure_lock_system

    with pytest.raises(error):
        with server_manager.server_lock():
            raise error("Operation interrupted")

    assert mock_fcntl.flock.call_count == 2

    mock_fcntl.flock.assert_called_with(
        42, mock_fcntl.LOCK_UN
    )

    mock_os.close.assert_called_once_with(42)


def test_secure_lock_operation_order(secure_lock_system):
    from unittest.mock import Mock, call

    mock_os, mock_fcntl, directory_check, file_check = (
        secure_lock_system
    )

    tracker = Mock()

    tracker.attach_mock(directory_check, "directory_check")
    tracker.attach_mock(mock_os.open, "open")
    tracker.attach_mock(file_check, "file_check")
    tracker.attach_mock(mock_fcntl.flock, "flock")
    tracker.attach_mock(mock_os.close, "close")

    flags = (
        mock_os.O_CREAT
        | mock_os.O_RDWR
        | mock_os.O_NOFOLLOW
        | mock_os.O_CLOEXEC
    )

    with server_manager.server_lock():
        tracker.body()

    assert tracker.mock_calls == [
        call.directory_check(),
        call.open(server_manager._SERVER_LOCK_PATH, flags, 0o600),
        call.file_check(42),
        call.flock(42, mock_fcntl.LOCK_EX | mock_fcntl.LOCK_NB),
        call.body(),
        call.flock(42, mock_fcntl.LOCK_UN),
        call.close(42),
    ]


def test_secure_lock_rejects_symlink(lock_system, tmp_path):
    target = tmp_path / "target"
    target.write_text("unchanged")

    lock_system.symlink_to(target)

    with pytest.raises(OSError):
        with server_manager.server_lock():
            pytest.fail("Symbolic link accepted")

    assert target.read_text() == "unchanged"


def test_secure_lock_creation_permissions(lock_system):
    with server_manager.server_lock():
        assert lock_system.stat().st_mode & 0o777 == 0o600

@pytest.fixture
def managed_lock_system(lifecycle_system, monkeypatch):
    from contextlib import contextmanager

    process, start, ready, stop = lifecycle_system
    operations = []

    @contextmanager
    def fake_lock():
        operations.append("lock")
        try:
            yield
        finally:
            operations.append("unlock")

    start.side_effect = lambda: (
        operations.append("start") or process
    )
    ready.side_effect = lambda *a, **kw: operations.append("ready")
    stop.side_effect = lambda *a, **kw: operations.append("stop")

    monkeypatch.setattr(server_manager, "server_lock", fake_lock)

    return operations, process, start, ready, stop


def test_managed_server_lock_order(managed_lock_system):
    operations, process, _, _, _ = managed_lock_system

    with server_manager.managed_server() as active:
        assert active is process
        operations.append("body")

    assert operations == [
        "lock", "start", "ready", "body", "stop", "unlock"
    ]


def test_managed_server_lock_failure(
    managed_lock_system, monkeypatch
):
    from contextlib import contextmanager

    _, _, start, ready, stop = managed_lock_system

    @contextmanager
    def failed_lock():
        raise RuntimeError("Lock unavailable")
        yield

    monkeypatch.setattr(
        server_manager, "server_lock", failed_lock
    )

    with pytest.raises(RuntimeError, match="Lock unavailable"):
        with server_manager.managed_server():
            pytest.fail("Lock failure ignored")

    start.assert_not_called()
    ready.assert_not_called()
    stop.assert_not_called()


def test_managed_server_unlock_after_start_failure(
    managed_lock_system
):
    operations, _, start, _, stop = managed_lock_system

    def fail():
        operations.append("start")
        raise RuntimeError("Startup failed")

    start.side_effect = fail

    with pytest.raises(RuntimeError, match="Startup failed"):
        with server_manager.managed_server():
            pass

    assert operations == ["lock", "start", "unlock"]
    stop.assert_not_called()


def test_managed_server_unlock_after_readiness_failure(
    managed_lock_system
):
    operations, _, _, ready, _ = managed_lock_system

    def fail(*args, **kwargs):
        operations.append("ready")
        raise TimeoutError("Readiness failed")

    ready.side_effect = fail

    with pytest.raises(TimeoutError, match="Readiness failed"):
        with server_manager.managed_server():
            pass

    assert operations == [
        "lock", "start", "ready", "stop", "unlock"
    ]


@pytest.mark.parametrize(
    "error", [RuntimeError, ValueError, KeyboardInterrupt]
)
def test_managed_server_unlock_after_body_failure(
    managed_lock_system, error
):
    operations, _, _, _, _ = managed_lock_system

    with pytest.raises(error):
        with server_manager.managed_server():
            operations.append("body")
            raise error("Interrupted")

    assert operations == [
        "lock", "start", "ready", "body", "stop", "unlock"
    ]


def test_managed_server_unlock_after_shutdown_failure(
    managed_lock_system
):
    operations, _, _, _, stop = managed_lock_system

    def fail(*args, **kwargs):
        operations.append("stop")
        raise RuntimeError("Shutdown failed")

    stop.side_effect = fail

    with pytest.raises(RuntimeError, match="Shutdown failed"):
        with server_manager.managed_server():
            operations.append("body")

    assert operations == [
        "lock", "start", "ready", "body", "stop", "unlock"
    ]