from python.laboratory import dhcp_client


def test_observation_collection_start():
    dhcp_client.start_observation_collection()

    try:
        assert dhcp_client.COLLECT_OBSERVATIONS is True
        assert dhcp_client.CAPTURED_OBSERVATIONS == []
        assert dhcp_client.dropped_observations_count() == 0
    finally:
        dhcp_client.stop_observation_collection()


def test_observation_collection_stop():
    dhcp_client.start_observation_collection()
    dhcp_client.CAPTURED_OBSERVATIONS.extend([1, 2, 3])

    observations = dhcp_client.stop_observation_collection()

    assert observations == [1, 2, 3]
    assert dhcp_client.COLLECT_OBSERVATIONS is False
    assert dhcp_client.CAPTURED_OBSERVATIONS == []


def test_observation_collection_reset():
    dhcp_client.start_observation_collection()

    try:
        dhcp_client.CAPTURED_OBSERVATIONS.extend([1, 2, 3])
        dhcp_client.DROPPED_OBSERVATIONS = 5

        dhcp_client.start_observation_collection()

        assert dhcp_client.CAPTURED_OBSERVATIONS == []
        assert dhcp_client.dropped_observations_count() == 0
    finally:
        dhcp_client.stop_observation_collection()


def test_dropped_observations_count(monkeypatch):
    monkeypatch.setattr(dhcp_client, "DROPPED_OBSERVATIONS", 15)

    assert dhcp_client.dropped_observations_count() == 15

def mock_capture(monkeypatch, packets):
    class MockSniffer:
        def __init__(self, **kwargs):
            self.callback = kwargs["started_callback"]
            self.running = False

        def start(self):
            self.running = True
            self.callback()

        def stop(self):
            self.running = False
            return packets

    monkeypatch.setattr(dhcp_client, "AsyncSniffer", MockSniffer)
    monkeypatch.setattr(dhcp_client, "_verify_lab_target", lambda *a, **k: None)
    monkeypatch.setattr(dhcp_client, "sendp", lambda *a, **k: None)
    monkeypatch.setattr(dhcp_client.time, "sleep", lambda _: None)


def test_capture_collection_disabled(monkeypatch):
    mock_capture(monkeypatch, [1, 2, 3])
    dhcp_client.stop_observation_collection()

    result = dhcp_client._send_and_capture(
        None, "eth0", "02:00:00:00:00:01", 1
    )

    assert result == [1, 2, 3]
    assert dhcp_client.CAPTURED_OBSERVATIONS == []


def test_capture_collection_enabled(monkeypatch):
    mock_capture(monkeypatch, [1, 2, 3])
    dhcp_client.start_observation_collection()

    try:
        dhcp_client._send_and_capture(
            None, "eth0", "02:00:00:00:00:01", 1
        )

        assert dhcp_client.CAPTURED_OBSERVATIONS == [1, 2, 3]
        assert dhcp_client.dropped_observations_count() == 0
    finally:
        dhcp_client.stop_observation_collection()


def test_capture_overflow(monkeypatch):
    mock_capture(monkeypatch, [1, 2, 3, 4, 5])
    monkeypatch.setattr(dhcp_client, "MAX_CAPTURED_OBSERVATIONS", 3)

    dhcp_client.start_observation_collection()

    try:
        result = dhcp_client._send_and_capture(
            None, "eth0", "02:00:00:00:00:01", 1
        )

        assert result == [1, 2, 3, 4, 5]
        assert dhcp_client.CAPTURED_OBSERVATIONS == [1, 2, 3]
        assert dhcp_client.dropped_observations_count() == 2

        dhcp_client._send_and_capture(
            None, "eth0", "02:00:00:00:00:01", 1
        )

        assert dhcp_client.dropped_observations_count() == 7
    finally:
        dhcp_client.stop_observation_collection()