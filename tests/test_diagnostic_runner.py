import pytest

from python.integration import diagnostic_runner as runner


@pytest.fixture
def valid_report():
    return {
        "diagnostics": {
            "captured_count": 0,
            "dropped_count": 0,
            "normalization": {
                "packets": [],
                "errors": [],
                "total_packets": 0,
                "normalized_count": 0,
                "rejected_count": 0,
            },
        },
    }


def test_valid_report(valid_report):
    assert runner.validate_report(valid_report) is None


@pytest.mark.parametrize("report", [None, [], "", 123, {}])
def test_invalid_report(report):
    with pytest.raises(ValueError):
        runner.validate_report(report)


@pytest.mark.parametrize(
    "key",
    ["captured_count", "dropped_count"],
)
@pytest.mark.parametrize("value", [-1, True, None, "5", 1.5])
def test_invalid_capture_counters(valid_report, key, value):
    valid_report["diagnostics"][key] = value

    with pytest.raises(ValueError):
        runner.validate_report(valid_report)


def test_root_execution_rejected(monkeypatch, valid_report):
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)

    with pytest.raises(PermissionError):
        runner.analyze_report(valid_report)

@pytest.mark.parametrize(
    "key",
    ["total_packets", "normalized_count", "rejected_count"],
)
@pytest.mark.parametrize("value", [-1, True, None, "5", 1.5])
def test_invalid_normalization_counters(valid_report, key, value):
    valid_report["diagnostics"]["normalization"][key] = value

    with pytest.raises(ValueError):
        runner.validate_report(valid_report)


def test_normalized_count_mismatch(valid_report):
    valid_report["diagnostics"]["normalization"]["normalized_count"] = 1

    with pytest.raises(ValueError, match="Normalized packet count mismatch"):
        runner.validate_report(valid_report)


def test_inconsistent_counters(valid_report):
    valid_report["diagnostics"]["normalization"]["total_packets"] = 1

    with pytest.raises(ValueError, match="Inconsistent normalization counters"):
        runner.validate_report(valid_report)


def test_captured_count_mismatch(valid_report):
    valid_report["diagnostics"]["captured_count"] = 1

    with pytest.raises(ValueError, match="Captured packet count mismatch"):
        runner.validate_report(valid_report)


def test_rejected_count_mismatch(valid_report):
    valid_report["diagnostics"]["normalization"]["errors"] = [{}]

    with pytest.raises(ValueError, match="Rejected packet count mismatch"):
        runner.validate_report(valid_report)

def test_analyze_empty_report(valid_report):
    result = runner.analyze_report(valid_report)

    assert result["captured_count"] == 0
    assert result["dropped_count"] == 0
    assert result["statistics"]["total_packets"] == 0
    assert result["statistics"]["total_transactions"] == 0
    assert result["transactions"] == []


def test_analysis_preserves_dropped_count(valid_report):
    valid_report["diagnostics"]["dropped_count"] = 5

    result = runner.analyze_report(valid_report)

    assert result["dropped_count"] == 5
    assert "packets" not in result["normalization"]