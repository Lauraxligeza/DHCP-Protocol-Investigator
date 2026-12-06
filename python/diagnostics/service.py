"""Read-only diagnostic orchestration. This module has no laboratory control calls."""
import os

from python.diagnostics.lease_analysis import analyze_evidence
from python.diagnostics.validation import canonical_report
from python.integration.diagnostic_runner import analyze_report


def require_unprivileged() -> None:
    if os.geteuid() == 0:
        raise PermissionError("The offline analyzer must not run as root.")


def analyze_offline(report: dict, *, source: str, pool: tuple[int, int] | None = None,
                    capture_metadata: dict | None = None) -> dict:
    require_unprivileged()
    if source not in ("imported_report", "imported_pcap", "synthetic_demo"):
        raise ValueError("Invalid analysis source.")
    report = canonical_report(report)
    diagnostics = report["diagnostics"]
    packets = diagnostics["normalization"]["packets"]
    arp = diagnostics["arp_observations"]
    analysis = analyze_report(report)
    return {
        "schema_version": 1,
        "source": source,
        "capture_metadata": capture_metadata,
        **analysis,
        "packets": packets,
        "arp_observations": arp,
        "evidence": analyze_evidence(packets, arp, pool),
    }
