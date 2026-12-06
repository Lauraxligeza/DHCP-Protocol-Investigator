import argparse
import json
import os
from pathlib import Path

from .rust_bridge import analyze_packets

def validate_report(report: dict) -> None:
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    diagnostics = report.get("diagnostics")

    if not isinstance(diagnostics, dict):
        raise ValueError("Missing or invalid diagnostics section.")

    for key in ("captured_count", "dropped_count"):
        value = diagnostics.get(key)

        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid {key}.")

    normalization = diagnostics.get("normalization")

    if not isinstance(normalization, dict):
        raise ValueError("Missing or invalid normalization section.")

    packets = normalization.get("packets")

    if not isinstance(packets, list):
        raise ValueError("Invalid packet collection.")

    if not all(isinstance(packet, dict) for packet in packets):
        raise ValueError("Invalid packet structure.")

    for key in ("total_packets", "normalized_count", "rejected_count"):
        value = normalization.get(key)

        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid {key}.")

    if normalization["normalized_count"] != len(packets):
        raise ValueError("Normalized packet count mismatch.")

    if normalization["total_packets"] != (
        normalization["normalized_count"]
        + normalization["rejected_count"]
    ):
        raise ValueError("Inconsistent normalization counters.")

    if diagnostics["captured_count"] != normalization["total_packets"]:
        raise ValueError("Captured packet count mismatch.")

    errors = normalization.get("errors")

    if not isinstance(errors, list):
        raise ValueError("Invalid normalization errors.")

    if len(errors) != normalization["rejected_count"]:
        raise ValueError("Rejected packet count mismatch.")
    
def analyze_report(report: dict) -> dict:
    if os.geteuid() == 0:
        raise PermissionError("Diagnostic analysis must run without root privileges.")

    validate_report(report)

    diagnostics = report["diagnostics"]
    normalization = diagnostics["normalization"]
    analysis = analyze_packets(normalization["packets"])

    return {
        "captured_count": diagnostics["captured_count"],
        "dropped_count": diagnostics["dropped_count"],
        "normalization": {
            key: value
            for key, value in normalization.items()
            if key != "packets"
        },
        "statistics": analysis["statistics"],
        "transactions": analysis["transactions"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    args = parser.parse_args()

    if os.geteuid() == 0:
        raise PermissionError("Diagnostic analysis must run without root privileges.")

    from python.diagnostics.validation import MAX_BODY_BYTES, canonical_report, parse_json

    with args.report.open("rb") as file:
        raw = file.read(MAX_BODY_BYTES + 1)

    result = analyze_report(canonical_report(parse_json(raw)))

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
