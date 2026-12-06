import json
import os
import subprocess
from .packet_normalizer import normalize_packets
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

RUST_BINARY = (
    PROJECT_ROOT
    / "rust"
    / "target"
    / "release"
    / "dhcp_engine"
)


def validate_rust_binary() -> Path:
    if not RUST_BINARY.is_file():
        raise FileNotFoundError(
            f"Rust executable not found: {RUST_BINARY}"
        )

    return RUST_BINARY

def analyze_packets(packets: list[dict]) -> dict:
    if os.geteuid() == 0:
        raise PermissionError("Rust analysis must run without root privileges.")
    binary = validate_rust_binary()

    try:
        result = subprocess.run(
            [str(binary)],
            input=json.dumps(packets),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Rust diagnostic engine timed out.") from exc

    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Rust diagnostic engine failed: {exc.stderr.strip()}"
        ) from exc

    except OSError as exc:
        raise RuntimeError(
            f"Unable to execute Rust diagnostic engine: {exc}"
        ) from exc

    try:
        return validate_response(json.loads(result.stdout))
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Rust engine returned invalid JSON."
        ) from exc

def validate_response(response: dict) -> dict:
    if not isinstance(response, dict):
        raise RuntimeError("Rust response must be a dictionary.")

    if "statistics" not in response:
        raise RuntimeError("Rust response is missing statistics.")

    if "transactions" not in response:
        raise RuntimeError("Rust response is missing transactions.")

    if not isinstance(response["statistics"], dict):
        raise RuntimeError("Invalid statistics structure.")

    if not isinstance(response["transactions"], list):
        raise RuntimeError("Invalid transactions structure.")

    return response

def analyze_capture(packets) -> dict:
    normalization = normalize_packets(packets)
    analysis = analyze_packets(normalization["packets"])

    return {
        "normalization": {
            "total_packets": normalization["total_packets"],
            "normalized_count": normalization["normalized_count"],
            "rejected_count": normalization["rejected_count"],
            "errors": normalization["errors"],
        },
        "statistics": analysis["statistics"],
        "transactions": analysis["transactions"],
    }