"""Local-only, offline analysis API; intentionally contains no active lab endpoints."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from python.capture.pcap_import import import_pcap
from python.diagnostics.demo import demo_report
from python.diagnostics.service import analyze_offline, require_unprivileged
from python.diagnostics.validation import MAX_BODY_BYTES, parse_json, pool_bounds

ASSETS = Path(__file__).resolve().parents[2] / "frontend" / "dist"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    require_unprivileged()
    app.state.analysis_lock = asyncio.Lock()
    yield


app = FastAPI(title="DHCP Protocol Investigator", docs_url=None, redoc_url=None,
              openapi_url=None, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


@app.middleware("http")
async def local_security(request: Request, call_next):
    client = request.client.host if request.client else ""
    if client not in ("127.0.0.1", "::1"):
        response = JSONResponse({"detail": "Local access only."}, status_code=403)
    else:
        response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers[key] = value
    return response


def asset(filename: str, content_type: str):
    path = ASSETS / filename
    if not path.is_file():
        raise HTTPException(503, "Frontend assets are missing. See README.md.")
    return FileResponse(path, media_type=content_type)


@app.get("/", include_in_schema=False)
def index():
    return asset("index.html", "text/html")


@app.get("/assets/app.js", include_in_schema=False)
def script():
    return asset("app.js", "text/javascript")


@app.get("/assets/style.css", include_in_schema=False)
def style():
    return asset("style.css", "text/css")


@app.get("/api/health")
def health():
    from python.integration.rust_bridge import RUST_BINARY
    return {"status": "ready", "rust_binary_present": RUST_BINARY.is_file(), "mode": "local-offline"}


def validate_request(request: Request):
    if request.headers.get("x-dhcp-investigator") != "1":
        raise HTTPException(403, "Missing local analysis request header.")
    origin = request.headers.get("origin")
    if origin is not None and origin != f"http://{request.headers.get('host', '')}":
        raise HTTPException(403, "Cross-origin requests are not supported.")
    if request.headers.get("sec-fetch-site") not in (None, "same-origin", "none"):
        raise HTTPException(403, "Cross-site requests are not supported.")
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise HTTPException(415, "Compressed request bodies are not supported.")


async def read_bounded(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            count = int(declared)
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length.") from None
        if count < 0 or count > MAX_BODY_BYTES:
            raise HTTPException(413, "Input exceeds 16 MiB.")
    data = bytearray()

    async def consume():
        async for chunk in request.stream():
            if len(data) + len(chunk) > MAX_BODY_BYTES:
                raise HTTPException(413, "Input exceeds 16 MiB.")
            data.extend(chunk)

    try:
        await asyncio.wait_for(consume(), timeout=15)
    except asyncio.TimeoutError:
        raise HTTPException(408, "Request upload timed out.") from None
    return bytes(data)


def execute(mode, raw, pool):
    if mode == "demo":
        return analyze_offline(demo_report(), source="synthetic_demo", pool=pool)
    if mode == "report":
        return analyze_offline(parse_json(raw), source="imported_report", pool=pool)
    report, metadata = import_pcap(raw)
    return analyze_offline(report, source="imported_pcap", pool=pool, capture_metadata=metadata)


@app.post("/api/analyze/{mode}")
async def analyze(mode: str, request: Request, pool_start: str | None = None, pool_end: str | None = None):
    if mode not in ("report", "pcap", "demo"):
        raise HTTPException(404, "Unknown analysis mode.")
    validate_request(request)
    expected_type = "application/json" if mode in ("report", "demo") else "application/octet-stream"
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != expected_type:
        raise HTTPException(415, "Unsupported content type.")
    try:
        pool = pool_bounds(pool_start, pool_end)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    lock = request.app.state.analysis_lock
    if lock.locked():
        raise HTTPException(429, "An analysis is already running.")
    async with lock:
        raw = await read_bounded(request)
        if mode == "demo" and raw not in (b"", b"{}"):
            raise HTTPException(422, "The synthetic demo does not accept a report body.")
        try:
            return await run_in_threadpool(execute, mode, raw, pool)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except FileNotFoundError:
            raise HTTPException(503, "Rust executable missing. Build it with cargo build --release --locked --manifest-path rust/Cargo.toml.") from None
        except PermissionError:
            raise HTTPException(403, "Analysis requires a normal, unprivileged user.") from None
        except (RuntimeError, OSError):
            raise HTTPException(502, "The diagnostic engine could not complete the analysis. Check the local build.") from None
