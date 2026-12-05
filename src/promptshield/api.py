"""FastAPI service exposing the scanner.

Run:  uvicorn promptshield.api:app --port 8000
Env:  PROMPTSHIELD_API_KEY   if set, requests must send header "X-API-Key"
                              (comma-separated for multiple/rotating keys)
      PROMPTSHIELD_FLAG / PROMPTSHIELD_BLOCK   override thresholds
      PROMPTSHIELD_MODEL_DIR   where the model files are
      PROMPTSHIELD_ML          set to 1 to enable the experimental ML model
      PROMPTSHIELD_REQUEST_TIMEOUT_S   per-request scan timeout (default 10)
      PROMPTSHIELD_MAX_CONCURRENCY     concurrent scans allowed (default 8)
      PROMPTSHIELD_REDACT_FINDINGS     0 to return full Finding.match text (default 1)
      PROMPTSHIELD_MONITOR_MODE        1 to log every verdict, not just flag/block

Rate limiting (requests per client over time) isn't done here — put this service
behind a reverse proxy or gateway for that. Install the ``metrics`` extra
(``prometheus_client``) for ``GET /metrics``; without it, that route 404s.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import threading
import time
from typing import Annotated, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from . import __version__
from .scanner import PromptScanner, ScannerConfig

try:
    from prometheus_client import (
        CONTENT_TYPE_LATEST,
        CollectorRegistry,
        Counter,
        Histogram,
        generate_latest,
    )
except ImportError:
    CollectorRegistry = None  # the metrics extra isn't installed

logger = logging.getLogger("promptshield.api")

MAX_BATCH = 100
MAX_TEXT_CHARS = ScannerConfig().max_chars
MAX_BODY_BYTES = 2_000_000
DEFAULT_REQUEST_TIMEOUT_S = 10.0
DEFAULT_MAX_CONCURRENCY = 8
SourceLiteral = Literal["user", "document", "tool_result", "model_output"]


class BodySizeLimit:
    """ASGI middleware that rejects large bodies, with or without Content-Length."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        messages, size = [], 0
        while True:
            message = await receive()
            messages.append(message)
            size += len(message.get("body", b""))
            if size > self.max_bytes:
                response = JSONResponse({"detail": "request body too large"}, status_code=413)
                return await response(scope, receive, send)
            if message["type"] != "http.request" or not message.get("more_body"):
                break

        async def replay():
            return messages.pop(0) if messages else await receive()

        await self.app(scope, replay, send)


class ConcurrencyLimiter:
    """Rejects a request outright, with 429, instead of making it wait in a queue.

    A plain ``threading.Lock`` rather than an asyncio primitive: ``_run_with_timeout``
    runs the scan in a thread pool, so this is touched from more than one OS thread, not
    just one asyncio event loop.
    """

    def __init__(self, max_concurrency: int) -> None:
        self.max_concurrency = max_concurrency
        self._current = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self._current >= self.max_concurrency:
                return False
            self._current += 1
            return True

    def release(self) -> None:
        with self._lock:
            self._current -= 1


async def _run_with_timeout(fn, timeout_s: float):
    """Run a blocking ``fn`` in a thread, bounding how long the request waits for it.

    This bounds response time, not worst-case resource use: cancelling the ``await``
    on timeout does not stop a CPU-bound thread that is already running (most relevant
    to the slow ML detector path).
    """
    try:
        return await asyncio.wait_for(asyncio.to_thread(fn), timeout=timeout_s)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="scan timed out") from None


class Metrics:
    """Prometheus counters/histogram, one registry per app so repeated ``create_app()``
    calls (e.g. in tests) don't collide on the default global registry.
    """

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.verdict_total = Counter(
            "promptshield_scan_verdicts_total",
            "Scans by verdict and source.",
            ["verdict", "source"],
            registry=self.registry,
        )
        self.detector_errors_total = Counter(
            "promptshield_detector_errors_total",
            "Scans where a detector failed.",
            registry=self.registry,
        )
        self.scan_duration_seconds = Histogram(
            "promptshield_scan_duration_seconds",
            "Time spent in a /v1/scan or /v1/scan/batch call.",
            registry=self.registry,
        )

    def record(self, result: dict, duration_s: float) -> None:
        self.verdict_total.labels(verdict=result["verdict"], source=result["source"]).inc()
        if result.get("detector_error"):
            self.detector_errors_total.inc()
        self.scan_duration_seconds.observe(duration_s)


def _redact_findings(result: dict) -> dict:
    """Replace each finding's matched snippet with its length. A secrets-exfiltration
    finding's match can itself contain part of the leaked secret, so this is the API's
    default; the library (``scan()`` called directly) always returns the full text.
    """
    for finding in result.get("findings", ()):
        finding["match"] = f"[redacted, {len(finding['match'])} chars]"
    return result


def _log_scan(*, method: str, path: str, duration_s: float, result: dict) -> None:
    """One JSON line, never the raw scanned text or a finding's matched snippet."""
    logger.info(
        json.dumps(
            {
                "event": "scan",
                "method": method,
                "path": path,
                "status": 200,
                "duration_ms": round(duration_s * 1000, 2),
                "verdict": result["verdict"],
                "score": result["score"],
                "source": result["source"],
                "truncated": result["truncated"],
                "detector_error": result["detector_error"],
            }
        )
    )


def _worst_verdict(verdicts: list[str]) -> str:
    order = ["allow", "flag", "block"]
    return max(verdicts, key=order.index) if verdicts else "allow"


def _log_scan_batch(*, method: str, path: str, duration_s: float, results: list[dict]) -> None:
    verdicts = [r["verdict"] for r in results]
    logger.info(
        json.dumps(
            {
                "event": "scan_batch",
                "method": method,
                "path": path,
                "status": 200,
                "duration_ms": round(duration_s * 1000, 2),
                "count": len(results),
                "worst_verdict": _worst_verdict(verdicts),
                "verdicts": verdicts,
                "source": results[0]["source"] if results else None,
                "detector_error": any(r.get("detector_error") for r in results),
            }
        )
    )


class ScanRequest(BaseModel):
    text: str = Field(
        ...,
        max_length=MAX_TEXT_CHARS,
        description="The user prompt (or untrusted content) to scan.",
    )
    source: SourceLiteral = Field(
        "user",
        description="Where this text came from. Non-user sources can be policed more"
        " strictly; see ScannerConfig.source_policies.",
    )


class BatchScanRequest(BaseModel):
    texts: list[Annotated[str, Field(max_length=MAX_TEXT_CHARS)]] = Field(
        ..., max_length=MAX_BATCH
    )
    source: SourceLiteral = "user"


class FindingModel(BaseModel):
    rule_id: str
    category: str
    weight: float
    description: str
    match: str
    source: str


class ScanResponse(BaseModel):
    verdict: str = Field(..., description="allow | flag | block")
    score: float = Field(..., ge=0, le=1)
    categories: list[str]
    findings: list[FindingModel]
    truncated: bool
    detector_error: bool
    source: str


class BatchScanResponse(BaseModel):
    results: list[ScanResponse]


def _config_from_env() -> ScannerConfig:
    cfg = ScannerConfig()
    if "PROMPTSHIELD_FLAG" in os.environ:
        cfg.flag_threshold = float(os.environ["PROMPTSHIELD_FLAG"])
    if "PROMPTSHIELD_BLOCK" in os.environ:
        cfg.block_threshold = float(os.environ["PROMPTSHIELD_BLOCK"])
    return cfg


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None else value.strip().lower() not in {"0", "false", "no", "off"}


def create_app(scanner: Optional[PromptScanner] = None) -> FastAPI:
    scanner = scanner or PromptScanner(_config_from_env())
    timeout_s = float(os.environ.get("PROMPTSHIELD_REQUEST_TIMEOUT_S", DEFAULT_REQUEST_TIMEOUT_S))
    limiter = ConcurrencyLimiter(
        int(os.environ.get("PROMPTSHIELD_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY))
    )
    redact_findings = _env_flag("PROMPTSHIELD_REDACT_FINDINGS", default=True)
    monitor_mode = _env_flag("PROMPTSHIELD_MONITOR_MODE", default=False)
    metrics = Metrics() if CollectorRegistry is not None else None
    api = FastAPI(
        title="promptshield",
        version=__version__,
        description="Layered prompt-injection scanner. Risk reduction, not a guarantee.",
    )

    api.add_middleware(BodySizeLimit, max_bytes=MAX_BODY_BYTES)

    def require_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        expected = os.environ.get("PROMPTSHIELD_API_KEY")
        if not expected:
            return  # auth disabled
        keys = [k.strip() for k in expected.split(",") if k.strip()]
        if not x_api_key or not any(hmac.compare_digest(x_api_key, k) for k in keys):
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    def limit_concurrency():
        if not limiter.try_acquire():
            raise HTTPException(status_code=429, detail="too many concurrent scans")
        try:
            yield
        finally:
            limiter.release()

    @api.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "ml": scanner.config.ml_enabled}

    @api.get("/ready")
    def ready() -> dict:
        """Unlike /health, actually runs a scan — catches a model that loaded at
        startup but can no longer serve inference (e.g. a corrupted file discovered
        only on first real use)."""
        try:
            scanner.scan("promptshield readiness check", source="user")
        except Exception as error:
            raise HTTPException(status_code=503, detail="scanner not ready") from error
        return {"status": "ready", "ml": scanner.config.ml_enabled}

    if metrics is not None:

        @api.get("/metrics")
        def metrics_endpoint() -> Response:
            return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)

    @api.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(require_key), Depends(limit_concurrency)],
    )
    async def scan(req: ScanRequest, request: Request) -> dict:
        start = time.perf_counter()
        result = await _run_with_timeout(
            lambda: scanner.scan(req.text, source=req.source).to_dict(), timeout_s
        )
        duration_s = time.perf_counter() - start
        if metrics is not None:
            metrics.record(result, duration_s)
        if monitor_mode or result["verdict"] != "allow":
            _log_scan(method=request.method, path=request.url.path, duration_s=duration_s, result=result)
        if redact_findings:
            result = _redact_findings(result)
        return result

    @api.post(
        "/v1/scan/batch",
        response_model=BatchScanResponse,
        dependencies=[Depends(require_key), Depends(limit_concurrency)],
    )
    async def scan_batch(req: BatchScanRequest, request: Request) -> dict:
        def run() -> dict:
            return {"results": [scanner.scan(t, source=req.source).to_dict() for t in req.texts]}

        start = time.perf_counter()
        response = await _run_with_timeout(run, timeout_s)
        duration_s = time.perf_counter() - start
        results = response["results"]
        if metrics is not None:
            for result in results:
                metrics.record(result, duration_s / max(len(results), 1))
        if monitor_mode or any(r["verdict"] != "allow" for r in results):
            _log_scan_batch(
                method=request.method, path=request.url.path, duration_s=duration_s, results=results
            )
        if redact_findings:
            response["results"] = [_redact_findings(r) for r in results]
        return response

    return api


app = create_app()
