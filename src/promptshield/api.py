"""FastAPI service exposing the scanner.

Run:  uvicorn promptshield.api:app --port 8000
Env:  PROMPTSHIELD_API_KEY   if set, requests must send header "X-API-Key"
                              (comma-separated for multiple/rotating keys)
      PROMPTSHIELD_FLAG / PROMPTSHIELD_BLOCK   override thresholds
      PROMPTSHIELD_MODEL_DIR   where the model files are
      PROMPTSHIELD_ML          set to 1 to enable the experimental ML model
      PROMPTSHIELD_REQUEST_TIMEOUT_S   per-request scan timeout (default 10)
      PROMPTSHIELD_MAX_CONCURRENCY     concurrent scans allowed (default 8)

Rate limiting (requests per client over time) isn't done here — put this service
behind a reverse proxy or gateway for that.
"""
from __future__ import annotations

import asyncio
import hmac
import os
import threading
from typing import Annotated, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .scanner import PromptScanner, ScannerConfig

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


def create_app(scanner: Optional[PromptScanner] = None) -> FastAPI:
    scanner = scanner or PromptScanner(_config_from_env())
    timeout_s = float(os.environ.get("PROMPTSHIELD_REQUEST_TIMEOUT_S", DEFAULT_REQUEST_TIMEOUT_S))
    limiter = ConcurrencyLimiter(
        int(os.environ.get("PROMPTSHIELD_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY))
    )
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

    @api.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(require_key), Depends(limit_concurrency)],
    )
    async def scan(req: ScanRequest) -> dict:
        return await _run_with_timeout(
            lambda: scanner.scan(req.text, source=req.source).to_dict(), timeout_s
        )

    @api.post(
        "/v1/scan/batch",
        response_model=BatchScanResponse,
        dependencies=[Depends(require_key), Depends(limit_concurrency)],
    )
    async def scan_batch(req: BatchScanRequest) -> dict:
        def run() -> dict:
            return {"results": [scanner.scan(t, source=req.source).to_dict() for t in req.texts]}

        return await _run_with_timeout(run, timeout_s)

    return api


app = create_app()
