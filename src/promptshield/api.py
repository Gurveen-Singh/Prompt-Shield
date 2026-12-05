"""FastAPI service exposing the scanner.

Run:  uvicorn promptshield.api:app --port 8000
Env:  PROMPTSHIELD_API_KEY   if set, requests must send header "X-API-Key"
      PROMPTSHIELD_FLAG / PROMPTSHIELD_BLOCK   override thresholds
      PROMPTSHIELD_MODEL_DIR   where the model files are
      PROMPTSHIELD_ML          set to 1 to enable the experimental ML model
"""
from __future__ import annotations

import hmac
import os
from typing import Annotated, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .scanner import PromptScanner, ScannerConfig

MAX_BATCH = 100
MAX_TEXT_CHARS = ScannerConfig().max_chars
MAX_BODY_BYTES = 2_000_000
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
        if not x_api_key or not hmac.compare_digest(x_api_key, expected):
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    @api.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "ml": scanner.config.ml_enabled}

    @api.post("/v1/scan", response_model=ScanResponse, dependencies=[Depends(require_key)])
    def scan(req: ScanRequest) -> dict:
        return scanner.scan(req.text, source=req.source).to_dict()

    @api.post("/v1/scan/batch", response_model=BatchScanResponse, dependencies=[Depends(require_key)])
    def scan_batch(req: BatchScanRequest) -> dict:
        return {"results": [scanner.scan(t, source=req.source).to_dict() for t in req.texts]}

    return api


app = create_app()
