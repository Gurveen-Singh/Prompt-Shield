"""FastAPI service exposing the scanner.

Run:  uvicorn promptshield.api:app --port 8000
Env:  PROMPTSHIELD_API_KEY   if set, requests must send header "X-API-Key"
      PROMPTSHIELD_FLAG / PROMPTSHIELD_BLOCK   override thresholds
"""
from __future__ import annotations

import hmac
import os
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from . import __version__
from .scanner import PromptScanner, ScannerConfig

MAX_BATCH = 100


class ScanRequest(BaseModel):
    text: str = Field(..., description="The user prompt (or untrusted content) to scan.")


class BatchScanRequest(BaseModel):
    texts: list[str] = Field(..., max_length=MAX_BATCH)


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

    def require_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        expected = os.environ.get("PROMPTSHIELD_API_KEY")
        if not expected:
            return  # auth disabled
        if not x_api_key or not hmac.compare_digest(x_api_key, expected):
            raise HTTPException(status_code=401, detail="invalid or missing API key")

    @api.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @api.post("/v1/scan", response_model=ScanResponse, dependencies=[Depends(require_key)])
    def scan(req: ScanRequest) -> dict:
        return scanner.scan(req.text).to_dict()

    @api.post("/v1/scan/batch", response_model=BatchScanResponse, dependencies=[Depends(require_key)])
    def scan_batch(req: BatchScanRequest) -> dict:
        return {"results": [scanner.scan(t).to_dict() for t in req.texts]}

    return api


app = create_app()
