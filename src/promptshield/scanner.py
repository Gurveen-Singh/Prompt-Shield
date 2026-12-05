"""Core scanner: normalize -> detectors -> score -> verdict.

The core has no third-party dependencies, so it can be embedded anywhere.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Protocol, Sequence

from .normalize import decode_base64_blobs, deleet, normalize, squash
from .rules import RULES, SOFT_KEYWORDS, Rule


class Verdict(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    weight: float
    description: str
    match: str          # snippet of the (normalized) text that matched
    source: str = "input"  # "input", "decoded_base64", "deobfuscated"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    verdict: Verdict
    score: float
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False

    @property
    def categories(self) -> list[str]:
        return sorted({f.category for f in self.findings})

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "score": round(self.score, 4),
            "categories": self.categories,
            "findings": [f.to_dict() for f in self.findings],
            "truncated": self.truncated,
        }


class Detector(Protocol):
    """Plug-in point: e.g. an ML classifier or an LLM judge.

    ``detect`` receives normalized text and returns extra findings.
    """

    def detect(self, text: str) -> Sequence[Finding]: ...


@dataclass
class ScannerConfig:
    flag_threshold: float = 0.40
    block_threshold: float = 0.70
    max_chars: int = 20_000        # inputs longer than this are truncated (and noted)
    scan_base64: bool = True
    scan_obfuscated: bool = True
    max_findings: int = 20


def combine(weights: Sequence[float]) -> float:
    """Noisy-OR: independent signals reinforce each other, never exceed 1."""
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - max(0.0, min(w, 1.0))
    return 1.0 - remaining


class PromptScanner:
    def __init__(
        self,
        config: ScannerConfig | None = None,
        rules: Sequence[Rule] | None = None,
        detectors: Sequence[Detector] = (),
    ) -> None:
        self.config = config or ScannerConfig()
        if self.config.flag_threshold > self.config.block_threshold:
            raise ValueError("flag_threshold must be <= block_threshold")
        self.rules = list(RULES if rules is None else rules)
        self.detectors = list(detectors)

    # -- internals ---------------------------------------------------------
    def _apply_rules(self, text: str, source: str) -> list[Finding]:
        found: list[Finding] = []
        for rule in self.rules:
            m = rule.pattern.search(text)
            if m:
                snippet = m.group(0)[:120]
                found.append(Finding(rule.id, rule.category, rule.weight, rule.description, snippet, source))
        return found

    def _soft_signals(self, text: str) -> list[Finding]:
        hits = [(k, w) for k, w in SOFT_KEYWORDS.items() if k in text]
        return [
            Finding(f"soft.{k.replace(' ', '_')}", "weak_signal", w, f"Keyword '{k}'", k)
            for k, w in hits
        ]

    # -- public API --------------------------------------------------------
    def scan(self, text: str) -> ScanResult:
        cfg = self.config
        truncated = len(text) > cfg.max_chars
        if truncated:
            text = text[: cfg.max_chars]

        norm = normalize(text)
        findings = self._apply_rules(norm, "input")
        seen = {f.rule_id for f in findings}

        # Obfuscation passes: leetspeak and split-letter keywords.
        if cfg.scan_obfuscated:
            variant = squash(deleet(norm))
            if variant != norm:
                for f in self._apply_rules(variant, "deobfuscated"):
                    if f.rule_id not in seen:
                        findings.append(f)
                        seen.add(f.rule_id)

        # Decode base64 payloads and scan what is inside.
        if cfg.scan_base64:
            for blob in decode_base64_blobs(text):
                for f in self._apply_rules(normalize(blob), "decoded_base64"):
                    if f.rule_id not in seen:
                        # Hiding a payload in base64 is itself suspicious.
                        findings.append(Finding(f.rule_id, f.category, min(1.0, f.weight + 0.1),
                                                f.description, f.match, f.source))
                        seen.add(f.rule_id)

        for det in self.detectors:
            findings.extend(det.detect(norm))

        findings.extend(self._soft_signals(norm))

        findings.sort(key=lambda f: f.weight, reverse=True)
        score = combine([f.weight for f in findings])
        findings = findings[: cfg.max_findings]

        if score >= cfg.block_threshold:
            verdict = Verdict.BLOCK
        elif score >= cfg.flag_threshold:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.ALLOW
        return ScanResult(verdict, score, findings, truncated)
