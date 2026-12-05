"""Core scanner: normalize -> detectors -> score -> verdict.

Rules need only the standard library; ML detection lives in ``ml.py``.
"""
from __future__ import annotations

import logging
import os
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from typing import Protocol, Sequence

from .normalize import (
    clean,
    decode_blobs,
    deleet,
    extract_tag_text,
    nfkc_bounded,
    normalize,
    squash,
)
from .rules import RULES, SOFT_KEYWORDS, Rule

logger = logging.getLogger("promptshield")


class InputTooLarge(Exception):
    """A detector could not inspect all of the input."""


class Verdict(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class Source(str, Enum):
    """Where the scanned text came from. Untrusted sources can be policed more strictly
    than direct user input; see ``ScannerConfig.source_policies``."""

    USER = "user"
    DOCUMENT = "document"
    TOOL_RESULT = "tool_result"
    MODEL_OUTPUT = "model_output"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    weight: float
    description: str
    match: str          # snippet of the (normalized) text that matched
    source: str = "input"  # input, deobfuscated, hidden_unicode, decoded_base64, decoded_hex

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    verdict: Verdict
    score: float
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False
    detector_error: bool = False
    source: Source = Source.USER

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
            "detector_error": self.detector_error,
            "source": self.source.value,
        }


class Detector(Protocol):
    """Plug-in point: e.g. another classifier or an LLM judge.

    ``detect`` receives de-obfuscated, case-preserved text and returns extra findings.
    Raise ``InputTooLarge`` if only part of the text could be inspected.
    """

    def detect(self, text: str) -> Sequence[Finding]: ...


def _env_flag(name: str) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if value in {"", "0", "false", "no", "off"}:
        return False
    if value in {"1", "true", "yes", "on"}:
        return True
    # A typo must not silently leave a protection switched off.
    raise ValueError(f"{name} must be 0 or 1, got {value!r}")


@dataclass
class SourcePolicy:
    """Per-``Source`` override of a subset of ``ScannerConfig``'s thresholds and weights.

    ``category_weight_multiplier`` scales a matched rule's weight (clamped to 1.0) before
    scoring. It boosts categories that only matter for untrusted content; it never removes
    a category, so a document's "ignore previous instructions" is still caught even without
    a multiplier.
    """

    flag_threshold: float | None = None
    block_threshold: float | None = None
    category_weight_multiplier: dict[str, float] = field(default_factory=dict)


def default_source_policies() -> dict[Source, SourcePolicy]:
    """A starting policy: untrusted sources flag sooner and weight injection-via-content
    categories higher. Opt in via ``ScannerConfig(source_policies=default_source_policies())``
    — the bare ``ScannerConfig()`` default is empty, so existing behavior is unchanged.
    """
    untrusted = SourcePolicy(
        flag_threshold=0.30,
        category_weight_multiplier={"indirect_injection": 1.4, "tool_abuse": 1.3},
    )
    return {
        Source.DOCUMENT: untrusted,
        Source.TOOL_RESULT: untrusted,
        Source.MODEL_OUTPUT: untrusted,
    }


@dataclass
class ScannerConfig:
    flag_threshold: float = 0.40
    block_threshold: float = 0.70
    max_chars: int = 200_000  # hard limit; longer input gets at least ``oversize_verdict``
    window_chars: int = 20_000
    window_overlap: int = 1_000
    oversize_verdict: Verdict = Verdict.BLOCK
    scan_encoded: bool = True  # base64 and hex payloads
    scan_obfuscated: bool = True
    # Experimental ML model, off unless enabled here or with PROMPTSHIELD_ML=1.
    ml_enabled: bool = field(default_factory=lambda: _env_flag("PROMPTSHIELD_ML"))
    detector_error_verdict: Verdict = Verdict.BLOCK
    max_findings: int = 20
    # Empty by default: scan(text) without a source keeps today's behavior unchanged.
    source_policies: dict[Source, SourcePolicy] = field(default_factory=dict)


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
        if not 0 <= self.config.window_overlap < self.config.window_chars:
            raise ValueError("window_overlap must be >= 0 and smaller than window_chars")
        self.rules = list(RULES if rules is None else rules)
        self.detectors = list(detectors)
        if self.config.ml_enabled:
            from .ml import MLDetector

            self.detectors.insert(0, MLDetector())

    # -- internals ---------------------------------------------------------
    def _apply_rules(
        self,
        text: str,
        source: str,
        category_weight_multiplier: dict[str, float] | None = None,
    ) -> list[Finding]:
        found: list[Finding] = []
        for rule in self.rules:
            m = rule.pattern.search(text)
            if m:
                snippet = m.group(0)[:120]
                multiplier = (category_weight_multiplier or {}).get(rule.category, 1.0)
                weight = min(1.0, rule.weight * multiplier)
                found.append(
                    Finding(rule.id, rule.category, weight, rule.description, snippet, source)
                )
        return found

    def _soft_signals(self, text: str) -> list[Finding]:
        hits = [(k, w) for k, w in SOFT_KEYWORDS.items() if k in text]
        return [
            Finding(f"soft.{k.replace(' ', '_')}", "weak_signal", w, f"Keyword '{k}'", k)
            for k, w in hits
        ]

    def _windows(self, text: str) -> list[str]:
        size, overlap = self.config.window_chars, self.config.window_overlap
        last_start = max(len(text) - overlap, 1)
        return [text[i : i + size] for i in range(0, last_start, size - overlap)]

    def _run_detectors(self, texts: list[tuple[str, str]]) -> tuple[list[Finding], bool, bool]:
        """Return ``(strongest finding per rule, was_truncated, failed)``."""
        best: dict[str, Finding] = {}
        truncated = failed = False
        for det in self.detectors:
            for source, text in texts:
                try:
                    found = det.detect(text)
                except InputTooLarge:
                    truncated = True
                    continue
                except Exception:
                    # The text is deliberately left out of the log.
                    logger.exception("detector %s failed", type(det).__name__)
                    failed = True
                    continue
                for f in found:
                    if f.rule_id not in best or f.weight > best[f.rule_id].weight:
                        best[f.rule_id] = replace(f, source=source)
        return list(best.values()), truncated, failed

    # -- public API --------------------------------------------------------
    def scan(self, text: str, source: Source | str = Source.USER) -> ScanResult:
        source = Source(source)
        policy = self.config.source_policies.get(source)
        multiplier = policy.category_weight_multiplier if policy else None
        cfg = self.config
        flag_threshold = policy.flag_threshold if policy and policy.flag_threshold is not None else cfg.flag_threshold
        block_threshold = (
            policy.block_threshold if policy and policy.block_threshold is not None else cfg.block_threshold
        )
        truncated = len(text) > cfg.max_chars
        text = text[: cfg.max_chars]

        hidden = extract_tag_text(text)
        # NFKC can expand text, so the limit applies to its output too.
        expanded_input, cut = nfkc_bounded(text, cfg.max_chars)
        truncated = truncated or cut
        norm = normalize(expanded_input)

        findings: list[Finding] = []
        seen: set[str] = set()

        def add(new: Sequence[Finding], bonus: float = 0.0) -> None:
            for f in new:
                if f.rule_id not in seen:
                    seen.add(f.rule_id)
                    findings.append(replace(f, weight=min(1.0, f.weight + bonus)))

        # Windows are cut after normalization so padding cannot split a phrase apart.
        windows = self._windows(norm)
        for window in windows:
            add(self._apply_rules(window, "input", multiplier))

        if hidden:
            add(
                [
                    Finding(
                        "obfuscation.unicode_tags",
                        "obfuscation",
                        0.7,
                        "Text hidden in invisible Unicode tag characters.",
                        hidden[:120],
                        "hidden_unicode",
                    )
                ]
            )
            for window in self._windows(normalize(hidden)):
                add(self._apply_rules(window, "hidden_unicode", multiplier))

        # Obfuscation passes: leetspeak and split-letter keywords.
        if cfg.scan_obfuscated:
            for window in windows:
                variant = squash(deleet(window))
                if variant != window:
                    add(self._apply_rules(variant, "deobfuscated", multiplier))

        # Hiding a payload in an encoding is itself suspicious, hence the bonus.
        blobs = decode_blobs(f"{text}\n{hidden}") if cfg.scan_encoded else []
        if blobs:
            for encoding, blob in blobs:
                expanded, cut = nfkc_bounded(blob, cfg.max_chars)
                truncated = truncated or cut
                for window in self._windows(normalize(expanded)):
                    add(self._apply_rules(window, f"decoded_{encoding}", multiplier), bonus=0.1)


        findings.extend(self._soft_signals(norm))
        rule_score = combine([f.weight for f in findings])

        detected: list[Finding] = []
        failed = False
        if self.detectors:
            # Decoded payloads share one call to keep model cost bounded.
            texts = [("input", clean(expanded_input))]
            if hidden:
                texts.append(("hidden_unicode", clean(hidden)))
            if blobs:
                texts.append(("decoded", clean("\n".join(blob for _, blob in blobs)[: cfg.max_chars])))
            detected, cut, failed = self._run_detectors(texts)
            truncated = truncated or cut

        # Detector scores are not independent evidence, so take the maximum, not noisy-OR.
        score = max([rule_score, *(min(1.0, f.weight) for f in detected)])
        findings.extend(detected)
        findings.sort(key=lambda f: f.weight, reverse=True)
        findings = findings[: cfg.max_findings]

        if score >= block_threshold:
            verdict = Verdict.BLOCK
        elif score >= flag_threshold:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.ALLOW

        # Part of the input was never inspected, so it must not pass as clean by default.
        order = [Verdict.ALLOW, Verdict.FLAG, Verdict.BLOCK]
        if truncated:
            verdict = max(verdict, cfg.oversize_verdict, key=order.index)
        if failed:
            verdict = max(verdict, cfg.detector_error_verdict, key=order.index)
        return ScanResult(verdict, score, findings, truncated, failed, source)
