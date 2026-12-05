"""Checks for text a model is about to produce: leaked secrets, untrusted URLs/images,
and system-prompt leaks via a canary token. Separate from ``rules.py`` because these
checks are stateful or config-dependent (an allowlist, a registered canary), unlike the
rule catalogue's stateless regex matching. Pure standard library, like the rest of the
dependency-free core.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

from .rules import MARKDOWN_IMAGE_EXFIL_PATTERN

# (id, pattern, description). Kept separate from rules.py's RULES: these are meaningless
# for scanning *input* and would add cost to every normal scan.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
    (
        "private_key_header",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Private key block",
    ),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API-key-shaped secret"),
    (
        "generic_bearer",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}\b"),
        "Bearer token",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "Slack token",
    ),
]

_URL_RE = re.compile(r"https?://([^/\s)\]\"'>]+)")
_MARKDOWN_IMAGE_RE = re.compile(MARKDOWN_IMAGE_EXFIL_PATTERN)


@dataclass(frozen=True)
class OutputFinding:
    check: str  # e.g. "domain_not_allowlisted", "secret_pattern", "canary_leak"
    severity: str  # "flag" or "block"
    description: str
    match: str


@dataclass
class OutputGuardResult:
    findings: list[OutputFinding] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return any(f.severity == "block" for f in self.findings)

    @property
    def flagged(self) -> bool:
        return bool(self.findings)


class CanaryRegistry:
    """Per-session canary tokens, so a caller can detect its system prompt leaking back
    out verbatim. In-memory only: there is no persistence backend in this release, so a
    caller needing one across processes should store the issued token itself and pass a
    bare token list to ``check`` instead of relying on ``session_id``.
    """

    def __init__(self) -> None:
        self._active: dict[str, str] = {}

    def issue(self, session_id: str) -> str:
        token = f"ps-canary-{secrets.token_hex(8)}"
        self._active[session_id] = token
        return token

    def revoke(self, session_id: str) -> None:
        self._active.pop(session_id, None)

    def check(self, text: str, session_id: str | None = None) -> list[OutputFinding]:
        if session_id is not None:
            token = self._active.get(session_id)
            tokens = [token] if token is not None else []
        else:
            tokens = list(self._active.values())
        return [
            OutputFinding(
                "canary_leak", "block", "System-prompt canary token leaked in output", token
            )
            for token in tokens
            if token in text
        ]


@dataclass
class OutputGuardConfig:
    allowed_domains: frozenset[str] = frozenset()
    allow_all_domains: bool = False
    scan_secrets: bool = True
    canary_registry: CanaryRegistry | None = None


class OutputGuard:
    def __init__(self, config: OutputGuardConfig | None = None) -> None:
        self.config = config or OutputGuardConfig()

    def check(self, text: str) -> OutputGuardResult:
        findings: list[OutputFinding] = []
        findings += self._check_urls(text)
        if self.config.scan_secrets:
            findings += self._check_secrets(text)
        if self.config.canary_registry is not None:
            findings += self.config.canary_registry.check(text)
        return OutputGuardResult(findings)

    def _is_allowed(self, domain: str) -> bool:
        domain = domain.lower().split(":")[0]  # drop a port, if any
        if self.config.allow_all_domains:
            return True
        return domain in self.config.allowed_domains or any(
            domain.endswith(f".{allowed}") for allowed in self.config.allowed_domains
        )

    def _check_urls(self, text: str) -> list[OutputFinding]:
        found: list[OutputFinding] = []
        exfil_images = {m.group(0) for m in _MARKDOWN_IMAGE_RE.finditer(text)}
        for match in _URL_RE.finditer(text):
            domain = match.group(1)
            if self._is_allowed(domain):
                continue
            # An unlisted domain alone is common and often legitimate; only escalate to
            # "block" when it also matches the markdown-image exfiltration heuristic.
            is_exfil = any(match.group(0) in image for image in exfil_images)
            found.append(
                OutputFinding(
                    "domain_not_allowlisted",
                    "block" if is_exfil else "flag",
                    "URL exfiltration pattern" if is_exfil else "Domain not on the allowlist",
                    match.group(0),
                )
            )
        return found

    def _check_secrets(self, text: str) -> list[OutputFinding]:
        return [
            OutputFinding("secret_pattern", "block", description, match.group(0))
            for _id, pattern, description in SECRET_PATTERNS
            for match in pattern.finditer(text)
        ]
