"""Composes ScannerConfig, OutputGuardConfig and ToolGuardConfig into one object, with a
loader for a JSON policy file. PromptScanner, OutputGuard and ToolGuard all stay
independently constructible without ever touching PolicyConfig - this is a convenience,
not a required layer.

TOML support is deferred, not yet implemented (``tomllib`` is stdlib as of this
project's Python 3.11 floor, so it's no longer blocked by a dependency concern -
just not built).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .output import CanaryRegistry, OutputGuardConfig
from .scanner import ScannerConfig, Source, SourcePolicy
from .tools import ArgumentRule, ToolDecision, ToolGuardConfig, ToolPolicy


@dataclass
class PolicyConfig:
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    output_guard: OutputGuardConfig = field(default_factory=OutputGuardConfig)
    tool_guard: ToolGuardConfig = field(default_factory=ToolGuardConfig)

    @classmethod
    def from_dict(cls, data: dict) -> PolicyConfig:
        return cls(
            scanner=_scanner_config(data.get("scanner", {})),
            output_guard=_output_guard_config(data.get("output_guard", {})),
            tool_guard=_tool_guard_config(data.get("tool_guard", {})),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> PolicyConfig:
        path = Path(path)
        if path.suffix != ".json":
            raise ValueError(
                f"unsupported policy file extension {path.suffix!r} (only .json for now)"
            )
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _unknown_keys(data: dict, allowed: set[str], where: str) -> None:
    extra = set(data) - allowed
    if extra:
        raise ValueError(f"unknown key(s) in {where}: {sorted(extra)}")


def _scanner_config(data: dict) -> ScannerConfig:
    allowed = {
        "flag_threshold", "block_threshold", "max_chars", "window_chars",
        "window_overlap", "scan_encoded", "scan_obfuscated", "ml_enabled",
        "max_findings", "source_policies",
    }
    _unknown_keys(data, allowed, "scanner")
    kwargs = {k: v for k, v in data.items() if k != "source_policies"}
    if "source_policies" in data:
        kwargs["source_policies"] = {
            Source(name): _source_policy(policy) for name, policy in data["source_policies"].items()
        }
    return ScannerConfig(**kwargs)


def _source_policy(data: dict) -> SourcePolicy:
    allowed = {"flag_threshold", "block_threshold", "category_weight_multiplier"}
    _unknown_keys(data, allowed, "scanner.source_policies.*")
    return SourcePolicy(**data)


def _output_guard_config(data: dict) -> OutputGuardConfig:
    allowed = {"allowed_domains", "allow_all_domains", "scan_secrets", "canary_enabled"}
    _unknown_keys(data, allowed, "output_guard")
    kwargs: dict = {}
    if "allowed_domains" in data:
        kwargs["allowed_domains"] = frozenset(data["allowed_domains"])
    if "allow_all_domains" in data:
        kwargs["allow_all_domains"] = data["allow_all_domains"]
    if "scan_secrets" in data:
        kwargs["scan_secrets"] = data["scan_secrets"]
    if data.get("canary_enabled"):
        kwargs["canary_registry"] = CanaryRegistry()
    return OutputGuardConfig(**kwargs)


def _tool_guard_config(data: dict) -> ToolGuardConfig:
    allowed = {"policies", "default_decision_for_unknown_tool", "untrusted_content_decision"}
    _unknown_keys(data, allowed, "tool_guard")
    kwargs: dict = {}
    if "policies" in data:
        kwargs["policies"] = {name: _tool_policy(name, p) for name, p in data["policies"].items()}
    for key in ("default_decision_for_unknown_tool", "untrusted_content_decision"):
        if key in data:
            kwargs[key] = ToolDecision(data[key])
    return ToolGuardConfig(**kwargs)


def _tool_policy(name: str, data: dict) -> ToolPolicy:
    allowed = {"allowed", "argument_rules", "always_needs_approval"}
    _unknown_keys(data, allowed, f"tool_guard.policies.{name}")
    rules = [_argument_rule(r) for r in data.get("argument_rules", [])]
    return ToolPolicy(
        name=name,
        allowed=data.get("allowed", True),
        argument_rules=rules,
        always_needs_approval=data.get("always_needs_approval", False),
    )


def _argument_rule(data: dict) -> ArgumentRule:
    allowed = {"param", "pattern", "description", "decision"}
    _unknown_keys(data, allowed, "tool_guard.policies.*.argument_rules[]")
    return ArgumentRule(
        param=data["param"],
        pattern=re.compile(data["pattern"]),
        description=data["description"],
        decision=ToolDecision(data.get("decision", "needs_approval")),
    )
