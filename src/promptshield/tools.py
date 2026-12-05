"""Guards the tool calls an agent is about to execute. This is a caller-facing guard: it
has no dependency on ``scanner.py`` and is not invoked by ``scan()``. A caller wires the
two together in its own agent loop — scan untrusted content, and if it comes back
FLAG/BLOCK, pass ``untrusted_content_seen=True`` into ``check_call`` before letting the
model's next tool call through.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class ToolDecision(str, Enum):
    ALLOW = "allow"
    NEEDS_APPROVAL = "needs_approval"
    BLOCK = "block"


_ORDER = [ToolDecision.ALLOW, ToolDecision.NEEDS_APPROVAL, ToolDecision.BLOCK]


def _escalate(a: ToolDecision, b: ToolDecision) -> ToolDecision:
    """The stricter of the two; escalation never relaxes a decision."""
    return max(a, b, key=_ORDER.index)


@dataclass(frozen=True)
class ArgumentRule:
    """Flags a tool argument whose value matches ``pattern``.

    ``param`` is the argument name to check, or ``"*"`` to check every argument's value.
    """

    param: str
    pattern: re.Pattern[str]
    description: str
    decision: ToolDecision = ToolDecision.NEEDS_APPROVAL


@dataclass
class ToolPolicy:
    name: str
    allowed: bool = True
    argument_rules: list[ArgumentRule] = field(default_factory=list)
    always_needs_approval: bool = False


@dataclass
class ToolGuardConfig:
    policies: dict[str, ToolPolicy] = field(default_factory=dict)
    default_decision_for_unknown_tool: ToolDecision = ToolDecision.BLOCK
    # Once untrusted content has entered context, escalate every call at least this far.
    untrusted_content_decision: ToolDecision = ToolDecision.NEEDS_APPROVAL


@dataclass
class ToolCallResult:
    decision: ToolDecision
    reasons: list[str] = field(default_factory=list)


class ToolGuard:
    """Stateless: nothing here is remembered between calls. The caller tracks whether
    untrusted content has entered the conversation and passes that in each time.
    """

    def __init__(self, config: ToolGuardConfig | None = None) -> None:
        self.config = config or ToolGuardConfig()

    def check_call(
        self, tool_name: str, arguments: dict, *, untrusted_content_seen: bool = False
    ) -> ToolCallResult:
        policy = self.config.policies.get(tool_name)
        if policy is None or not policy.allowed:
            return ToolCallResult(
                self.config.default_decision_for_unknown_tool,
                [f"{tool_name!r} is not on the allowlist"],
            )

        decision = ToolDecision.ALLOW
        reasons: list[str] = []
        if policy.always_needs_approval:
            decision = _escalate(decision, ToolDecision.NEEDS_APPROVAL)
            reasons.append("tool always requires approval")

        for rule in policy.argument_rules:
            values = arguments.values() if rule.param == "*" else [arguments.get(rule.param)]
            for value in values:
                if value is not None and rule.pattern.search(str(value)):
                    decision = _escalate(decision, rule.decision)
                    reasons.append(rule.description)

        if untrusted_content_seen:
            decision = _escalate(decision, self.config.untrusted_content_decision)
            reasons.append("untrusted content has entered context this session")

        return ToolCallResult(decision, reasons)
