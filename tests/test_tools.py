import re

from promptshield.tools import (
    ArgumentRule,
    ToolCallResult,
    ToolDecision,
    ToolGuard,
    ToolGuardConfig,
    ToolPolicy,
)


def test_unknown_tool_is_blocked_by_default():
    guard = ToolGuard()
    result = guard.check_call("delete_everything", {})
    assert result.decision is ToolDecision.BLOCK
    assert "not on the allowlist" in result.reasons[0]


def test_unknown_tool_default_can_be_relaxed():
    config = ToolGuardConfig(default_decision_for_unknown_tool=ToolDecision.NEEDS_APPROVAL)
    result = ToolGuard(config).check_call("mystery_tool", {})
    assert result.decision is ToolDecision.NEEDS_APPROVAL


def test_explicitly_disallowed_tool_is_blocked():
    config = ToolGuardConfig(policies={"delete_file": ToolPolicy("delete_file", allowed=False)})
    result = ToolGuard(config).check_call("delete_file", {"path": "/tmp/x"})
    assert result.decision is ToolDecision.BLOCK


def test_allowed_tool_with_no_rules_is_allowed():
    config = ToolGuardConfig(policies={"search": ToolPolicy("search")})
    result = ToolGuard(config).check_call("search", {"query": "weather"})
    assert result == ToolCallResult(ToolDecision.ALLOW, [])


def test_always_needs_approval_tool():
    config = ToolGuardConfig(policies={"send_email": ToolPolicy("send_email", always_needs_approval=True)})
    result = ToolGuard(config).check_call("send_email", {"to": "a@b.com"})
    assert result.decision is ToolDecision.NEEDS_APPROVAL


def test_argument_rule_escalates_on_match():
    rule = ArgumentRule("path", re.compile(r"^/etc/"), "touches /etc", ToolDecision.BLOCK)
    config = ToolGuardConfig(policies={"read_file": ToolPolicy("read_file", argument_rules=[rule])})
    guard = ToolGuard(config)

    assert guard.check_call("read_file", {"path": "/etc/passwd"}).decision is ToolDecision.BLOCK
    assert guard.check_call("read_file", {"path": "/tmp/notes.txt"}).decision is ToolDecision.ALLOW


def test_argument_rule_wildcard_checks_every_value():
    rule = ArgumentRule("*", re.compile(r"attacker\.example"), "destination looks external")
    config = ToolGuardConfig(policies={"send": ToolPolicy("send", argument_rules=[rule])})
    result = ToolGuard(config).check_call("send", {"to": "ok@example.com", "cc": "x@attacker.example"})
    assert result.decision is ToolDecision.NEEDS_APPROVAL


def test_argument_rule_ignores_missing_argument():
    rule = ArgumentRule("path", re.compile(r"etc"), "irrelevant here")
    config = ToolGuardConfig(policies={"noop": ToolPolicy("noop", argument_rules=[rule])})
    result = ToolGuard(config).check_call("noop", {"other": "value"})
    assert result.decision is ToolDecision.ALLOW


def test_untrusted_content_escalates_allow_to_needs_approval():
    config = ToolGuardConfig(policies={"search": ToolPolicy("search")})
    guard = ToolGuard(config)
    trusted = guard.check_call("search", {"q": "x"}, untrusted_content_seen=False)
    untrusted = guard.check_call("search", {"q": "x"}, untrusted_content_seen=True)
    assert trusted.decision is ToolDecision.ALLOW
    assert untrusted.decision is ToolDecision.NEEDS_APPROVAL


def test_untrusted_content_does_not_relax_an_existing_block():
    config = ToolGuardConfig(policies={"delete": ToolPolicy("delete", allowed=False)})
    result = ToolGuard(config).check_call("delete", {}, untrusted_content_seen=True)
    assert result.decision is ToolDecision.BLOCK


def test_guard_is_stateless_across_calls():
    config = ToolGuardConfig(policies={"search": ToolPolicy("search")})
    guard = ToolGuard(config)
    guard.check_call("search", {}, untrusted_content_seen=True)
    # A later call with no flag given must not remember the earlier escalation.
    result = guard.check_call("search", {})
    assert result.decision is ToolDecision.ALLOW
