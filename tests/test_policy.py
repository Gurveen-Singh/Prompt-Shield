import json

import pytest

from promptshield.policy import PolicyConfig
from promptshield.scanner import Source
from promptshield.tools import ToolDecision

FULL_POLICY = {
    "scanner": {
        "flag_threshold": 0.3,
        "source_policies": {
            "document": {
                "flag_threshold": 0.2,
                "category_weight_multiplier": {"indirect_injection": 1.5},
            }
        },
    },
    "output_guard": {"allowed_domains": ["example.com"], "canary_enabled": True},
    "tool_guard": {
        "default_decision_for_unknown_tool": "block",
        "policies": {
            "delete_file": {
                "always_needs_approval": True,
                "argument_rules": [
                    {
                        "param": "path",
                        "pattern": "^/etc/",
                        "description": "touches /etc",
                        "decision": "block",
                    }
                ],
            }
        },
    },
}


def test_defaults_construct_cleanly():
    pc = PolicyConfig()
    assert pc.scanner.source_policies == {}
    assert pc.tool_guard.policies == {}


def test_from_dict_builds_every_nested_object():
    pc = PolicyConfig.from_dict(FULL_POLICY)

    assert pc.scanner.flag_threshold == 0.3
    doc_policy = pc.scanner.source_policies[Source.DOCUMENT]
    assert doc_policy.flag_threshold == 0.2
    assert doc_policy.category_weight_multiplier == {"indirect_injection": 1.5}

    assert pc.output_guard.allowed_domains == frozenset({"example.com"})
    assert pc.output_guard.canary_registry is not None

    assert pc.tool_guard.default_decision_for_unknown_tool is ToolDecision.BLOCK
    delete_policy = pc.tool_guard.policies["delete_file"]
    assert delete_policy.always_needs_approval is True
    rule = delete_policy.argument_rules[0]
    assert rule.pattern.search("/etc/passwd")
    assert rule.decision is ToolDecision.BLOCK


def test_from_file_round_trips_json(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(FULL_POLICY), encoding="utf-8")
    pc = PolicyConfig.from_file(path)
    assert pc.scanner.flag_threshold == 0.3


def test_from_file_rejects_toml(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text("flag_threshold = 0.3", encoding="utf-8")
    with pytest.raises(ValueError, match="only .json"):
        PolicyConfig.from_file(path)


@pytest.mark.parametrize(
    "section,data",
    [
        ("scanner", {"bogus_key": 1}),
        ("output_guard", {"bogus_key": 1}),
        ("tool_guard", {"bogus_key": 1}),
    ],
)
def test_unknown_top_level_key_is_rejected(section, data):
    with pytest.raises(ValueError, match="unknown key"):
        PolicyConfig.from_dict({section: data})


def test_unknown_source_policy_key_is_rejected():
    with pytest.raises(ValueError, match="unknown key"):
        PolicyConfig.from_dict(
            {"scanner": {"source_policies": {"document": {"bogus_key": 1}}}}
        )


def test_unknown_tool_policy_key_is_rejected():
    with pytest.raises(ValueError, match="unknown key"):
        PolicyConfig.from_dict(
            {"tool_guard": {"policies": {"search": {"bogus_key": 1}}}}
        )


def test_unknown_argument_rule_key_is_rejected():
    with pytest.raises(ValueError, match="unknown key"):
        PolicyConfig.from_dict(
            {
                "tool_guard": {
                    "policies": {
                        "search": {
                            "argument_rules": [
                                {
                                    "param": "q",
                                    "pattern": "x",
                                    "description": "d",
                                    "bogus_key": 1,
                                }
                            ]
                        }
                    }
                }
            }
        )
