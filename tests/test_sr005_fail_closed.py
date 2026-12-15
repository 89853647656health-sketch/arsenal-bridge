"""SR-005: decisions are ALLOW, DENY, or REQUIRE_APPROVAL, and failures deny."""

from types import SimpleNamespace

import pytest
from tests.support import allow_rule, build_world, grant, identity_from, mint, script_tool

from gateway.errors import PolicyEngineUnavailable
from gateway.policy import (
    DecisionEffect,
    OpaRegoEvaluator,
    PolicyGuard,
    load_policy_text,
    server_context,
)


def _context(world):  # type: ignore[no-untyped-def]
    tool = world.registry.resolve("fixture.report")
    identity = identity_from(world, mint(world))
    return server_context(
        identity=identity,
        tool=tool,
        operation=tool.operation("run"),
        arguments_digest="digest",
        limits=tool.limits,
        execution_id="exec_closed",
        idempotency_key="idem-closed-1",
        approval_reference=None,
        grants=frozenset({"fixture.report"}),
        now=world.clock.now(),
    )


def _world():
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report")
    return world


def test_allow_rule_returns_allow() -> None:
    world = _world()
    decision = world.guard.decide(_context(world))
    assert decision.effect is DecisionEffect.ALLOW


class _Boom:
    def __init__(self, error: Exception) -> None:
        self._error = error

    def evaluate(self, context: object) -> object:
        del context
        raise self._error


@pytest.mark.parametrize(
    "evaluator",
    [
        _Boom(TimeoutError("slow")),
        _Boom(PolicyEngineUnavailable("down")),
        SimpleNamespace(
            evaluate=lambda context: SimpleNamespace(
                effect="MAYBE", policy_version="x", rule_id=None
            )
        ),
        SimpleNamespace(
            evaluate=lambda context: SimpleNamespace(
                effect="ALLOW", policy_version="", rule_id=None
            )
        ),
        OpaRegoEvaluator("http://opa.internal"),
    ],
)
def test_bad_evaluator_fails_closed(evaluator: object) -> None:
    world = _world()
    guard = PolicyGuard(evaluator, world.clock)  # type: ignore[arg-type]
    decision = guard.decide(_context(world))
    assert decision.effect is DecisionEffect.DENY
    assert decision.reason_code == "policy_unavailable"


def test_policy_documents_reject_fail_open_shapes() -> None:
    with pytest.raises(PolicyEngineUnavailable):
        load_policy_text('{"version": "1", "default_effect": "allow", "rules": []}', fmt="json")
    with pytest.raises(PolicyEngineUnavailable):
        load_policy_text(
            "version: 1\nrules:\n  - id: bad\n    effect: permit\n",
            fmt="yaml",
        )
    with pytest.raises(PolicyEngineUnavailable):
        load_policy_text(
            '{"version":"1","rules":[{"id":"a","effect":"allow","tool_id":"t",'
            '"operation_id":"o","risk_classes":["A"],"required_grants":[],'
            '"principal_types":["agent"]}]}',
            fmt="json",
        )


def test_yaml_and_json_load_the_same_allow_rule() -> None:
    body = {
        "version": "doc-1",
        "default_effect": "deny",
        "rules": [allow_rule("fixture.report")],
    }
    import json

    import yaml

    from gateway.policy import PolicyDocument

    json_doc = load_policy_text(json.dumps(body), fmt="json")
    yaml_doc = load_policy_text(yaml.safe_dump(body), fmt="yaml")
    assert isinstance(json_doc, PolicyDocument)
    assert json_doc.version == yaml_doc.version == "doc-1"
