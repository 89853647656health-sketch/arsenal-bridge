"""SR-007: high and critical actions need a bound, single-use human approval."""

import pytest
from tests.support import (
    ImmediateRunner,
    allow_rule,
    build_world,
    grant,
    identity_from,
    invoke,
    mint,
    script_tool,
)

from gateway.catalog import FieldSpec
from gateway.errors import AuthorizationDenied
from gateway.policy import PolicyDocument


def _world(risk: str):
    tool = script_tool(
        "fixture.sensitive",
        "ok.py",
        risk_class=risk,
        fields=(FieldSpec("text", "string", pattern=r"^[A-Za-z]{1,32}$", required=False),),
    )
    runner = ImmediateRunner()
    world = build_world(
        tools=[tool],
        rules=[allow_rule("fixture.sensitive", risk=[risk])],
        runner=runner,
    )
    grant(world, "fixture.sensitive")
    return world, runner


def _approve(world, pending_id: str, *, principal_type: str, principal_id: str):  # type: ignore[no-untyped-def]
    token = mint(
        world,
        principal_id=principal_id,
        principal_type=principal_type,
        scopes=("approvals.grant",),
        agent_id="" if principal_type != "agent" else principal_id,
    )
    return world.service.approve(identity_from(world, token), pending_id)


def test_high_risk_is_action_bound_and_single_use() -> None:
    world, runner = _world("C")
    session_id = "sesshigh000001"
    first = invoke(
        world,
        mint(world, session_id=session_id),
        "fixture.sensitive",
        key="idem-high-0001",
    )
    assert first.status == "approval_required"
    assert runner.calls == []
    approval = _approve(
        world, first.pending_id or "", principal_type="end_user", principal_id="user-2"
    )
    altered = invoke(
        world,
        mint(world, session_id=session_id),
        "fixture.sensitive",
        arguments={"text": "changed"},
        approval_id=approval.approval_id,
        key="idem-high-0002",
    )
    assert altered.reason_code == "approval_mismatch"
    assert runner.calls == []
    allowed = invoke(
        world,
        mint(world, session_id=session_id),
        "fixture.sensitive",
        approval_id=approval.approval_id,
        key="idem-high-0003",
    )
    assert allowed.status == "completed"
    replay = invoke(
        world,
        mint(world, session_id=session_id),
        "fixture.sensitive",
        approval_id=approval.approval_id,
        key="idem-high-0004",
    )
    assert replay.reason_code == "approval_replay"
    assert len(runner.calls) == 1


def test_agent_and_requester_cannot_approve() -> None:
    world, _runner = _world("C")
    pending = invoke(world, mint(world), "fixture.sensitive", key="idem-self-0001").pending_id or ""
    with pytest.raises(AuthorizationDenied):
        _approve(world, pending, principal_type="agent", principal_id="agent-2")
    with pytest.raises(AuthorizationDenied):
        _approve(world, pending, principal_type="end_user", principal_id="agent-1")


def test_critical_requires_policy_administrator() -> None:
    world, runner = _world("D")
    session_id = "sesscrit000001"
    pending = (
        invoke(
            world,
            mint(world, session_id=session_id),
            "fixture.sensitive",
            key="idem-crit-0001",
        ).pending_id
        or ""
    )
    with pytest.raises(AuthorizationDenied):
        _approve(world, pending, principal_type="end_user", principal_id="user-2")
    approval = _approve(
        world, pending, principal_type="policy_administrator", principal_id="admin-1"
    )
    outcome = invoke(
        world,
        mint(world, session_id=session_id),
        "fixture.sensitive",
        approval_id=approval.approval_id,
        key="idem-crit-0002",
    )
    assert outcome.status == "completed"
    assert len(runner.calls) == 1
    kinds = [event.event_type for event in world.audit.events()]
    assert "approval_granted" in kinds
    assert "execution_intent" in kinds
    assert kinds.index("execution_intent") < kinds.index("execution_completed")


def test_expired_approval_is_rejected() -> None:
    world, runner = _world("C")
    pending = invoke(world, mint(world), "fixture.sensitive", key="idem-exp-00001").pending_id or ""
    approval = _approve(world, pending, principal_type="end_user", principal_id="user-2")
    world.clock.advance(301)
    expired = invoke(
        world,
        mint(world),
        "fixture.sensitive",
        approval_id=approval.approval_id,
        key="idem-exp-00002",
    )
    assert expired.reason_code == "approval_mismatch"
    assert runner.calls == []


def test_policy_version_change_invalidates_approval() -> None:
    world, runner = _world("C")
    pending = invoke(world, mint(world), "fixture.sensitive", key="idem-pol-00001").pending_id or ""
    approval = _approve(world, pending, principal_type="end_user", principal_id="user-2")
    admin = identity_from(
        world,
        mint(
            world,
            principal_id="admin-9",
            principal_type="policy_administrator",
            scopes=("admin.manage",),
            agent_id="",
        ),
    )
    world.service.replace_policy(
        admin,
        PolicyDocument.from_dict(
            {
                "version": "test-2",
                "default_effect": "deny",
                "rules": [allow_rule("fixture.sensitive", risk=["C"])],
            }
        ),
    )
    outcome = invoke(
        world,
        mint(world),
        "fixture.sensitive",
        approval_id=approval.approval_id,
        key="idem-pol-00002",
    )
    assert outcome.status == "denied"
    assert runner.calls == []
