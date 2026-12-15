"""SR-003: agents cannot change identities, grants, policy, tools, or approvals."""

import sys

from fastapi.testclient import TestClient
from tests.support import allow_rule, build_world, mint, script_tool

from gateway.api import create_app


def _client():
    world = build_world(
        tools=[script_tool("fixture.report", "ok.py")],
        rules=[allow_rule("fixture.report")],
    )
    client = TestClient(create_app(world.settings, world.service, world.verifier))
    return world, client


def _auth(world, **kwargs):  # type: ignore[no-untyped-def]
    return {"Authorization": f"Bearer {mint(world, **kwargs)}"}


def test_agent_cannot_change_grants_policy_or_tools() -> None:
    world, client = _client()
    before = len(world.registry)
    agent = {
        "principal_type": "agent",
        "scopes": ("admin.manage", "approvals.grant", "tools.invoke"),
    }
    grants = client.post(
        "/v1/admin/grants",
        headers=_auth(world, **agent),
        json={"tenant_id": "tenant-a", "principal_id": "agent-1", "grants": ["fixture.report"]},
    )
    policy = client.post(
        "/v1/admin/policies",
        headers=_auth(world, **agent),
        json={"document": {"version": "evil", "default_effect": "deny", "rules": []}},
    )
    tool = client.post(
        "/v1/admin/tools",
        headers=_auth(world, **agent),
        json={
            "tool_id": "fixture.evil",
            "version": "1",
            "risk_class": "D",
            "executable_path": sys.executable,
            "operation_id": "run",
            "resource_scope": "workspace",
        },
    )
    approval = client.post(
        "/v1/approvals",
        headers=_auth(world, **agent),
        json={"pending_id": "pend_" + "ab" * 16},
    )
    assert grants.status_code == 403
    assert policy.status_code == 403
    assert tool.status_code == 403
    assert approval.status_code == 403
    assert len(world.registry) == before
    assert world.grants.effective_grants("tenant-a", "agent-1") == frozenset()
    assert "evil" not in grants.text
    assert sys.executable not in tool.text


def test_policy_admin_can_change_grants_and_policy() -> None:
    world, client = _client()
    admin = {"principal_type": "policy_administrator", "scopes": ("admin.manage",), "agent_id": ""}
    grants = client.post(
        "/v1/admin/grants",
        headers=_auth(world, **admin),
        json={"tenant_id": "tenant-a", "principal_id": "agent-1", "grants": ["fixture.report"]},
    )
    policy = client.post(
        "/v1/admin/policies",
        headers=_auth(world, **admin),
        json={"document": {"version": "admin-2", "default_effect": "deny", "rules": []}},
    )
    assert grants.status_code == 200
    assert policy.status_code == 200
    assert world.grants.effective_grants("tenant-a", "agent-1") == frozenset({"fixture.report"})
    assert world.policies.version == "admin-2"


def test_platform_operator_can_register_a_tool() -> None:
    world, client = _client()
    operator = {
        "principal_type": "platform_operator",
        "scopes": ("admin.manage",),
        "agent_id": "",
    }
    response = client.post(
        "/v1/admin/tools",
        headers=_auth(world, **operator),
        json={
            "tool_id": "fixture.registered",
            "version": "1",
            "risk_class": "A",
            "executable_path": sys.executable,
            "operation_id": "run",
            "resource_scope": "workspace",
        },
    )
    assert response.status_code == 200
    assert world.registry.resolve("fixture.registered") is not None


def test_authority_fields_are_rejected_and_not_echoed() -> None:
    world, client = _client()
    canary = "CANARY-AUTHORITY-VALUE"
    response = client.post(
        "/v1/invocations",
        headers=_auth(world),
        json={
            "tool_id": "fixture.report",
            "operation_id": "run",
            "arguments": {},
            "idempotency_key": "idem-extra-01",
            "principal_id": canary,
            "tenant_id": "tenant-b",
            "risk_class": "A",
        },
    )
    assert response.status_code == 422
    assert canary not in response.text
    assert "tenant-b" not in response.text
