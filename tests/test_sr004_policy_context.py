"""SR-004: policy context is built from server state, not caller claims."""

import inspect

from tests.support import allow_rule, build_world, grant, identity_from, mint, script_tool

from gateway.canonical import arguments_digest
from gateway.policy import server_context


def test_server_context_has_no_caller_authority_parameters() -> None:
    names = set(inspect.signature(server_context).parameters)
    assert {
        "risk_class",
        "policy_version",
        "tenant_id",
        "principal_id",
        "effective_grants",
    }.isdisjoint(names) or "grants" in names
    forbidden = {"risk_class", "policy_version", "tenant_id", "principal_id"}
    assert forbidden.isdisjoint(names)


def test_tool_risk_and_tenant_come_from_server_state() -> None:
    tool = script_tool("fixture.critical", "ok.py", risk_class="D")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.critical", risk=["D"])])
    grant(world, "fixture.critical")
    identity = identity_from(world, mint(world, tenant_id="tenant-a"))
    arguments = {"risk_class": "A", "tenant_id": "tenant-b", "principal_id": "root"}
    context = server_context(
        identity=identity,
        tool=tool,
        operation=tool.operation("run"),  # type: ignore[arg-type]
        arguments_digest=arguments_digest(arguments),
        limits=tool.limits,
        execution_id="exec_server",
        idempotency_key="idem-server-01",
        approval_reference=None,
        grants=frozenset({"fixture.critical"}),
        now=world.clock.now(),
    )
    assert context.tenant_id == "tenant-a"
    assert context.principal_id == "agent-1"
    assert context.risk_class == "D"
    assert context.tool_version == "1"
    decision = world.guard.decide(context)
    assert decision.policy_version == "test-1"
    assert decision.effect.value == "REQUIRE_APPROVAL"


def test_requested_limit_above_policy_is_denied() -> None:
    from tests.support import invoke

    tool = script_tool("fixture.report", "ok.py")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report")
    outcome = invoke(
        world,
        mint(world),
        "fixture.report",
        limits={"wall_ms": tool.limits.wall_ms + 1},
        key="idem-limit-01",
    )
    assert outcome.status == "denied"
    assert outcome.reason_code == "limit_exceeds_policy"
