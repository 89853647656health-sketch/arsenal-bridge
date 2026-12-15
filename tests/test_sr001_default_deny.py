"""SR-001: deny unless identity and an explicit policy grant are present."""

from tests.support import ImmediateRunner, allow_rule, build_world, grant, invoke, mint, script_tool

from gateway.errors import AuthorizationDenied
from gateway.policy import DecisionEffect


def _world():
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(
        tools=[tool], rules=[allow_rule("fixture.report")], runner=ImmediateRunner()
    )
    grant(world, "fixture.report")
    return world


def test_explicit_grant_allows_invocation() -> None:
    world = _world()
    outcome = invoke(world, mint(world), "fixture.report")
    assert outcome.status == "completed"
    assert outcome.reason_code == "completed"
    assert len(world.runner.calls) == 1


def test_missing_grant_denies() -> None:
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(
        tools=[tool], rules=[allow_rule("fixture.report")], runner=ImmediateRunner()
    )
    outcome = invoke(world, mint(world), "fixture.report")
    assert outcome.status == "denied"
    assert world.runner.calls == []


def test_missing_policy_rule_denies() -> None:
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(tools=[tool], rules=[], runner=ImmediateRunner())
    grant(world, "fixture.report")
    outcome = invoke(world, mint(world), "fixture.report")
    assert outcome.reason_code == "denied"
    assert world.runner.calls == []


def test_unauthenticated_principal_cannot_invoke() -> None:
    world = _world()
    token = mint(
        world, principal_type="policy_administrator", scopes=("admin.manage",), agent_id=""
    )
    try:
        invoke(world, token, "fixture.report")
    except AuthorizationDenied as exc:
        assert exc.reason_code == "principal"
    else:
        raise AssertionError("expected denial")
    assert world.runner.calls == []


def test_policy_outage_denies() -> None:
    world = _world()
    token = mint(world)
    identity = world.verifier.verify(token)

    class Down:
        def evaluate(self, context):  # type: ignore[no-untyped-def]
            del context
            raise TimeoutError("policy timed out")

    world.service._guard = __import__("gateway.policy", fromlist=["PolicyGuard"]).PolicyGuard(
        Down(), world.clock
    )
    from gateway.service import InvokeCommand

    outcome = world.service.invoke(
        identity,
        InvokeCommand(
            tool_id="fixture.report",
            operation_id="run",
            arguments={},
            idempotency_key="idem-outage-1",
        ),
    )
    assert outcome.status == "denied"
    assert outcome.reason_code == "policy_unavailable"
    decision = world.service._guard.decide(
        __import__("gateway.policy", fromlist=["server_context"]).server_context(
            identity=identity,
            tool=world.registry.resolve("fixture.report"),
            operation=world.registry.resolve("fixture.report").operation("run"),
            arguments_digest="abc",
            limits=world.registry.resolve("fixture.report").limits,
            execution_id="exec_test",
            idempotency_key="idem-outage-1",
            approval_reference=None,
            grants=frozenset({"fixture.report"}),
            now=world.clock.now(),
        )
    )
    assert decision.effect is DecisionEffect.DENY
    assert world.runner.calls == []
