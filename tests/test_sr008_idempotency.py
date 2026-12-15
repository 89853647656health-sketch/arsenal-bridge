"""SR-008: tenant-scoped idempotency keys reject a changed request digest."""

import threading

from tests.support import allow_rule, build_world, grant, invoke, mint, script_tool

from gateway.errors import IdempotencyConflict
from gateway.runner import CliResult


class _Gate:
    def __init__(self) -> None:
        self.calls = 0
        self.started = threading.Event()
        self.release = threading.Event()

    def start(self, ticket: object, arguments: object) -> object:
        del arguments
        self.calls += 1
        self.started.set()

        class Handle:
            execution_id = ticket.execution_id  # type: ignore[attr-defined]
            tenant_id = ticket.tenant_id  # type: ignore[attr-defined]
            principal_id = ticket.subject_id  # type: ignore[attr-defined]

            def cancel(self) -> None:
                return None

            def wait(self) -> CliResult:
                return CliResult(0, b"ok", b"", False, False, False, 1)

        self.release.wait(timeout=5)
        return Handle()


def test_same_key_and_digest_runs_once() -> None:
    tool = script_tool("fixture.report", "ok.py")
    gate = _Gate()
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")], runner=gate)
    grant(world, "fixture.report")
    results: list[object] = []

    def call() -> None:
        results.append(invoke(world, mint(world), "fixture.report", key="idem-same-0001"))

    first = threading.Thread(target=call)
    first.start()
    assert gate.started.wait(timeout=5)
    second = threading.Thread(target=call)
    second.start()
    gate.release.set()
    first.join(timeout=5)
    second.join(timeout=5)
    assert gate.calls == 1
    assert results[0].execution_id == results[1].execution_id  # type: ignore[attr-defined]
    assert results[0].status == "completed"  # type: ignore[attr-defined]


def test_same_key_with_different_digest_conflicts() -> None:
    from gateway.catalog import FieldSpec

    tool = script_tool(
        "fixture.report",
        "ok.py",
        fields=(FieldSpec("text", "string", pattern=r"^[A-Za-z]{1,16}$", required=False),),
    )
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report")
    first = invoke(world, mint(world), "fixture.report", key="idem-conflict1")
    assert first.status == "completed"
    try:
        invoke(
            world,
            mint(world),
            "fixture.report",
            arguments={"text": "other"},
            key="idem-conflict1",
        )
    except IdempotencyConflict as exc:
        assert exc.reason_code == "idempotency_conflict"
    else:
        raise AssertionError("expected conflict")


def test_idempotency_is_tenant_scoped() -> None:
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(tools=[tool], rules=[allow_rule("fixture.report")])
    grant(world, "fixture.report", principal_id="agent-1", tenant_id="tenant-a")
    grant(world, "fixture.report", principal_id="agent-2", tenant_id="tenant-b")
    one = invoke(
        world,
        mint(world, principal_id="agent-1", tenant_id="tenant-a"),
        "fixture.report",
        key="shared-key1",
    )
    two = invoke(
        world,
        mint(world, principal_id="agent-2", tenant_id="tenant-b", agent_id="agent-2"),
        "fixture.report",
        key="shared-key1",
    )
    assert one.status == two.status == "completed"
    assert one.execution_id != two.execution_id
