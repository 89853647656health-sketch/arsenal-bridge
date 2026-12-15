"""SR-010 and the audit record shape. Intent is durable before dispatch."""

import pytest
from tests.support import allow_rule, build_world, grant, invoke, mint, script_tool

from gateway.audit import (
    GENESIS,
    MemoryAuditStore,
    PostgresAuditStore,
    canonical_event,
)
from gateway.errors import AuditUnavailable
from gateway.runner import CliResult


class _LogRunner:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    def start(self, ticket: object, arguments: object) -> object:
        del arguments
        self.log.append("dispatch")

        class Handle:
            execution_id = ticket.execution_id  # type: ignore[attr-defined]
            tenant_id = ticket.tenant_id  # type: ignore[attr-defined]
            principal_id = ticket.subject_id  # type: ignore[attr-defined]

            def cancel(self) -> None:
                return None

            def wait(self) -> CliResult:
                return CliResult(0, b"CANARY-SECRET-VALUE", b"", False, False, False, 4)

        return Handle()


class _RecordingAudit(MemoryAuditStore):
    def __init__(self, log: list[str]) -> None:
        super().__init__()
        self.log = log

    def append(self, draft):  # type: ignore[no-untyped-def]
        self.log.append(draft.event_type)
        return super().append(draft)


class _DownAudit:
    def append(self, draft: object) -> object:
        del draft
        raise AuditUnavailable("unavailable")

    def verify(self) -> None:
        return None


def test_intent_is_written_before_dispatch_and_omits_canary() -> None:
    log: list[str] = []
    tool = script_tool(
        "fixture.report",
        "ok.py",
        fields=(
            __import__("gateway.catalog", fromlist=["FieldSpec"]).FieldSpec(
                "text",
                "string",
                pattern=r"^[A-Za-z-]{1,64}$",
            ),
        ),
    )
    world = build_world(
        tools=[tool],
        rules=[allow_rule("fixture.report")],
        runner=_LogRunner(log),
        audit=_RecordingAudit(log),
    )
    grant(world, "fixture.report")
    outcome = invoke(
        world,
        mint(world),
        "fixture.report",
        arguments={"text": "CANARY-SECRET-VALUE"},
        key="idem-audit-0001",
    )
    assert outcome.status == "completed"
    assert log.index("execution_intent") < log.index("dispatch")
    raw = b"".join(canonical_event(event) for event in world.audit.events())
    assert b"CANARY-SECRET-VALUE" not in raw
    world.audit.verify()


def test_audit_outage_blocks_dispatch() -> None:
    runner = _LogRunner([])
    tool = script_tool("fixture.report", "ok.py")
    world = build_world(
        tools=[tool],
        rules=[allow_rule("fixture.report")],
        runner=runner,
        audit=_DownAudit(),
    )
    grant(world, "fixture.report")
    with pytest.raises(AuditUnavailable):
        invoke(world, mint(world), "fixture.report", key="idem-audit-0002")
    assert runner.log == []


def test_memory_chain_detects_tampering() -> None:
    store = MemoryAuditStore()
    from datetime import UTC, datetime

    from gateway.audit import AuditDraft

    draft = AuditDraft(
        event_type="execution_intent",
        recorded_at=datetime(2026, 12, 15, tzinfo=UTC),
        tenant_id="tenant-a",
        execution_id="exec_1",
        principal_id="agent-1",
        agent_id="agent-1",
        session_id="session-1",
        tool_id="fixture.report",
        tool_version="1",
        operation_id="run",
        policy_version="test-1",
        approval_reference=None,
        outcome="pending",
        reason_code="execution_intent",
        rule_id=None,
        limits=(("wall_ms", 1000),),
        duration_ms=None,
        request_digest="req",
        arguments_digest="args",
    )
    store.append(draft)
    store.verify()
    tampered = store._events[0]
    store._events[0] = type(tampered)(
        body=dict(tampered.body, outcome="forged"),
        prev_hash=tampered.prev_hash,
        event_hash=tampered.event_hash,
    )
    with pytest.raises(AuditUnavailable):
        store.verify()
    assert store._events[0].prev_hash == GENESIS


class _Cursor:
    def __init__(self, row: object) -> None:
        self._row = row

    def fetchone(self) -> object:
        return self._row

    def fetchall(self) -> list[object]:
        return []


class _Connection:
    def __init__(self) -> None:
        self.statements: list[tuple[str, tuple[object, ...]]] = []
        self._last: str | None = None

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> _Cursor:
        self.statements.append((sql, params))
        if "ORDER BY recorded_at DESC" in sql:
            return _Cursor(None if self._last is None else (self._last,))
        if sql.startswith("INSERT"):
            self._last = str(params[-1])
        return _Cursor(None)

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None


def test_postgres_adapter_is_insert_only() -> None:
    from datetime import UTC, datetime

    from gateway.audit import AuditDraft

    connection = _Connection()
    store = PostgresAuditStore(connection)
    draft = AuditDraft(
        event_type="execution_intent",
        recorded_at=datetime(2026, 12, 15, tzinfo=UTC),
        tenant_id="tenant-a",
        execution_id="exec_1",
        principal_id="agent-1",
        agent_id="agent-1",
        session_id="session-1",
        tool_id="fixture.report",
        tool_version="1",
        operation_id="run",
        policy_version="test-1",
        approval_reference=None,
        outcome="pending",
        reason_code="execution_intent",
        rule_id=None,
        limits=(),
        duration_ms=None,
        request_digest="req",
        arguments_digest="args",
    )
    store.append(draft)
    verbs = [sql.strip().split()[0].upper() for sql, _params in connection.statements]
    assert "UPDATE" not in verbs
    assert "DELETE" not in verbs
    assert "INSERT" in verbs
    schema = (__import__("pathlib").Path("gateway/audit_schema.sql")).read_text(encoding="utf-8")
    assert "REVOKE UPDATE, DELETE, TRUNCATE" in schema
    assert "BEFORE UPDATE OR DELETE" in schema
