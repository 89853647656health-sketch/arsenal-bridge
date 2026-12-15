"""Append-only audit records. The in-memory store is the test double.

PostgreSQL is supported behind the same interface and is not required for tests.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from gateway.canonical import canonical_bytes, digest
from gateway.errors import AuditUnavailable

GENESIS = "0" * 64
_SCHEMA_PATH = Path(__file__).with_name("audit_schema.sql")
_INSERT = (
    "INSERT INTO audit_events "
    "(event_id, event_type, recorded_at, tenant_id, execution_id, payload, prev_hash, event_hash) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
)
_SELECT_LAST = (
    "SELECT event_hash FROM audit_events ORDER BY recorded_at DESC, event_id DESC LIMIT 1"
)
_SELECT_ALL = (
    "SELECT event_id, event_type, recorded_at, tenant_id, execution_id, payload, "
    "prev_hash, event_hash FROM audit_events ORDER BY recorded_at ASC, event_id ASC"
)


@dataclass(frozen=True)
class AuditDraft:
    event_type: str
    recorded_at: datetime
    tenant_id: str
    execution_id: str
    principal_id: str
    agent_id: str
    session_id: str
    tool_id: str
    tool_version: str
    operation_id: str
    policy_version: str
    approval_reference: str | None
    outcome: str
    reason_code: str
    rule_id: str | None
    limits: tuple[tuple[str, int], ...]
    duration_ms: int | None
    request_digest: str
    arguments_digest: str
    exit_code: int | None = None
    truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False

    def body(self, event_id: str) -> dict[str, Any]:
        return {
            "event_id": event_id,
            "event_type": self.event_type,
            "recorded_at": self.recorded_at.isoformat(),
            "tenant_id": self.tenant_id,
            "execution_id": self.execution_id,
            "principal_id": self.principal_id,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_id": self.tool_id,
            "tool_version": self.tool_version,
            "operation_id": self.operation_id,
            "policy_version": self.policy_version,
            "approval_reference": self.approval_reference,
            "outcome": self.outcome,
            "reason_code": self.reason_code,
            "rule_id": self.rule_id,
            "limits": dict(self.limits),
            "duration_ms": self.duration_ms,
            "request_digest": self.request_digest,
            "arguments_digest": self.arguments_digest,
            "exit_code": self.exit_code,
            "truncated": self.truncated,
            "timed_out": self.timed_out,
            "cancelled": self.cancelled,
        }


@dataclass(frozen=True)
class AuditEvent:
    body: dict[str, Any]
    prev_hash: str
    event_hash: str

    @property
    def event_type(self) -> str:
        return str(self.body["event_type"])

    @property
    def execution_id(self) -> str:
        return str(self.body["execution_id"])


class AuditStore(Protocol):
    def append(self, draft: AuditDraft) -> AuditEvent:
        """Durably append one event. Failure must prevent dispatch."""

    def verify(self) -> None:
        """Recompute the hash chain. Raise if it does not match."""


class MemoryAuditStore:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def append(self, draft: AuditDraft) -> AuditEvent:
        with self._lock:
            prev = self._events[-1].event_hash if self._events else GENESIS
            event = seal(draft, prev)
            self._events.append(event)
            return event

    def verify(self) -> None:
        with self._lock:
            verify_chain(tuple(self._events))

    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)


class _Cursor(Protocol):
    def fetchone(self) -> tuple[Any, ...] | None: ...

    def fetchall(self) -> Sequence[tuple[Any, ...]]: ...


class SqlConnection(Protocol):
    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _Cursor: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...


class PostgresAuditStore:
    """Insert-only client. Update and delete are not methods of this store."""

    def __init__(self, connection: SqlConnection) -> None:
        self._connection = connection

    def append(self, draft: AuditDraft) -> AuditEvent:
        try:
            self._connection.execute("SELECT pg_advisory_xact_lock(%s)", (1095918914,))
            cursor = self._connection.execute(_SELECT_LAST)
            row = cursor.fetchone()
            prev = str(row[0]) if row else GENESIS
            event = seal(draft, prev)
            payload = dict(event.body)
            self._connection.execute(
                _INSERT,
                (
                    payload["event_id"],
                    payload["event_type"],
                    payload["recorded_at"],
                    payload["tenant_id"],
                    payload["execution_id"],
                    payload,
                    event.prev_hash,
                    event.event_hash,
                ),
            )
            self._connection.commit()
        except Exception as exc:
            self._rollback()
            raise AuditUnavailable("unavailable") from exc
        return event

    def verify(self) -> None:
        try:
            cursor = self._connection.execute(_SELECT_ALL)
            rows = cursor.fetchall()
        except Exception as exc:
            raise AuditUnavailable("unavailable") from exc
        events = [
            AuditEvent(body=_payload(row), prev_hash=str(row[6]), event_hash=str(row[7]))
            for row in rows
        ]
        verify_chain(events)

    def apply_schema(self) -> None:
        script = _SCHEMA_PATH.read_text(encoding="utf-8")
        try:
            self._connection.execute(script)
            self._connection.commit()
        except Exception as exc:
            self._rollback()
            raise AuditUnavailable("unavailable") from exc

    def _rollback(self) -> None:
        try:
            self._connection.rollback()
        except Exception:
            return


def seal(draft: AuditDraft, prev_hash: str) -> AuditEvent:
    body = draft.body("aud_" + uuid.uuid4().hex)
    material = dict(body)
    material["prev_hash"] = prev_hash
    return AuditEvent(body=body, prev_hash=prev_hash, event_hash=digest(material))


def verify_chain(events: Sequence[AuditEvent]) -> None:
    prev = GENESIS
    for event in events:
        if event.prev_hash != prev:
            raise AuditUnavailable("audit_integrity")
        material = dict(event.body)
        material["prev_hash"] = event.prev_hash
        if event.event_hash != digest(material):
            raise AuditUnavailable("audit_integrity")
        prev = event.event_hash


def canonical_event(event: AuditEvent) -> bytes:
    return canonical_bytes(
        {"body": event.body, "prev_hash": event.prev_hash, "event_hash": event.event_hash}
    )


def connect_postgres(
    dsn: str,
    *,
    opener: Callable[[str], SqlConnection] | None = None,
) -> PostgresAuditStore:
    if opener is None:
        opener = _default_opener
    try:
        connection = opener(dsn)
    except Exception as exc:
        raise AuditUnavailable("unavailable") from exc
    return PostgresAuditStore(connection)


def _default_opener(dsn: str) -> SqlConnection:
    try:
        import psycopg
    except ImportError as exc:
        raise AuditUnavailable("unavailable") from exc
    return psycopg.connect(dsn)


def _payload(row: tuple[Any, ...]) -> dict[str, Any]:
    payload = row[5]
    if isinstance(payload, dict):
        return payload
    raise AuditUnavailable("audit_integrity")
