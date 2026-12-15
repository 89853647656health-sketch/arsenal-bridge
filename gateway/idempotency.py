"""Tenant-scoped idempotency. The same key cannot cover two digests."""

from __future__ import annotations

import re
import threading
import uuid
from dataclasses import dataclass
from typing import Literal

from gateway.errors import AuditUnavailable, IdempotencyConflict, InvalidRequest

_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
BeginKind = Literal["new", "replay", "conflict"]


@dataclass(frozen=True)
class InvocationOutcome:
    execution_id: str
    http_status: int
    reason_code: str
    status: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False
    approval_id: str | None = None
    pending_id: str | None = None
    policy_version: str | None = None
    duration_ms: int | None = None
    audit_completion: str = "not_required"


class _Slot:
    def __init__(self, digest_value: str, execution_id: str) -> None:
        self.digest = digest_value
        self.execution_id = execution_id
        self.state = "pending"
        self.outcome: InvocationOutcome | None = None
        self.ready = threading.Event()


@dataclass(frozen=True)
class BeginResult:
    kind: BeginKind
    slot: _Slot


class IdempotencyStore:
    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str], _Slot] = {}
        self._lock = threading.Lock()

    def begin(
        self, *, tenant_id: str, principal_id: str, key: str, digest_value: str
    ) -> BeginResult:
        validate_idempotency_key(key)
        scoped = (tenant_id, principal_id, key)
        with self._lock:
            current = self._items.get(scoped)
            if current is None or current.state == "aborted":
                slot = _Slot(digest_value, "exec_" + uuid.uuid4().hex)
                self._items[scoped] = slot
                return BeginResult("new", slot)
            if current.digest != digest_value:
                return BeginResult("conflict", current)
            return BeginResult("replay", current)

    def complete(self, slot: _Slot, outcome: InvocationOutcome) -> None:
        with self._lock:
            if slot.state != "pending":
                return
            slot.outcome = outcome
            slot.state = "completed"
            slot.ready.set()

    def abort(self, slot: _Slot) -> None:
        with self._lock:
            slot.state = "aborted"
            slot.ready.set()

    def wait(self, slot: _Slot, timeout: float = 30) -> InvocationOutcome:
        if not slot.ready.wait(timeout):
            raise AuditUnavailable("idempotency_timeout")
        if slot.state == "aborted" or slot.outcome is None:
            raise AuditUnavailable("unavailable")
        return slot.outcome


def validate_idempotency_key(key: str) -> None:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise InvalidRequest("invalid_idempotency_key")


def raise_if_conflict(result: BeginResult) -> None:
    if result.kind == "conflict":
        raise IdempotencyConflict("idempotency_conflict")
