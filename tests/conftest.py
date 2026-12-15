from __future__ import annotations

import pytest

from gateway.audit import JsonlAuditLog
from gateway.cli_runner import CLIRunner
from gateway.policy_guard import PolicyGuard
from gateway.ticket_store import SQLiteTicketStore


@pytest.fixture
def ticket_store(tmp_path) -> SQLiteTicketStore:
    return SQLiteTicketStore(tmp_path / "state" / "tickets.sqlite3")


@pytest.fixture
def policy_guard(ticket_store) -> PolicyGuard:
    return PolicyGuard(
        b"test-only-signing-secret-32-bytes-minimum",
        policy_version="p1",
        ticket_store=ticket_store,
    )


@pytest.fixture
def sandbox_root(tmp_path):
    (tmp_path / "work").mkdir()
    return tmp_path


@pytest.fixture
def audit_log(tmp_path) -> JsonlAuditLog:
    return JsonlAuditLog(tmp_path / "audit" / "events.jsonl")


@pytest.fixture
def runner(policy_guard, sandbox_root, audit_log) -> CLIRunner:
    return CLIRunner(
        policy_guard=policy_guard,
        audit_log=audit_log,
        sandbox_root=sandbox_root,
        timeout_seconds=2.0,
        max_output_bytes=4096,
    )
