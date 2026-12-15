from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from gateway.policy_guard import PolicyDecision, PolicyDenied, PolicyGuard, validate_command
from gateway.schemas import ExecutionRequest
from gateway.ticket_store import SQLiteTicketStore


def request(**overrides) -> ExecutionRequest:
    values = {
        "execution_id": uuid4(),
        "tenant_id": "tenant-1",
        "command": "echo",
        "args": ["safe text"],
        "workspace": ".",
        "policy_version": "p1",
    }
    values.update(overrides)
    return ExecutionRequest(**values)


def test_allowed_alias_maps_to_server_owned_executable(policy_guard):
    req = request()
    executable, args = validate_command(req)
    assert executable in ("/usr/bin/echo", "/bin/echo")
    assert args == ["safe text"]
    assert policy_guard.evaluate(req) is PolicyDecision.ALLOW


@pytest.mark.parametrize(
    "command,args",
    [
        ("python3", ["-c", "print('bad')"]),
        ("bash", ["-c", "echo bad"]),
        ("sh", ["-c", "id"]),
        ("echo", ["hello;touch /tmp/pwned"]),
        ("echo", ["$(id)"]),
        ("echo", ["hello|world"]),
        ("echo", ["-n"]),
        ("sleep", ["-1"]),
        ("seq", ["1", "999999999"]),
    ],
)
def test_command_and_argument_injection_are_denied(policy_guard, command, args):
    req = request(command=command, args=args)
    assert policy_guard.evaluate(req) is PolicyDecision.DENY
    with pytest.raises(PolicyDenied):
        validate_command(req)


def test_unknown_fields_and_direct_paths_fail_schema_validation():
    with pytest.raises(ValidationError):
        request(extra="not allowed")
    with pytest.raises(ValidationError):
        request(command="/bin/echo")


def test_policy_version_mismatch_is_default_deny(policy_guard):
    assert policy_guard.evaluate(request(policy_version="stale")) is PolicyDecision.DENY


def test_ticket_is_bound_and_single_use(policy_guard):
    req = request()
    ticket = policy_guard.issue_ticket(req)
    policy_guard.verify_and_consume(req, ticket)
    with pytest.raises(PolicyDenied, match="TICKET_ALREADY_USED"):
        policy_guard.verify_and_consume(req, ticket)


def test_ticket_rejects_argument_tenant_execution_and_policy_mismatch(policy_guard):
    req = request()
    ticket = policy_guard.issue_ticket(req)
    changed = request(execution_id=req.execution_id, args=["different"])
    with pytest.raises(PolicyDenied, match="TICKET_BINDING_MISMATCH"):
        policy_guard.verify_and_consume(changed, ticket)
    other_tenant = request(execution_id=req.execution_id, tenant_id="tenant-2")
    with pytest.raises(PolicyDenied, match="TICKET_BINDING_MISMATCH"):
        policy_guard.verify_and_consume(other_tenant, ticket)
    other_execution = request(execution_id=uuid4())
    with pytest.raises(PolicyDenied, match="TICKET_BINDING_MISMATCH"):
        policy_guard.verify_and_consume(other_execution, ticket)
    tampered = ticket.model_copy(update={"signature": "f" * 64})
    with pytest.raises(PolicyDenied, match="TICKET_SIGNATURE_INVALID"):
        policy_guard.verify_and_consume(req, tampered)
    stale_policy = request(execution_id=req.execution_id, policy_version="p2")
    with pytest.raises(PolicyDenied, match="POLICY_DENIED"):
        policy_guard.verify_and_consume(stale_policy, ticket)


def test_expired_ticket_is_denied(tmp_path):
    now = datetime.now(UTC)
    clock_value = [now]
    guard = PolicyGuard(
        b"test-only-signing-secret-32-bytes-minimum",
        policy_version="p1",
        ticket_store=SQLiteTicketStore(tmp_path / "tickets.sqlite3"),
        clock=lambda: clock_value[0],
    )
    req = request()
    ticket = guard.issue_ticket(req, ttl_seconds=1)
    clock_value[0] += timedelta(seconds=2)
    with pytest.raises(PolicyDenied, match="TICKET_EXPIRED"):
        guard.verify_and_consume(req, ticket)


def test_invalid_signing_key_fails_closed_at_construction(tmp_path):
    with pytest.raises(ValueError):
        PolicyGuard(
            b"short",
            policy_version="p1",
            ticket_store=SQLiteTicketStore(tmp_path / "tickets.sqlite3"),
        )
