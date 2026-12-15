from __future__ import annotations

import json
from uuid import uuid4

import pytest

from gateway.audit import AuditWriteError, JsonlAuditLog
from gateway.cli_runner import CLIRunner
from gateway.policy_guard import PolicyDenied
from gateway.schemas import ExecutionRequest


def make_request(**overrides):
    values = {
        "execution_id": uuid4(),
        "tenant_id": "tenant-1",
        "command": "echo",
        "args": ["hello"],
        "workspace": ".",
        "policy_version": "p1",
    }
    values.update(overrides)
    return ExecutionRequest(**values)


def test_intent_is_written_before_process_and_result_after(
    policy_guard, sandbox_root, audit_log, monkeypatch
):
    import gateway.cli_runner as cli_runner

    events = []
    original_intent = audit_log.write_intent
    original_result = audit_log.write_result

    def intent(**kwargs):
        events.append("intent")
        original_intent(**kwargs)

    def result(**kwargs):
        events.append("result")
        original_result(**kwargs)

    def fake_process(*args, **kwargs):
        events.append("process")
        from gateway.sandbox_exec import SandboxResult

        return SandboxResult("hello\n", "", 0, False, False, 1, 6)

    monkeypatch.setattr(audit_log, "write_intent", intent)
    monkeypatch.setattr(audit_log, "write_result", result)
    monkeypatch.setattr(cli_runner, "run_sandboxed", fake_process)
    req = make_request()
    ticket = policy_guard.issue_ticket(req)
    runner = CLIRunner(
        policy_guard=policy_guard,
        audit_log=audit_log,
        sandbox_root=sandbox_root,
    )
    outcome = runner.execute(req, ticket)
    assert outcome.status == "completed"
    assert events == ["intent", "process", "result"]


def test_audit_intent_failure_prevents_process(policy_guard, sandbox_root, monkeypatch):
    import gateway.cli_runner as cli_runner

    class FailingAudit(JsonlAuditLog):
        def write_intent(self, **kwargs):
            raise AuditWriteError("simulated disk failure")

    def must_not_run(*args, **kwargs):
        pytest.fail("process must not start if audit intent fails")

    monkeypatch.setattr(cli_runner, "run_sandboxed", must_not_run)
    req = make_request()
    ticket = policy_guard.issue_ticket(req)
    runner = CLIRunner(
        policy_guard=policy_guard,
        audit_log=FailingAudit(sandbox_root / "audit-fail" / "events.jsonl"),
        sandbox_root=sandbox_root,
    )
    with pytest.raises(AuditWriteError):
        runner.execute(req, ticket)


def test_jsonl_audit_is_ordered_and_does_not_store_arguments(policy_guard, sandbox_root, audit_log):
    req = make_request(args=["sensitive-looking-text"])
    ticket = policy_guard.issue_ticket(req)
    runner = CLIRunner(
        policy_guard=policy_guard,
        audit_log=audit_log,
        sandbox_root=sandbox_root,
    )
    runner.execute(req, ticket)
    lines = audit_log.path.read_text().splitlines()
    records = [json.loads(line) for line in lines]
    assert [item["event"] for item in records] == ["audit_intent", "audit_result"]
    assert "sensitive-looking-text" not in audit_log.path.read_text()
    assert records[0]["execution_id"] == str(req.execution_id)


def test_ticket_replay_never_starts_second_process(
    policy_guard, sandbox_root, audit_log, monkeypatch
):
    import gateway.cli_runner as cli_runner

    calls = []

    def fake_process(*args, **kwargs):
        calls.append(True)
        from gateway.sandbox_exec import SandboxResult

        return SandboxResult("ok", "", 0, False, False, 1, 2)

    monkeypatch.setattr(cli_runner, "run_sandboxed", fake_process)
    req = make_request()
    ticket = policy_guard.issue_ticket(req)
    runner = CLIRunner(
        policy_guard=policy_guard,
        audit_log=audit_log,
        sandbox_root=sandbox_root,
    )
    runner.execute(req, ticket)
    with pytest.raises(PolicyDenied, match="TICKET_ALREADY_USED"):
        runner.execute(req, ticket)
    assert calls == [True]


def test_policy_denial_does_not_start_process(policy_guard, sandbox_root, audit_log):
    req = make_request(command="python3", args=["-c", "print(1)"])
    ticket = policy_guard.issue_ticket(make_request())
    runner = CLIRunner(
        policy_guard=policy_guard,
        audit_log=audit_log,
        sandbox_root=sandbox_root,
    )
    with pytest.raises(PolicyDenied):
        runner.execute(req, ticket)
    records = [json.loads(line) for line in audit_log.path.read_text().splitlines()]
    assert records[0]["event"] == "audit_denial"
