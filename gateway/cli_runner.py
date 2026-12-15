"""Policy-gated CLI execution orchestration for the MVP."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .audit import JsonlAuditLog
from .fs_guard import SandboxPathError, open_workspace
from .policy_guard import (
    PolicyDenied,
    PolicyGuard,
    validate_command,
)
from .sandbox_exec import SandboxLimits, SandboxResult, run_sandboxed
from .schemas import ExecutionRequest, ExecutionTicket, arguments_sha256


class ExecutionStartError(RuntimeError):
    """The registered executable could not be started."""


@dataclass(frozen=True)
class ExecutionOutcome:
    execution_id: str
    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    output_limited: bool
    duration_ms: int
    output_bytes: int


class CLIRunner:
    """Execute only registered commands within an already provisioned sandbox root."""

    def __init__(
        self,
        *,
        policy_guard: PolicyGuard,
        audit_log: JsonlAuditLog,
        sandbox_root: str | os.PathLike[str],
        timeout_seconds: float = 5.0,
        max_output_bytes: int = 64 * 1024,
        terminate_grace_seconds: float = 0.1,
    ) -> None:
        self.policy_guard = policy_guard
        self.audit_log = audit_log
        self.sandbox_root = Path(sandbox_root)
        self.limits = SandboxLimits(
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            terminate_grace_seconds=terminate_grace_seconds,
        )

    def execute(self, request: ExecutionRequest, ticket: ExecutionTicket) -> ExecutionOutcome:
        digest = arguments_sha256(request)
        try:
            executable, args = validate_command(request)
            workspace = open_workspace(self.sandbox_root, request.workspace)
        except (PolicyDenied, SandboxPathError) as exc:
            self.audit_log.write_denial(
                execution_id=str(request.execution_id),
                tenant_id=request.tenant_id,
                command=request.command,
                policy_version=request.policy_version,
                reason_code=str(exc) or "VALIDATION_REJECTED",
            )
            raise

        with workspace:
            try:
                self.policy_guard.verify_and_consume(request, ticket)
            except PolicyDenied as exc:
                self.audit_log.write_denial(
                    execution_id=str(request.execution_id),
                    tenant_id=request.tenant_id,
                    command=request.command,
                    policy_version=request.policy_version,
                    reason_code=str(exc) or "POLICY_DENIED",
                )
                raise
            # If this durable intent fails, run_sandboxed is never called. The single-use ticket is
            # deliberately burned; callers must request a new authorization after audit recovery.
            self.audit_log.write_intent(
                execution_id=str(request.execution_id),
                tenant_id=request.tenant_id,
                command=request.command,
                args_sha256=digest,
                policy_version=request.policy_version,
            )
            try:
                result: SandboxResult = run_sandboxed(
                    [executable, *args],
                    cwd=workspace.proc_cwd,
                    pass_fds=workspace.pass_fds,
                    limits=self.limits,
                )
            except OSError as exc:
                self.audit_log.write_result(
                    execution_id=str(request.execution_id),
                    tenant_id=request.tenant_id,
                    command=request.command,
                    args_sha256=digest,
                    policy_version=request.policy_version,
                    status="spawn_failed",
                    exit_code=None,
                    duration_ms=0,
                    output_bytes=0,
                )
                raise ExecutionStartError("registered command could not be started") from exc

            self.audit_log.write_result(
                execution_id=str(request.execution_id),
                tenant_id=request.tenant_id,
                command=request.command,
                args_sha256=digest,
                policy_version=request.policy_version,
                status=result.status,
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                output_bytes=result.output_bytes,
            )
            return ExecutionOutcome(
                execution_id=str(request.execution_id),
                status=result.status,
                exit_code=result.exit_code,
                stdout=result.stdout,
                stderr=result.stderr,
                timed_out=result.timed_out,
                output_limited=result.output_limited,
                duration_ms=result.duration_ms,
                output_bytes=result.output_bytes,
            )
