"""Authorize, audit, then dispatch. Audit intent is written before a process starts."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from gateway.approvals import Approval, ApprovalStore
from gateway.audit import AuditDraft, AuditStore
from gateway.canonical import arguments_digest, digest
from gateway.catalog import ToolRegistry, ToolSpec
from gateway.clock import Clock
from gateway.errors import (
    AuditUnavailable,
    AuthorizationDenied,
    GatewayError,
    IdempotencyConflict,
    InvalidRequest,
)
from gateway.idempotency import IdempotencyStore, InvocationOutcome, validate_idempotency_key
from gateway.identity import VerifiedIdentity
from gateway.limits import ResourceLimits, resolve_limits
from gateway.policy import (
    DecisionEffect,
    DeclarativePolicyEvaluator,
    PolicyDocument,
    PolicyGuard,
    action_digest,
    server_context,
)
from gateway.runner import CliResult
from gateway.tickets import CLI_AUDIENCE, TicketRegistry

_INVOKERS = frozenset({"agent", "end_user"})
_POLICY_ADMINS = frozenset({"policy_administrator"})
_TOOL_ADMINS = frozenset({"policy_administrator", "platform_operator"})


@dataclass(frozen=True)
class InvokeCommand:
    tool_id: str
    operation_id: str
    arguments: Mapping[str, object]
    idempotency_key: str
    limits: Mapping[str, int] | None = None
    approval_id: str | None = None


class MemoryGrantStore:
    def __init__(self) -> None:
        self._grants: dict[tuple[str, str], frozenset[str]] = {}
        self._lock = threading.Lock()

    def set_grants(
        self, tenant_id: str, principal_id: str, grants: set[str] | frozenset[str]
    ) -> None:
        with self._lock:
            self._grants[(tenant_id, principal_id)] = frozenset(grants)

    def effective_grants(self, tenant_id: str, principal_id: str) -> frozenset[str]:
        with self._lock:
            return self._grants.get((tenant_id, principal_id), frozenset())


class ExecutionService:
    def __init__(
        self,
        *,
        clock: Clock,
        registry: ToolRegistry,
        grants: MemoryGrantStore,
        guard: PolicyGuard,
        policies: DeclarativePolicyEvaluator,
        tickets: TicketRegistry,
        approvals: ApprovalStore,
        audit: AuditStore,
        idempotency: IdempotencyStore,
        runner: object,
    ) -> None:
        self._clock = clock
        self._registry = registry
        self._grants = grants
        self._guard = guard
        self._policies = policies
        self._tickets = tickets
        self._approvals = approvals
        self._audit = audit
        self._idempotency = idempotency
        self._runner = runner
        self._active: dict[str, object] = {}
        self._lock = threading.Lock()

    def invoke(self, identity: VerifiedIdentity, command: InvokeCommand) -> InvocationOutcome:
        self._require_invoker(identity)
        validate_idempotency_key(command.idempotency_key)
        arg_digest = arguments_digest(dict(command.arguments))
        begun = self._idempotency.begin(
            tenant_id=identity.tenant_id,
            principal_id=identity.principal_id,
            key=command.idempotency_key,
            digest_value=_request_digest(command, arg_digest),
        )
        if begun.kind == "conflict":
            raise IdempotencyConflict("idempotency_conflict")
        if begun.kind == "replay":
            return self._idempotency.wait(begun.slot)
        try:
            outcome = self._execute_new(identity, command, arg_digest, begun.slot.execution_id)
        except AuditUnavailable:
            self._idempotency.abort(begun.slot)
            raise
        except GatewayError as exc:
            outcome = _failure(begun.slot.execution_id, exc)
            self._best_effort(
                self._draft(identity, command, outcome, event_type="execution_failed")
            )
            self._idempotency.complete(begun.slot, outcome)
            return outcome
        except Exception:
            self._idempotency.abort(begun.slot)
            raise
        self._idempotency.complete(begun.slot, outcome)
        return outcome

    def approve(self, identity: VerifiedIdentity, pending_id: str) -> Approval:
        approval = self._approvals.grant(pending_id, identity, self._clock.now())
        self._audit.append(
            self._admin_draft(
                identity,
                event_type="approval_granted",
                outcome="granted",
                reason_code="approval_granted",
                execution_id=approval.approval_id,
                tool_id=approval.tool_id,
                tool_version=approval.tool_version,
                operation_id=approval.operation_id,
                policy_version=approval.policy_version,
                request_digest=approval.action_digest,
            )
        )
        return approval

    def cancel(self, identity: VerifiedIdentity, execution_id: str) -> None:
        self._require_invoker(identity)
        with self._lock:
            handle = self._active.get(execution_id)
        if handle is None or not _same_owner(handle, identity):
            raise AuthorizationDenied("not_found")
        cancel = getattr(handle, "cancel", None)
        if cancel is None:
            raise AuthorizationDenied("not_found")
        cancel()

    def set_grants(
        self,
        identity: VerifiedIdentity,
        *,
        tenant_id: str,
        principal_id: str,
        grants: set[str],
    ) -> None:
        self._require_policy_admin(identity)
        self._grants.set_grants(tenant_id, principal_id, grants)
        self._audit.append(
            self._admin_draft(
                identity,
                event_type="grants_changed",
                outcome="changed",
                reason_code="grants_changed",
                execution_id="exec_" + uuid.uuid4().hex,
                tool_id="control.grants",
                tool_version="1",
                operation_id="set",
                policy_version=self._policies.version,
                request_digest=digest(
                    {"tenant_id": tenant_id, "principal_id": principal_id, "grants": sorted(grants)}
                ),
            )
        )

    def replace_policy(self, identity: VerifiedIdentity, document: object) -> None:
        self._require_policy_admin(identity)
        if not isinstance(document, PolicyDocument):
            raise InvalidRequest("invalid_policy")
        self._policies.replace(document)
        self._audit.append(
            self._admin_draft(
                identity,
                event_type="policy_replaced",
                outcome="replaced",
                reason_code="policy_replaced",
                execution_id="exec_" + uuid.uuid4().hex,
                tool_id="control.policy",
                tool_version="1",
                operation_id="replace",
                policy_version=document.version,
                request_digest=digest({"policy_version": document.version}),
            )
        )

    def register_tool(self, identity: VerifiedIdentity, tool: ToolSpec) -> None:
        self._require_tool_admin(identity)
        self._registry.register(tool)
        self._audit.append(
            self._admin_draft(
                identity,
                event_type="tool_registered",
                outcome="registered",
                reason_code="tool_registered",
                execution_id="exec_" + uuid.uuid4().hex,
                tool_id=tool.tool_id,
                tool_version=tool.version,
                operation_id="register",
                policy_version=self._policies.version,
                request_digest=digest({"tool_id": tool.tool_id, "tool_version": tool.version}),
            )
        )

    def _execute_new(
        self,
        identity: VerifiedIdentity,
        command: InvokeCommand,
        arg_digest: str,
        execution_id: str,
    ) -> InvocationOutcome:
        tool = self._registry.resolve(command.tool_id)
        operation = None if tool is None else tool.operation(command.operation_id)
        if tool is None or operation is None:
            return self._must_audit(
                identity,
                command,
                _status(execution_id, 403, "unregistered_tool", "denied"),
                "authorization_decision",
            )
        try:
            limits = resolve_limits(tool.limits, command.limits)
            operation.bind(dict(command.arguments))
        except GatewayError as exc:
            return self._must_audit(
                identity,
                command,
                _failure(execution_id, exc),
                "authorization_decision",
            )
        now = self._clock.now()
        context = server_context(
            identity=identity,
            tool=tool,
            operation=operation,
            arguments_digest=arg_digest,
            limits=limits,
            execution_id=execution_id,
            idempotency_key=command.idempotency_key,
            approval_reference=None,
            grants=self._grants.effective_grants(identity.tenant_id, identity.principal_id),
            now=now,
        )
        decision = self._guard.decide(context)
        digest_value = action_digest(context)
        if decision.effect is DecisionEffect.DENY:
            return self._must_audit(
                identity,
                command,
                _status(
                    execution_id,
                    403,
                    decision.reason_code,
                    "denied",
                    policy_version=decision.policy_version,
                ),
                "authorization_decision",
                policy_version=decision.policy_version,
                request_digest=digest_value,
                tool=tool,
            )
        approval = None
        if decision.effect is DecisionEffect.REQUIRE_APPROVAL:
            if command.approval_id is None:
                pending = self._approvals.create_pending(
                    action_digest=digest_value,
                    tenant_id=identity.tenant_id,
                    requester_id=identity.principal_id,
                    requester_session_id=identity.session_id,
                    tool_id=tool.tool_id,
                    tool_version=tool.version,
                    operation_id=operation.operation_id,
                    policy_version=decision.policy_version,
                    risk_class=tool.risk_class,
                    now=now,
                )
                return self._must_audit(
                    identity,
                    command,
                    _status(
                        execution_id,
                        403,
                        "approval_required",
                        "approval_required",
                        pending_id=pending.pending_id,
                        policy_version=decision.policy_version,
                    ),
                    "approval_required",
                    policy_version=decision.policy_version,
                    request_digest=digest_value,
                    tool=tool,
                )
            try:
                approval = self._approvals.validate(
                    command.approval_id,
                    action_digest=digest_value,
                    tenant_id=identity.tenant_id,
                    requester_id=identity.principal_id,
                    requester_session_id=identity.session_id,
                    tool_id=tool.tool_id,
                    tool_version=tool.version,
                    operation_id=operation.operation_id,
                    policy_version=decision.policy_version,
                    now=now,
                )
            except AuthorizationDenied as exc:
                return self._must_audit(
                    identity,
                    command,
                    _failure(execution_id, exc),
                    "authorization_decision",
                    policy_version=decision.policy_version,
                    request_digest=digest_value,
                    tool=tool,
                )
            confirmed = self._guard.decide(
                server_context(
                    identity=identity,
                    tool=tool,
                    operation=operation,
                    arguments_digest=arg_digest,
                    limits=limits,
                    execution_id=execution_id,
                    idempotency_key=command.idempotency_key,
                    approval_reference=approval.approval_id,
                    grants=context.effective_grants,
                    now=self._clock.now(),
                )
            )
            if (
                confirmed.effect is DecisionEffect.DENY
                or confirmed.policy_version != approval.policy_version
            ):
                return self._must_audit(
                    identity,
                    command,
                    _status(
                        execution_id,
                        403,
                        "denied",
                        "denied",
                        policy_version=confirmed.policy_version,
                    ),
                    "authorization_decision",
                    policy_version=confirmed.policy_version,
                    request_digest=digest_value,
                    tool=tool,
                )
            decision = confirmed
        intent = self._draft(
            identity,
            command,
            _status(
                execution_id,
                200,
                "execution_intent",
                "pending",
                policy_version=decision.policy_version,
            ),
            event_type="execution_intent",
            policy_version=decision.policy_version,
            request_digest=digest_value,
            tool=tool,
            approval_reference=None if approval is None else approval.approval_id,
            limits=limits,
        )
        self._audit.append(intent)
        if approval is not None:
            self._approvals.consume(
                approval.approval_id,
                action_digest=digest_value,
                tenant_id=identity.tenant_id,
                requester_id=identity.principal_id,
                requester_session_id=identity.session_id,
                tool_id=tool.tool_id,
                tool_version=tool.version,
                operation_id=operation.operation_id,
                policy_version=decision.policy_version,
                now=self._clock.now(),
            )
        ticket = self._tickets.issue(
            execution_id=execution_id,
            request_digest=digest_value,
            arguments_digest=arg_digest,
            tenant_id=identity.tenant_id,
            subject_id=identity.principal_id,
            audience=CLI_AUDIENCE,
            policy_version=decision.policy_version,
            tool_id=tool.tool_id,
            tool_version=tool.version,
            operation_id=operation.operation_id,
            limits=limits,
        )
        handle = self._runner.start(ticket, dict(command.arguments))  # type: ignore[attr-defined]
        with self._lock:
            self._active[execution_id] = handle
        try:
            result: CliResult = handle.wait()
        finally:
            with self._lock:
                self._active.pop(execution_id, None)
        status = (
            "cancelled" if result.cancelled else "timed_out" if result.timed_out else "completed"
        )
        outcome = InvocationOutcome(
            execution_id=execution_id,
            http_status=200,
            reason_code=status,
            status=status,
            stdout=result.stdout.decode("utf-8", "replace"),
            stderr=result.stderr.decode("utf-8", "replace"),
            exit_code=result.exit_code,
            truncated=result.truncated,
            timed_out=result.timed_out,
            cancelled=result.cancelled,
            approval_id=None if approval is None else approval.approval_id,
            policy_version=decision.policy_version,
            duration_ms=result.duration_ms,
            audit_completion="recorded",
        )
        recorded = self._best_effort(
            self._draft(
                identity,
                command,
                outcome,
                event_type="execution_completed",
                policy_version=decision.policy_version,
                request_digest=digest_value,
                tool=tool,
                approval_reference=None if approval is None else approval.approval_id,
                limits=limits,
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                truncated=result.truncated,
                timed_out=result.timed_out,
                cancelled=result.cancelled,
            )
        )
        if not recorded:
            return InvocationOutcome(
                execution_id=outcome.execution_id,
                http_status=outcome.http_status,
                reason_code=outcome.reason_code,
                status=outcome.status,
                stdout=outcome.stdout,
                stderr=outcome.stderr,
                exit_code=outcome.exit_code,
                truncated=outcome.truncated,
                timed_out=outcome.timed_out,
                cancelled=outcome.cancelled,
                approval_id=outcome.approval_id,
                policy_version=outcome.policy_version,
                duration_ms=outcome.duration_ms,
                audit_completion="failed",
            )
        return outcome

    def _must_audit(
        self,
        identity: VerifiedIdentity,
        command: InvokeCommand,
        outcome: InvocationOutcome,
        event_type: str,
        *,
        policy_version: str = "none",
        request_digest: str = "",
        tool: ToolSpec | None = None,
    ) -> InvocationOutcome:
        digest_value = request_digest or digest(
            {
                "tool_id": command.tool_id,
                "operation_id": command.operation_id,
                "execution_id": outcome.execution_id,
            }
        )
        self._audit.append(
            self._draft(
                identity,
                command,
                outcome,
                event_type=event_type,
                policy_version=policy_version,
                request_digest=digest_value,
                tool=tool,
            )
        )
        return outcome

    def _best_effort(self, draft: AuditDraft) -> bool:
        try:
            self._audit.append(draft)
        except AuditUnavailable:
            return False
        return True

    def _draft(
        self,
        identity: VerifiedIdentity,
        command: InvokeCommand,
        outcome: InvocationOutcome,
        *,
        event_type: str,
        policy_version: str = "none",
        request_digest: str = "",
        tool: ToolSpec | None = None,
        approval_reference: str | None = None,
        limits: ResourceLimits | None = None,
        duration_ms: int | None = None,
        exit_code: int | None = None,
        truncated: bool = False,
        timed_out: bool = False,
        cancelled: bool = False,
    ) -> AuditDraft:
        return AuditDraft(
            event_type=event_type,
            recorded_at=self._clock.now(),
            tenant_id=identity.tenant_id,
            execution_id=outcome.execution_id,
            principal_id=identity.principal_id,
            agent_id=identity.agent_id,
            session_id=identity.session_id,
            tool_id=tool.tool_id if tool else command.tool_id,
            tool_version=tool.version if tool else "-",
            operation_id=command.operation_id,
            policy_version=outcome.policy_version or policy_version,
            approval_reference=approval_reference,
            outcome=outcome.status,
            reason_code=outcome.reason_code,
            rule_id=None,
            limits=() if limits is None else tuple(sorted(limits.as_dict().items())),
            duration_ms=duration_ms if duration_ms is not None else outcome.duration_ms,
            request_digest=request_digest,
            arguments_digest=arguments_digest(dict(command.arguments)),
            exit_code=exit_code if exit_code is not None else outcome.exit_code,
            truncated=truncated or outcome.truncated,
            timed_out=timed_out or outcome.timed_out,
            cancelled=cancelled or outcome.cancelled,
        )

    def _admin_draft(
        self,
        identity: VerifiedIdentity,
        *,
        event_type: str,
        outcome: str,
        reason_code: str,
        execution_id: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        policy_version: str,
        request_digest: str,
    ) -> AuditDraft:
        return AuditDraft(
            event_type=event_type,
            recorded_at=self._clock.now(),
            tenant_id=identity.tenant_id,
            execution_id=execution_id,
            principal_id=identity.principal_id,
            agent_id=identity.agent_id,
            session_id=identity.session_id,
            tool_id=tool_id,
            tool_version=tool_version,
            operation_id=operation_id,
            policy_version=policy_version,
            approval_reference=None,
            outcome=outcome,
            reason_code=reason_code,
            rule_id=None,
            limits=(),
            duration_ms=None,
            request_digest=request_digest,
            arguments_digest=digest({}),
        )

    def _require_invoker(self, identity: VerifiedIdentity) -> None:
        if identity.principal_type not in _INVOKERS or "tools.invoke" not in identity.scopes:
            raise AuthorizationDenied("principal")

    def _require_policy_admin(self, identity: VerifiedIdentity) -> None:
        if identity.principal_type not in _POLICY_ADMINS or "admin.manage" not in identity.scopes:
            raise AuthorizationDenied("admin")

    def _require_tool_admin(self, identity: VerifiedIdentity) -> None:
        if identity.principal_type not in _TOOL_ADMINS or "admin.manage" not in identity.scopes:
            raise AuthorizationDenied("admin")


def _request_digest(command: InvokeCommand, arg_digest: str) -> str:
    limits = command.limits or {}
    return digest(
        {
            "tool_id": command.tool_id,
            "operation_id": command.operation_id,
            "arguments_digest": arg_digest,
            "approval_id": command.approval_id or "",
            "limits": {key: limits[key] for key in sorted(limits)},
        }
    )


def _status(
    execution_id: str,
    http_status: int,
    reason_code: str,
    status: str,
    *,
    pending_id: str | None = None,
    policy_version: str | None = None,
) -> InvocationOutcome:
    return InvocationOutcome(
        execution_id=execution_id,
        http_status=http_status,
        reason_code=reason_code,
        status=status,
        pending_id=pending_id,
        policy_version=policy_version,
    )


def _failure(execution_id: str, exc: GatewayError) -> InvocationOutcome:
    return InvocationOutcome(
        execution_id=execution_id,
        http_status=exc.http_status,
        reason_code=exc.reason_code,
        status="denied",
    )


def _same_owner(handle: object, identity: VerifiedIdentity) -> bool:
    return (
        getattr(handle, "tenant_id", None) == identity.tenant_id
        and getattr(handle, "principal_id", None) == identity.principal_id
    )
