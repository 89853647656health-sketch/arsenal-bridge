"""Shared builders for security-requirement tests."""

from __future__ import annotations

import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from pydantic import SecretStr

from gateway.approvals import ApprovalStore
from gateway.audit import MemoryAuditStore
from gateway.catalog import (
    FieldSpec,
    OperationSpec,
    PinnedDirectory,
    TemplatePart,
    ToolRegistry,
    ToolSpec,
    pin_directory,
    pin_executable,
)
from gateway.clock import FakeClock
from gateway.config import Settings, validate_settings
from gateway.idempotency import IdempotencyStore
from gateway.identity import (
    MemorySessionStore,
    ReplayStore,
    TokenVerifier,
    VerifiedIdentity,
    active_session,
    issue_token,
)
from gateway.limits import DEFAULT_LIMITS, ResourceLimits
from gateway.policy import DeclarativePolicyEvaluator, PolicyDocument, PolicyGuard
from gateway.runner import CliResult, StreamingCliRunner
from gateway.service import ExecutionService, InvokeCommand, MemoryGrantStore
from gateway.tickets import TicketRegistry

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "local-test-signing-key-0123456789abcdef"
ISSUER = "arsenal-test"
AUDIENCE = "arsenal-gateway"


def settings(**overrides: object) -> Settings:
    data: dict[str, object] = {
        "arsenal_env": "test",
        "bind_host": "127.0.0.1",
        "bind_port": 8080,
        "signing_key": SecretStr(KEY),
        "token_issuer": ISSUER,
        "token_audience": AUDIENCE,
        "audit_backend": "memory",
        "isolation_runtime": "local-subprocess",
    }
    data.update(overrides)
    built = Settings.model_validate(data)
    validate_settings(built)
    return built


def script_tool(
    tool_id: str,
    script: str,
    *,
    risk_class: str = "A",
    operation_id: str = "run",
    limits: ResourceLimits | None = None,
    fields: tuple[FieldSpec, ...] = (),
    extra_template: tuple[TemplatePart, ...] = (),
    forbidden: tuple[frozenset[str], ...] = (),
    input_root: PinnedDirectory | None = None,
    version: str = "1",
) -> ToolSpec:
    path = FIXTURES / script
    template = (
        TemplatePart("literal", "-I"),
        TemplatePart("literal", str(path)),
        *extra_template,
    )
    return ToolSpec(
        tool_id=tool_id,
        version=version,
        risk_class=risk_class,
        executable=pin_executable(sys.executable),
        operations=(
            OperationSpec(
                operation_id=operation_id,
                fields=fields,
                template=template,
                forbidden_combinations=forbidden,
            ),
        ),
        limits=limits or DEFAULT_LIMITS,
        resource_scope="workspace",
        input_root=input_root,
    )


def allow_rule(
    tool_id: str,
    operation_id: str = "run",
    *,
    risk: list[str] | None = None,
    grant: str | None = None,
    principals: list[str] | None = None,
) -> dict[str, object]:
    return {
        "id": f"allow-{tool_id}-{operation_id}",
        "effect": "allow",
        "tool_id": tool_id,
        "operation_id": operation_id,
        "risk_classes": risk or ["A", "B", "C", "D"],
        "required_scopes": ["tools.invoke"],
        "required_grants": [grant or tool_id],
        "principal_types": principals or ["agent", "end_user"],
    }


@dataclass
class World:
    clock: FakeClock
    sessions: MemorySessionStore
    verifier: TokenVerifier
    registry: ToolRegistry
    grants: MemoryGrantStore
    policies: DeclarativePolicyEvaluator
    guard: PolicyGuard
    tickets: TicketRegistry
    approvals: ApprovalStore
    audit: MemoryAuditStore
    idempotency: IdempotencyStore
    runner: object
    service: ExecutionService
    settings: Settings


def build_world(
    *,
    tools: list[ToolSpec],
    rules: list[dict[str, object]],
    runner: object | None = None,
    audit: object | None = None,
    clock: FakeClock | None = None,
) -> World:
    clock = clock or FakeClock()
    sessions = MemorySessionStore()
    verifier = TokenVerifier(
        key=KEY,
        issuer=ISSUER,
        audience=AUDIENCE,
        sessions=sessions,
        replay=ReplayStore(clock),
        clock=clock,
    )
    registry = ToolRegistry()
    for tool in tools:
        registry.register(tool)
    grants = MemoryGrantStore()
    policies = DeclarativePolicyEvaluator(
        PolicyDocument.from_dict({"version": "test-1", "default_effect": "deny", "rules": rules})
    )
    guard = PolicyGuard(policies, clock)
    tickets = TicketRegistry(KEY, clock)
    approvals = ApprovalStore()
    store = audit or MemoryAuditStore()
    idempotency = IdempotencyStore()
    active_runner = runner or StreamingCliRunner(registry=registry, tickets=tickets, clock=clock)
    service = ExecutionService(
        clock=clock,
        registry=registry,
        grants=grants,
        guard=guard,
        policies=policies,
        tickets=tickets,
        approvals=approvals,
        audit=store,  # type: ignore[arg-type]
        idempotency=idempotency,
        runner=active_runner,
    )
    return World(
        clock=clock,
        sessions=sessions,
        verifier=verifier,
        registry=registry,
        grants=grants,
        policies=policies,
        guard=guard,
        tickets=tickets,
        approvals=approvals,
        audit=store if isinstance(store, MemoryAuditStore) else MemoryAuditStore(),
        idempotency=idempotency,
        runner=active_runner,
        service=service,
        settings=settings(),
    )


def mint(
    world: World,
    *,
    principal_id: str = "agent-1",
    principal_type: str = "agent",
    tenant_id: str = "tenant-a",
    agent_id: str | None = None,
    scopes: tuple[str, ...] = ("tools.invoke",),
    session_status: str = "active",
    ttl_seconds: int = 300,
    session_id: str | None = None,
    session_tenant: str | None = None,
    session_principal: str | None = None,
) -> str:
    if agent_id is None:
        agent_id = principal_id if principal_type == "agent" else ""
    now = world.clock.now()
    if session_id is None:
        session_id = "sess" + uuid.uuid4().hex[:12]
    if world.sessions.get(session_id) is None:
        session = active_session(
            session_id=session_id,
            tenant_id=session_tenant or tenant_id,
            principal_id=session_principal or principal_id,
            now=now,
            ttl_seconds=900,
        )
        if session_status != "active":
            from gateway.identity import Session

            session = Session(
                session_id=session.session_id,
                tenant_id=session.tenant_id,
                principal_id=session.principal_id,
                status=session_status,
                expires_at=session.expires_at,
            )
        world.sessions.put(session)
    return issue_token(
        key=KEY,
        issuer=ISSUER,
        audience=AUDIENCE,
        principal_id=principal_id,
        principal_type=principal_type,
        tenant_id=tenant_id,
        agent_id=agent_id,
        session_id=session_id,
        scopes=list(scopes),
        now=now,
        ttl_seconds=ttl_seconds,
    )


def identity_from(world: World, token: str) -> VerifiedIdentity:
    return world.verifier.verify(token)


def invoke(
    world: World,
    token: str,
    tool_id: str,
    *,
    operation_id: str = "run",
    arguments: dict[str, object] | None = None,
    key: str | None = None,
    limits: dict[str, int] | None = None,
    approval_id: str | None = None,
) -> object:
    return world.service.invoke(
        identity_from(world, token),
        InvokeCommand(
            tool_id=tool_id,
            operation_id=operation_id,
            arguments=arguments or {},
            idempotency_key=key or "idem-" + uuid.uuid4().hex[:12],
            limits=limits,
            approval_id=approval_id,
        ),
    )


def grant(
    world: World, tool_id: str, principal_id: str = "agent-1", tenant_id: str = "tenant-a"
) -> None:
    current = set(world.grants.effective_grants(tenant_id, principal_id))
    current.add(tool_id)
    world.grants.set_grants(tenant_id, principal_id, current)


def ok_result() -> CliResult:
    return CliResult(
        exit_code=0,
        stdout=b"ok",
        stderr=b"",
        truncated=False,
        timed_out=False,
        cancelled=False,
        duration_ms=1,
    )


class ImmediateRunner:
    def __init__(self) -> None:
        self.calls: list[object] = []

    def start(self, ticket: object, arguments: object) -> SimpleNamespace:
        self.calls.append(ticket)
        handle = SimpleNamespace(
            execution_id=ticket.execution_id,  # type: ignore[attr-defined]
            tenant_id=ticket.tenant_id,  # type: ignore[attr-defined]
            principal_id=ticket.subject_id,  # type: ignore[attr-defined]
            result=ok_result(),
        )

        def cancel() -> None:
            handle.cancelled = True

        def wait() -> CliResult:
            return handle.result

        handle.cancel = cancel
        handle.wait = wait
        handle.cancelled = False
        return handle


def pin_root(path: Path) -> PinnedDirectory:
    return pin_directory(str(path))


def advance_past(world: World, seconds: float) -> None:
    world.clock.advance(seconds)
