"""Composition root. Production refuses the local subprocess runtime."""

from __future__ import annotations

from dataclasses import dataclass

from gateway.approvals import ApprovalStore
from gateway.audit import AuditStore, MemoryAuditStore, connect_postgres
from gateway.catalog import ToolRegistry
from gateway.clock import Clock
from gateway.config import Settings
from gateway.errors import IsolationNotEstablished, UnsafeConfigurationError
from gateway.idempotency import IdempotencyStore
from gateway.identity import MemorySessionStore, ReplayStore, TokenVerifier
from gateway.isolation import DockerWorkerLauncher, spec_for_runtime
from gateway.policy import DeclarativePolicyEvaluator, PolicyDocument, PolicyGuard
from gateway.runner import StreamingCliRunner
from gateway.service import ExecutionService, MemoryGrantStore
from gateway.tickets import TicketRegistry


@dataclass
class Runtime:
    settings: Settings
    clock: Clock
    sessions: MemorySessionStore
    verifier: TokenVerifier
    service: ExecutionService
    registry: ToolRegistry
    audit: AuditStore


class RefusingRunner:
    """Container launcher that fails closed until a runtime is connected."""

    def __init__(self, launcher: DockerWorkerLauncher) -> None:
        self._launcher = launcher

    def start(self, ticket: object, arguments: object) -> object:
        del arguments
        tool_id = str(getattr(ticket, "tool_id", "tool"))
        self._launcher.launch(image="arsenal-worker:unverified", command=[tool_id])
        raise IsolationNotEstablished("container_runtime_not_connected")


def build_runtime(settings: Settings) -> Runtime:
    clock = Clock()
    sessions = MemorySessionStore()
    verifier = TokenVerifier(
        key=settings.signing_key.get_secret_value(),
        issuer=settings.token_issuer,
        audience=settings.token_audience,
        sessions=sessions,
        replay=ReplayStore(clock),
        clock=clock,
    )
    registry = ToolRegistry()
    policies = DeclarativePolicyEvaluator(
        PolicyDocument.from_dict(
            {"version": "bootstrap-deny", "default_effect": "deny", "rules": []}
        )
    )
    if settings.audit_backend == "postgres":
        if settings.database_url is None:
            raise UnsafeConfigurationError("database_url")
        audit: AuditStore = connect_postgres(settings.database_url.get_secret_value())
    else:
        audit = MemoryAuditStore()
    key = settings.signing_key.get_secret_value()
    tickets = TicketRegistry(key, clock)
    if settings.isolation_runtime == "local-subprocess":
        runner: object = StreamingCliRunner(registry=registry, tickets=tickets, clock=clock)
    else:
        runner = RefusingRunner(DockerWorkerLauncher(spec_for_runtime(settings.isolation_runtime)))
    service = ExecutionService(
        clock=clock,
        registry=registry,
        grants=MemoryGrantStore(),
        guard=PolicyGuard(policies, clock),
        policies=policies,
        tickets=tickets,
        approvals=ApprovalStore(),
        audit=audit,
        idempotency=IdempotencyStore(),
        runner=runner,
    )
    return Runtime(
        settings=settings,
        clock=clock,
        sessions=sessions,
        verifier=verifier,
        service=service,
        registry=registry,
        audit=audit,
    )
