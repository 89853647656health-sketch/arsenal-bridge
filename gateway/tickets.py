"""Single-use execution tickets bound to the canonical request."""

from __future__ import annotations

import hmac
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from gateway.canonical import canonical_bytes, digest
from gateway.clock import Clock
from gateway.errors import TicketRejected
from gateway.limits import ResourceLimits

TICKET_TTL = timedelta(seconds=30)
CLI_AUDIENCE = "cli-worker"


@dataclass(frozen=True)
class ExecutionTicket:
    ticket_id: str
    execution_id: str
    request_digest: str
    arguments_digest: str
    tenant_id: str
    subject_id: str
    audience: str
    policy_version: str
    tool_id: str
    tool_version: str
    operation_id: str
    expires_at: datetime
    limits: ResourceLimits
    signature: str

    def payload(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "execution_id": self.execution_id,
            "request_digest": self.request_digest,
            "arguments_digest": self.arguments_digest,
            "tenant_id": self.tenant_id,
            "subject_id": self.subject_id,
            "audience": self.audience,
            "policy_version": self.policy_version,
            "tool_id": self.tool_id,
            "tool_version": self.tool_version,
            "operation_id": self.operation_id,
            "expires_at": self.expires_at.isoformat(),
            "limits": self.limits.as_dict(),
        }


class TicketRegistry:
    def __init__(self, key: str, clock: Clock) -> None:
        self._key = key.encode("utf-8")
        self._clock = clock
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def issue(
        self,
        *,
        execution_id: str,
        request_digest: str,
        arguments_digest: str,
        tenant_id: str,
        subject_id: str,
        audience: str,
        policy_version: str,
        tool_id: str,
        tool_version: str,
        operation_id: str,
        limits: ResourceLimits,
    ) -> ExecutionTicket:
        expires_at = self._clock.now() + TICKET_TTL
        unsigned = ExecutionTicket(
            ticket_id="tkt_" + uuid.uuid4().hex,
            execution_id=execution_id,
            request_digest=request_digest,
            arguments_digest=arguments_digest,
            tenant_id=tenant_id,
            subject_id=subject_id,
            audience=audience,
            policy_version=policy_version,
            tool_id=tool_id,
            tool_version=tool_version,
            operation_id=operation_id,
            expires_at=expires_at,
            limits=limits,
            signature="",
        )
        signature = _sign(unsigned.payload(), self._key)
        return ExecutionTicket(
            ticket_id=unsigned.ticket_id,
            execution_id=unsigned.execution_id,
            request_digest=unsigned.request_digest,
            arguments_digest=unsigned.arguments_digest,
            tenant_id=unsigned.tenant_id,
            subject_id=unsigned.subject_id,
            audience=unsigned.audience,
            policy_version=unsigned.policy_version,
            tool_id=unsigned.tool_id,
            tool_version=unsigned.tool_version,
            operation_id=unsigned.operation_id,
            expires_at=unsigned.expires_at,
            limits=unsigned.limits,
            signature=signature,
        )

    def consume(self, ticket: ExecutionTicket, *, audience: str, tenant_id: str) -> None:
        if not hmac.compare_digest(ticket.signature, _sign(ticket.payload(), self._key)):
            raise TicketRejected("signature")
        if ticket.audience != audience or ticket.tenant_id != tenant_id:
            raise TicketRejected("audience_or_tenant")
        if ticket.expires_at <= self._clock.now():
            raise TicketRejected("expired")
        with self._lock:
            if ticket.ticket_id in self._used:
                raise TicketRejected("replay")
            self._used.add(ticket.ticket_id)


def _sign(payload: dict[str, object], key: bytes) -> str:
    return hmac.new(key, canonical_bytes(payload), "sha256").hexdigest()


def payload_digest(payload: dict[str, object]) -> str:
    return digest(payload)
