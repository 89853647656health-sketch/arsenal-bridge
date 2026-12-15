"""Deny-by-default policy validation and signed single-use execution tickets."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

from .schemas import ExecutionRequest, ExecutionTicket, arguments_sha256
from .ticket_store import SQLiteTicketStore, TicketAlreadyUsed, TicketExpired, TicketStoreError


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class PolicyDenied(PermissionError):
    """Generic policy rejection; messages do not include user arguments."""


@dataclass(frozen=True)
class CommandProfile:
    executable: str
    min_args: int
    max_args: int
    kind: str
    max_value: int = 0


_COMMANDS: dict[str, CommandProfile] = {
    "date": CommandProfile("date", 0, 0, "none"),
    "echo": CommandProfile("echo", 1, 16, "text"),
    "pwd": CommandProfile("pwd", 0, 0, "none"),
    "seq": CommandProfile("seq", 1, 2, "sequence", max_value=1000),
    "sleep": CommandProfile("sleep", 1, 1, "duration", max_value=5),
}

_FORBIDDEN_ARGUMENT_CHARS = frozenset(";&|$><`\\\n\r\"'(){}[]*?~!")
_DURATION_RE = re.compile(r"^(?:0|[1-9][0-9]?)(?:\.[0-9]{1,3})?$")
_INTEGER_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")


def _trusted_executable(alias: str) -> str:
    profile = _COMMANDS.get(alias)
    if profile is None:
        raise PolicyDenied("COMMAND_NOT_ALLOWED")
    for directory in (Path("/usr/bin"), Path("/bin")):
        candidate = directory / profile.executable
        if candidate.exists() and os.access(candidate, os.X_OK):
            resolved = candidate.resolve(strict=True)
            if resolved.parent in (Path("/usr/bin"), Path("/bin")):
                return str(resolved)
    raise PolicyDenied("COMMAND_UNAVAILABLE")


def validate_command(request: ExecutionRequest) -> tuple[str, list[str]]:
    """Validate command alias and its operation-specific argument profile."""
    profile = _COMMANDS.get(request.command)
    if profile is None:
        raise PolicyDenied("COMMAND_NOT_ALLOWED")
    args = request.args
    if not profile.min_args <= len(args) <= profile.max_args:
        raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    if any(any(char in _FORBIDDEN_ARGUMENT_CHARS for char in arg) for arg in args):
        raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    if any(arg.startswith("-") for arg in args):
        raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    if profile.kind == "text":
        if any(not arg or len(arg) > 256 for arg in args):
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    elif profile.kind == "duration":
        if not _DURATION_RE.fullmatch(args[0]):
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
        try:
            duration = Decimal(args[0])
        except InvalidOperation as exc:
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED") from exc
        if duration > profile.max_value:
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    elif profile.kind == "sequence":
        if any(not _INTEGER_RE.fullmatch(arg) for arg in args):
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
        values = [int(arg) for arg in args]
        if any(value > profile.max_value for value in values):
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
        if len(values) == 2 and values[0] > values[1]:
            raise PolicyDenied("ARGUMENT_PROFILE_REJECTED")
    return _trusted_executable(request.command), args.copy()


class PolicyGuard:
    """Policy gate with HMAC-bound tickets and persistent atomic single-use consumption."""

    def __init__(
        self,
        signing_key: bytes | None,
        *,
        policy_version: str,
        ticket_store: SQLiteTicketStore,
        mcp_tool_allowlist: set[tuple[str, str, str]] | None = None,
        clock=None,
    ) -> None:
        if not signing_key or len(signing_key) < 32:
            raise ValueError("a signing key of at least 32 bytes is required")
        if not policy_version:
            raise ValueError("policy_version is required")
        if ticket_store is None:
            raise ValueError("persistent ticket_store is required")
        self._signing_key = bytes(signing_key)
        self.policy_version = policy_version
        self.ticket_store = ticket_store
        self.mcp_tool_allowlist = frozenset(mcp_tool_allowlist or set())
        self._clock = clock or (lambda: datetime.now(UTC))

    def evaluate(self, request: ExecutionRequest) -> PolicyDecision:
        if request.policy_version != self.policy_version:
            return PolicyDecision.DENY
        try:
            validate_command(request)
        except (PolicyDenied, ValueError):
            return PolicyDecision.DENY
        return PolicyDecision.ALLOW

    def authorize_mcp_tool_call(
        self,
        *,
        tenant_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict,
    ) -> str:
        """Authorize an exact tenant/server/tool tuple and return a canonical argument digest."""
        if (tenant_id, server_id, tool_name) not in self.mcp_tool_allowlist:
            raise PolicyDenied("MCP_TOOL_NOT_ALLOWED")
        if not isinstance(arguments, dict):
            raise PolicyDenied("MCP_ARGUMENTS_INVALID")
        try:
            payload = json.dumps(
                arguments,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            raise PolicyDenied("MCP_ARGUMENTS_INVALID") from exc
        if len(payload) > 64 * 1024:
            raise PolicyDenied("MCP_ARGUMENTS_TOO_LARGE")
        return hashlib.sha256(payload).hexdigest()

    def issue_ticket(self, request: ExecutionRequest, *, ttl_seconds: int = 30) -> ExecutionTicket:
        """Trusted control-plane operation; never expose as an unauthenticated agent endpoint."""
        if self.evaluate(request) is not PolicyDecision.ALLOW:
            raise PolicyDenied("POLICY_DENIED")
        if not 1 <= ttl_seconds <= 300:
            raise ValueError("ticket TTL must be between 1 and 300 seconds")
        ticket_id = uuid4()
        expires_at = self._clock() + timedelta(seconds=ttl_seconds)
        claims = {
            "args_sha256": arguments_sha256(request),
            "execution_id": str(request.execution_id),
            "expires_at": expires_at.isoformat(),
            "policy_version": self.policy_version,
            "tenant_id": request.tenant_id,
            "ticket_id": str(ticket_id),
        }
        return ExecutionTicket(**claims, signature=self._sign(claims))

    def verify_and_consume(self, request: ExecutionRequest, ticket: ExecutionTicket) -> None:
        """Validate every ticket binding and atomically persist single-use consumption."""
        if self.evaluate(request) is not PolicyDecision.ALLOW:
            raise PolicyDenied("POLICY_DENIED")
        now = self._clock()
        if ticket.expires_at <= now:
            raise PolicyDenied("TICKET_EXPIRED")
        if (
            ticket.execution_id != request.execution_id
            or ticket.tenant_id != request.tenant_id
            or ticket.args_sha256 != arguments_sha256(request)
            or ticket.policy_version != self.policy_version
            or request.policy_version != self.policy_version
        ):
            raise PolicyDenied("TICKET_BINDING_MISMATCH")
        if not hmac.compare_digest(ticket.signature, self._sign(self._claims(ticket))):
            raise PolicyDenied("TICKET_SIGNATURE_INVALID")
        try:
            self.ticket_store.consume(ticket.ticket_id, ticket.expires_at, now=now)
        except TicketAlreadyUsed as exc:
            raise PolicyDenied("TICKET_ALREADY_USED") from exc
        except TicketExpired as exc:
            raise PolicyDenied("TICKET_EXPIRED") from exc
        except TicketStoreError as exc:
            raise PolicyDenied("TICKET_STORE_UNAVAILABLE") from exc

    def _sign(self, claims: dict[str, str]) -> str:
        payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._signing_key, payload, hashlib.sha256).hexdigest()

    @staticmethod
    def _claims(ticket: ExecutionTicket) -> dict[str, str]:
        return {
            "args_sha256": ticket.args_sha256,
            "execution_id": str(ticket.execution_id),
            "expires_at": ticket.expires_at.isoformat(),
            "policy_version": ticket.policy_version,
            "tenant_id": ticket.tenant_id,
            "ticket_id": str(ticket.ticket_id),
        }
