"""Validated request and ticket models shared by the gateway core."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

TenantId = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")]
PolicyVersion = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")]
CommandAlias = Annotated[str, Field(min_length=1, max_length=32, pattern=r"^[a-z][a-z0-9_-]*$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class ExecutionRequest(StrictModel):
    """A request references a server-registered command alias, never an executable path."""

    execution_id: UUID
    tenant_id: TenantId
    command: CommandAlias
    args: list[Annotated[str, Field(max_length=256)]] = Field(default_factory=list, max_length=32)
    workspace: Annotated[str, Field(min_length=1, max_length=512)] = "."
    policy_version: PolicyVersion

    @field_validator("args")
    @classmethod
    def reject_nul_bytes(cls, values: list[str]) -> list[str]:
        if any("\x00" in value for value in values):
            raise ValueError("arguments must not contain NUL bytes")
        return values

    @field_validator("workspace")
    @classmethod
    def reject_nul_workspace(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("workspace must not contain NUL bytes")
        return value


def arguments_sha256(request: ExecutionRequest) -> str:
    """Hash the canonical command, arguments and workspace to bind a ticket to intent."""
    canonical = json.dumps(
        {
            "args": request.args,
            "command": request.command,
            "workspace": request.workspace,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ExecutionTicket(StrictModel):
    """Short-lived, server-signed authorization ticket; consumption is tracked by PolicyGuard."""

    ticket_id: UUID
    execution_id: UUID
    tenant_id: TenantId
    args_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    policy_version: PolicyVersion
    expires_at: datetime
    signature: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

    @field_validator("expires_at")
    @classmethod
    def require_aware_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("expires_at must be timezone-aware")
        return value
