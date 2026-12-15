"""FastAPI adapter; authentication fails closed unless the deployment supplies a validator."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from .audit import AuditWriteError
from .cli_runner import ExecutionOutcome, ExecutionStartError
from .fs_guard import SandboxPathError
from .mcp_gateway import MCPGateway, MCPGatewayError
from .policy_guard import PolicyDenied
from .schemas import ExecutionRequest, ExecutionTicket, StrictModel, TenantId


class AuthenticatedPrincipal(StrictModel):
    subject_id: str
    tenant_id: TenantId


class ExecuteEnvelope(StrictModel):
    request: ExecutionRequest
    ticket: ExecutionTicket


class MCPToolCallEnvelope(StrictModel):
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


def _deny_unconfigured_auth() -> AuthenticatedPrincipal:
    raise HTTPException(status_code=503, detail="authentication adapter is not configured")


def create_app(
    runner: Any,
    *,
    auth_dependency: Callable[[], AuthenticatedPrincipal] = _deny_unconfigured_auth,
    mcp_gateway: MCPGateway | None = None,
) -> FastAPI:
    """Create an API app with deny-all default authentication and optional MCP routes.

    The dependency must validate issuer, audience, expiry, scopes, tenant and session externally.
    This package does not implement OAuth/OIDC or issue execution tickets over HTTP.
    """
    app = FastAPI(title="ARSENAL-BRIDGE Experimental Gateway", version="0.2.0")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "experimental"}

    @app.post("/v1/execute", response_model=ExecutionOutcome)
    async def execute(
        envelope: ExecuteEnvelope,
        principal: AuthenticatedPrincipal = Depends(auth_dependency),  # noqa: B008
    ) -> ExecutionOutcome:
        if envelope.request.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=403, detail="tenant scope mismatch")
        try:
            return await run_in_threadpool(runner.execute, envelope.request, envelope.ticket)
        except (PolicyDenied, SandboxPathError) as exc:
            raise HTTPException(status_code=403, detail="execution denied") from exc
        except AuditWriteError as exc:
            raise HTTPException(status_code=503, detail="audit service unavailable") from exc
        except ExecutionStartError as exc:
            raise HTTPException(status_code=502, detail="execution could not be started") from exc

    if mcp_gateway is not None:

        @app.post("/v1/mcp/{server_id}/initialize")
        async def mcp_initialize(
            server_id: str,
            principal: AuthenticatedPrincipal = Depends(auth_dependency),  # noqa: B008
        ) -> dict[str, Any]:
            del principal
            try:
                return await run_in_threadpool(mcp_gateway.initialize, server_id)
            except MCPGatewayError as exc:
                raise HTTPException(status_code=502, detail="MCP initialization failed") from exc

        @app.get("/v1/mcp/{server_id}/tools")
        async def mcp_list_tools(
            server_id: str,
            principal: AuthenticatedPrincipal = Depends(auth_dependency),  # noqa: B008
        ) -> Any:
            del principal
            try:
                return await run_in_threadpool(mcp_gateway.list_tools, server_id)
            except MCPGatewayError as exc:
                raise HTTPException(status_code=502, detail="MCP catalog request failed") from exc

        @app.post("/v1/mcp/{server_id}/tools/call")
        async def mcp_call_tool(
            server_id: str,
            payload: MCPToolCallEnvelope,
            principal: AuthenticatedPrincipal = Depends(auth_dependency),  # noqa: B008
        ) -> Any:
            try:
                return await run_in_threadpool(
                    mcp_gateway.call_tool,
                    tenant_id=principal.tenant_id,
                    server_id=server_id,
                    tool_name=payload.tool_name,
                    arguments=payload.arguments,
                )
            except PolicyDenied as exc:
                raise HTTPException(status_code=403, detail="MCP tool invocation denied") from exc
            except MCPGatewayError as exc:
                raise HTTPException(status_code=502, detail="MCP invocation failed") from exc
            except AuditWriteError as exc:
                raise HTTPException(status_code=503, detail="audit service unavailable") from exc

    return app
