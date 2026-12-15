"""HTTP boundary. Authority fields are not accepted from the client."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from gateway import __version__
from gateway.catalog import OperationSpec, ToolSpec, pin_executable
from gateway.config import Settings, validate_settings
from gateway.errors import AuthenticationError, AuthorizationDenied, GatewayError, InvalidRequest
from gateway.identity import TokenVerifier, VerifiedIdentity
from gateway.limits import DEFAULT_LIMITS
from gateway.policy import PolicyDocument
from gateway.service import ExecutionService, InvokeCommand

_MAX_BODY = 256 * 1024
_TOOL_ADMINS = frozenset({"policy_administrator", "platform_operator"})


class InvocationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$")
    operation_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
    limits: dict[str, int] | None = None
    approval_id: str | None = Field(default=None, pattern=r"^appr_[0-9a-f]{32}$")


class ApprovalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pending_id: str = Field(pattern=r"^pend_[0-9a-f]{32}$")


class GrantIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    principal_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    grants: list[str] = Field(min_length=0, max_length=32)


class PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document: dict[str, Any]


class ToolIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$")
    version: str = Field(pattern=r"^[A-Za-z0-9._-]{1,32}$")
    risk_class: Literal["A", "B", "C", "D"]
    executable_path: str = Field(min_length=1, max_length=512)
    operation_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    resource_scope: str = Field(pattern=r"^[a-z0-9][a-z0-9._:-]{0,63}$")


def create_app(settings: Settings, service: ExecutionService, verifier: TokenVerifier) -> FastAPI:
    validate_settings(settings)
    app = FastAPI(
        title="ARSENAL-BRIDGE",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def boundary(request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.method in {"POST", "PUT", "PATCH"}:
            raw_length = request.headers.get("content-length")
            if raw_length is None or not raw_length.isdigit() or int(raw_length) > _MAX_BODY:
                return _error(InvalidRequest("invalid_request"))
        response = await call_next(request)
        response.headers["X-Arsenal-Profile"] = settings.arsenal_env
        response.headers["X-Arsenal-Hardened"] = "false"
        return response

    @app.exception_handler(GatewayError)
    async def gateway_error(_request: Request, exc: GatewayError) -> JSONResponse:
        return _error(exc)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error(InvalidRequest("invalid_request"))

    def authenticate(authorization: str | None) -> VerifiedIdentity:
        if authorization is None or not authorization.startswith("Bearer "):
            raise AuthenticationError("authentication_failed")
        token = authorization.removeprefix("Bearer ").strip()
        if not token or any(char.isspace() for char in token):
            raise AuthenticationError("authentication_failed")
        return verifier.verify(token)

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "environment": settings.arsenal_env,
            "production": settings.production,
            "hardened": False,
            "notice": settings.public_notice(),
        }

    @app.post("/v1/invocations")
    def invoke(
        body: InvocationIn, authorization: str | None = Header(default=None)
    ) -> JSONResponse:
        identity = authenticate(authorization)
        outcome = service.invoke(
            identity,
            InvokeCommand(
                tool_id=body.tool_id,
                operation_id=body.operation_id,
                arguments=body.arguments,
                idempotency_key=body.idempotency_key,
                limits=body.limits,
                approval_id=body.approval_id,
            ),
        )
        return JSONResponse(status_code=outcome.http_status, content=_public_outcome(outcome))

    @app.post("/v1/invocations/{execution_id}/cancel")
    def cancel(
        execution_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, str]:
        identity = authenticate(authorization)
        service.cancel(identity, execution_id)
        return {"status": "cancelling", "reason_code": "cancelling"}

    @app.post("/v1/approvals")
    def approve(
        body: ApprovalIn, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        identity = authenticate(authorization)
        approval = service.approve(identity, body.pending_id)
        return {
            "approval_id": approval.approval_id,
            "pending_id": approval.pending_id,
            "expires_at": approval.expires_at.isoformat(),
            "reason_code": "approval_granted",
        }

    @app.post("/v1/admin/grants")
    def grants(body: GrantIn, authorization: str | None = Header(default=None)) -> dict[str, str]:
        identity = authenticate(authorization)
        service.set_grants(
            identity,
            tenant_id=body.tenant_id,
            principal_id=body.principal_id,
            grants=set(body.grants),
        )
        return {"status": "updated", "reason_code": "grants_changed"}

    @app.post("/v1/admin/policies")
    def policies(
        body: PolicyIn, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        identity = authenticate(authorization)
        if (
            identity.principal_type != "policy_administrator"
            or "admin.manage" not in identity.scopes
        ):
            raise AuthorizationDenied("admin")
        try:
            document = PolicyDocument.from_dict(body.document)
        except GatewayError as exc:
            raise InvalidRequest("invalid_policy") from exc
        service.replace_policy(identity, document)
        return {"status": "updated", "reason_code": "policy_replaced"}

    @app.post("/v1/admin/tools")
    def tools(body: ToolIn, authorization: str | None = Header(default=None)) -> dict[str, str]:
        identity = authenticate(authorization)
        if identity.principal_type not in _TOOL_ADMINS or "admin.manage" not in identity.scopes:
            raise AuthorizationDenied("admin")
        try:
            executable = pin_executable(body.executable_path)
        except GatewayError as exc:
            raise InvalidRequest("invalid_executable") from exc
        tool = ToolSpec(
            tool_id=body.tool_id,
            version=body.version,
            risk_class=body.risk_class,
            executable=executable,
            operations=(OperationSpec(operation_id=body.operation_id, fields=(), template=()),),
            limits=DEFAULT_LIMITS,
            resource_scope=body.resource_scope,
        )
        service.register_tool(identity, tool)
        return {"status": "registered", "reason_code": "tool_registered"}

    return app


def _error(exc: GatewayError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.http_status,
        content={"reason_code": exc.reason_code, "message": exc.public_message},
    )


def _public_outcome(outcome: object) -> dict[str, object]:
    return {
        "execution_id": outcome.execution_id,  # type: ignore[attr-defined]
        "status": outcome.status,  # type: ignore[attr-defined]
        "reason_code": outcome.reason_code,  # type: ignore[attr-defined]
        "stdout": outcome.stdout,  # type: ignore[attr-defined]
        "stderr": outcome.stderr,  # type: ignore[attr-defined]
        "exit_code": outcome.exit_code,  # type: ignore[attr-defined]
        "truncated": outcome.truncated,  # type: ignore[attr-defined]
        "timed_out": outcome.timed_out,  # type: ignore[attr-defined]
        "cancelled": outcome.cancelled,  # type: ignore[attr-defined]
        "pending_id": outcome.pending_id,  # type: ignore[attr-defined]
        "approval_id": outcome.approval_id,  # type: ignore[attr-defined]
        "policy_version": outcome.policy_version,  # type: ignore[attr-defined]
        "duration_ms": outcome.duration_ms,  # type: ignore[attr-defined]
        "audit_completion": outcome.audit_completion,  # type: ignore[attr-defined]
    }
