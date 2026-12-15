"""FastAPI adapter. Authentication must be supplied by the deployment; default is deny-all."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException
from starlette.concurrency import run_in_threadpool

from .audit import AuditWriteError
from .cli_runner import CLIRunner, ExecutionOutcome, ExecutionStartError
from .fs_guard import SandboxPathError
from .policy_guard import PolicyDenied
from .schemas import ExecutionRequest, ExecutionTicket, StrictModel, TenantId


class AuthenticatedPrincipal(StrictModel):
    subject_id: str
    tenant_id: TenantId


class ExecuteEnvelope(StrictModel):
    request: ExecutionRequest
    ticket: ExecutionTicket


def _deny_unconfigured_auth() -> AuthenticatedPrincipal:
    raise HTTPException(status_code=503, detail="authentication adapter is not configured")


def create_app(
    runner: CLIRunner,
    *,
    auth_dependency: Callable[[], AuthenticatedPrincipal] = _deny_unconfigured_auth,
) -> FastAPI:
    """Create an API app that fails closed unless a trusted auth dependency is provided.

    The dependency must validate identity, issuer, audience, expiry, scope and session externally.
    This MVP does not provide an OAuth/OIDC adapter or issue tickets over HTTP.
    """
    app = FastAPI(title="ARSENAL-BRIDGE MVP", version="0.1.0")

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

    return app
