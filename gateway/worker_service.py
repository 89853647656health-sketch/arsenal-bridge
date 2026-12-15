"""Private worker API. It is reachable only on the Docker internal worker network."""

from __future__ import annotations

import hmac
import os
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException

from .app import ExecuteEnvelope
from .audit import AuditWriteError, JsonlAuditLog
from .cli_runner import CLIRunner, ExecutionStartError
from .fs_guard import SandboxPathError
from .policy_guard import PolicyDenied, PolicyGuard
from .ticket_store import SQLiteTicketStore


def _read_secret(path_variable: str) -> bytes:
    path = os.environ.get(path_variable)
    if not path:
        raise RuntimeError(f"{path_variable} is required")
    value = Path(path).read_bytes().strip()
    if len(value) < 32:
        raise RuntimeError(f"{path_variable} must contain at least 32 bytes")
    return value


def create_worker_app() -> FastAPI:
    signing_key = _read_secret("POLICY_SIGNING_KEY_FILE")
    worker_token = _read_secret("WORKER_API_TOKEN_FILE")
    database_path = os.environ.get("TICKET_DATABASE", "/var/lib/arsenal/tickets.sqlite3")
    audit_path = os.environ.get("AUDIT_PATH", "/var/lib/arsenal/audit.jsonl")
    sandbox_root = os.environ.get("SANDBOX_ROOT", "/var/lib/arsenal/workspaces")
    Path(sandbox_root).mkdir(parents=True, exist_ok=True, mode=0o700)
    guard = PolicyGuard(
        signing_key,
        policy_version=os.environ.get("POLICY_VERSION", "mvp-1"),
        ticket_store=SQLiteTicketStore(database_path),
    )
    runner = CLIRunner(
        policy_guard=guard,
        audit_log=JsonlAuditLog(audit_path),
        sandbox_root=sandbox_root,
        timeout_seconds=float(os.environ.get("MAX_EXECUTION_SECONDS", "5")),
        max_output_bytes=int(os.environ.get("MAX_OUTPUT_BYTES", "65536")),
    )
    app = FastAPI(title="ARSENAL-BRIDGE Isolated Worker", version="0.2.0")

    def authenticate(x_worker_token: str | None = Header(default=None)) -> None:
        if x_worker_token is None or not hmac.compare_digest(x_worker_token.encode(), worker_token):
            raise HTTPException(status_code=401, detail="unauthorized")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ready"}

    @app.post("/internal/execute")
    async def execute(
        envelope: ExecuteEnvelope,
        _: None = Depends(authenticate),
    ):
        try:
            return runner.execute(envelope.request, envelope.ticket)
        except (PolicyDenied, SandboxPathError) as exc:
            raise HTTPException(status_code=403, detail="execution denied") from exc
        except AuditWriteError as exc:
            raise HTTPException(status_code=503, detail="audit unavailable") from exc
        except ExecutionStartError as exc:
            raise HTTPException(status_code=502, detail="worker execution failed") from exc

    return app


def main() -> None:
    app = create_worker_app()
    # Only the dedicated internal Docker network reaches this service.
    uvicorn.run(app, host="0.0.0.0", port=8090, access_log=False)  # noqa: S104  # nosec B104


if __name__ == "__main__":
    main()
