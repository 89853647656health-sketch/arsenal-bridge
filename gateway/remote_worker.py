"""Gateway-side RPC client for the isolated arsenal-worker service."""

from __future__ import annotations

import httpx

from .audit import AuditWriteError
from .cli_runner import ExecutionOutcome, ExecutionStartError
from .policy_guard import PolicyDenied
from .schemas import ExecutionRequest, ExecutionTicket


class RemoteWorkerClient:
    """Send only signed request/ticket envelopes to a fixed private worker endpoint."""

    def __init__(self, endpoint: str, service_token: str, *, timeout_seconds: float = 40) -> None:
        if not endpoint.startswith("http://") or len(service_token) < 32:
            raise ValueError("internal worker endpoint and token are required")
        self.endpoint = endpoint.rstrip("/")
        self.service_token = service_token
        self.timeout_seconds = timeout_seconds

    def execute(self, request: ExecutionRequest, ticket: ExecutionTicket) -> ExecutionOutcome:
        payload = {
            "request": request.model_dump(mode="json"),
            "ticket": ticket.model_dump(mode="json"),
        }
        try:
            response = httpx.post(
                f"{self.endpoint}/internal/execute",
                json=payload,
                headers={"X-Worker-Token": self.service_token},
                timeout=self.timeout_seconds,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            raise ExecutionStartError("isolated worker is unavailable") from exc
        if response.status_code == 403:
            raise PolicyDenied("WORKER_POLICY_DENIED")
        if response.status_code == 503:
            raise AuditWriteError("worker audit unavailable")
        if response.status_code >= 400:
            raise ExecutionStartError("isolated worker rejected the request")
        try:
            return ExecutionOutcome(**response.json())
        except (ValueError, TypeError) as exc:
            raise ExecutionStartError("invalid worker response") from exc
