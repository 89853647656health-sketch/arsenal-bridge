from __future__ import annotations

from uuid import UUID

from fastapi.testclient import TestClient

from gateway.app import AuthenticatedPrincipal, create_app
from gateway.schemas import ExecutionRequest


def test_api_denies_when_authentication_adapter_not_configured(runner):
    client = TestClient(create_app(runner))
    response = client.post("/v1/execute", json={})
    assert response.status_code == 503


def test_api_checks_tenant_before_execution(runner):
    principal = AuthenticatedPrincipal(subject_id="user-1", tenant_id="tenant-1")
    app = create_app(runner, auth_dependency=lambda: principal)
    client = TestClient(app)
    response = client.post(
        "/v1/execute",
        json={
            "request": {
                "execution_id": "2b720ccd-22da-4d0b-910d-e752fa8d01a9",
                "tenant_id": "tenant-2",
                "command": "echo",
                "args": ["hello"],
                "workspace": ".",
                "policy_version": "p1",
            },
            "ticket": {
                "ticket_id": "118be389-8e0d-47c5-996a-3d7af94c432b",
                "execution_id": "2b720ccd-22da-4d0b-910d-e752fa8d01a9",
                "tenant_id": "tenant-2",
                "args_sha256": "0" * 64,
                "policy_version": "p1",
                "expires_at": "2030-01-01T00:00:00Z",
                "signature": "0" * 64,
            },
        },
    )
    assert response.status_code == 403


def test_api_executes_valid_ticket_for_authenticated_tenant(policy_guard, runner):
    principal = AuthenticatedPrincipal(subject_id="user-1", tenant_id="tenant-1")
    request = ExecutionRequest(
        execution_id=UUID("b0d53aec-36d7-4bb3-a126-b665c9a41124"),
        tenant_id="tenant-1",
        command="echo",
        args=["hello from api"],
        workspace=".",
        policy_version="p1",
    )
    ticket = policy_guard.issue_ticket(request)
    app = create_app(runner, auth_dependency=lambda: principal)
    client = TestClient(app)
    response = client.post(
        "/v1/execute",
        json={
            "request": request.model_dump(mode="json"),
            "ticket": ticket.model_dump(mode="json"),
        },
    )
    assert response.status_code == 200
    assert response.json()["stdout"] == "hello from api\n"
    assert response.json()["status"] == "completed"
