"""Gateway container entry point. Authentication remains deny-all until configured."""

from __future__ import annotations

import json
import os
from pathlib import Path

import uvicorn

from .app import create_app
from .audit import JsonlAuditLog
from .egress_proxy import EgressProxyClient
from .mcp_gateway import MCPGateway, StreamableHTTPMCPTransport
from .policy_guard import PolicyGuard
from .remote_worker import RemoteWorkerClient
from .ticket_store import SQLiteTicketStore


def _read_secret(path_variable: str) -> bytes:
    path = os.environ.get(path_variable)
    if not path:
        raise RuntimeError(f"{path_variable} is required")
    value = Path(path).read_bytes().strip()
    if len(value) < 32:
        raise RuntimeError(f"{path_variable} must contain at least 32 bytes")
    return value


def create_gateway_app():
    audit = JsonlAuditLog(os.environ.get("AUDIT_PATH", "/var/lib/arsenal/gateway-audit.jsonl"))
    ticket_store = SQLiteTicketStore(
        os.environ.get("GATEWAY_TICKET_DATABASE", "/var/lib/arsenal/gateway-tickets.sqlite3")
    )
    signing_key = _read_secret("POLICY_SIGNING_KEY_FILE")
    policy_version = os.environ.get("POLICY_VERSION", "mvp-1")
    allowlist_json = os.environ.get("MCP_TOOL_ALLOWLIST_JSON", "[]")
    allowlist_data = json.loads(allowlist_json)
    if not isinstance(allowlist_data, list) or any(
        not isinstance(row, list) or len(row) != 3 or not all(isinstance(x, str) for x in row)
        for row in allowlist_data
    ):
        raise RuntimeError("MCP_TOOL_ALLOWLIST_JSON must be a JSON list of [tenant, server, tool]")
    guard = PolicyGuard(
        signing_key,
        policy_version=policy_version,
        ticket_store=ticket_store,
        mcp_tool_allowlist={tuple(row) for row in allowlist_data},
    )
    egress = EgressProxyClient(
        os.environ.get("EGRESS_RPC_ENDPOINT", "http://egress-proxy:8081"),
        _read_secret("EGRESS_RPC_TOKEN_FILE").decode("utf-8"),
    )
    server_map = json.loads(os.environ.get("MCP_HTTP_SERVERS_JSON") or "{}")
    if not isinstance(server_map, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) for key, value in server_map.items()
    ):
        raise RuntimeError("MCP_HTTP_SERVERS_JSON must map server IDs to endpoint URLs")
    transports = {
        server_id: StreamableHTTPMCPTransport(endpoint, egress)
        for server_id, endpoint in server_map.items()
    }
    mcp = MCPGateway(policy_guard=guard, audit_log=audit, server_transports=transports)
    worker = RemoteWorkerClient(
        os.environ.get("WORKER_ENDPOINT", "http://arsenal-worker:8090"),
        _read_secret("WORKER_API_TOKEN_FILE").decode("utf-8"),
    )
    return create_app(worker, mcp_gateway=mcp)


def main() -> None:
    # Bind inside container; host publication is loopback-only by default.
    uvicorn.run(create_gateway_app(), host="0.0.0.0", port=8000, access_log=False)  # noqa: S104  # nosec B104


if __name__ == "__main__":
    main()
