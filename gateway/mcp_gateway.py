"""MCP JSON-RPC client/gateway adapters for stdio and Streamable HTTP/SSE.

Tool catalogs, prompts and results received from MCP servers are untrusted data. Stdio processes
must be launched by a trusted isolation/worker adapter; this module deliberately accepts an already
launched process rather than executing caller-supplied command strings.
"""

from __future__ import annotations

import json
import os
import selectors
import signal

# Transport receives a pre-launched process handle; callers cannot supply command strings.
import subprocess  # nosec B404
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import uuid4

from .audit import JsonlAuditLog
from .egress_proxy import EgressDenied, EgressError, EgressProxy, EgressProxyClient
from .policy_guard import PolicyDenied, PolicyGuard


class MCPGatewayError(RuntimeError):
    """Invalid MCP protocol message or transport failure."""


class MCPTransport(Protocol):
    def request(self, message: dict[str, Any]) -> dict[str, Any]: ...

    def notify(self, message: dict[str, Any]) -> None: ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class UntrustedMCPResult:
    execution_id: str
    server_id: str
    tool_name: str
    payload: dict[str, Any]
    untrusted: bool = True


@dataclass(frozen=True)
class UntrustedToolCatalog:
    server_id: str
    tools: list[dict[str, Any]]
    untrusted: bool = True


def _json_message(value: dict[str, Any], limit: int) -> bytes:
    try:
        data = json.dumps(
            value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
    except (TypeError, ValueError, RecursionError) as exc:
        raise MCPGatewayError("MCP message is not valid JSON") from exc
    if len(data) > limit:
        raise MCPGatewayError("MCP message exceeds size limit")
    return data


def _validate_jsonrpc_response(message: Any, request_id: int) -> dict[str, Any]:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise MCPGatewayError("invalid JSON-RPC response")
    if message.get("id") != request_id:
        raise MCPGatewayError("JSON-RPC response id mismatch")
    if ("result" in message) == ("error" in message):
        raise MCPGatewayError("JSON-RPC response must contain exactly one of result or error")
    if "error" in message:
        error = message["error"]
        if not isinstance(error, dict):
            raise MCPGatewayError("invalid JSON-RPC error response")
        raise MCPGatewayError("remote MCP request failed")
    if not isinstance(message["result"], dict):
        raise MCPGatewayError("MCP result must be an object")
    return message["result"]


class StdioMCPTransport:
    """Newline-delimited JSON-RPC over a pre-launched isolated process's stdio pipes."""

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        *,
        timeout_seconds: float = 20,
        max_message_bytes: int = 1_048_576,
    ) -> None:
        if process.stdin is None or process.stdout is None:
            raise ValueError("stdio MCP process must expose stdin and stdout pipes")
        if timeout_seconds <= 0 or max_message_bytes < 1024:
            raise ValueError("invalid stdio transport limits")
        self.process = process
        self.timeout_seconds = timeout_seconds
        self.max_message_bytes = max_message_bytes
        self._buffer = bytearray()
        self._lock = threading.Lock()
        self._closed = False
        os.set_blocking(process.stdout.fileno(), False)

    def _write(self, message: dict[str, Any]) -> None:
        if self._closed or self.process.poll() is not None:
            raise MCPGatewayError("stdio MCP process is not running")
        payload = _json_message(message, self.max_message_bytes) + b"\n"
        try:
            self.process.stdin.write(payload)
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPGatewayError("stdio MCP write failed") from exc

    def _read_message(self, deadline: float) -> dict[str, Any]:
        selector = selectors.DefaultSelector()
        selector.register(self.process.stdout, selectors.EVENT_READ)
        try:
            while True:
                newline = self._buffer.find(b"\n")
                if newline >= 0:
                    raw = bytes(self._buffer[:newline]).rstrip(b"\r")
                    del self._buffer[: newline + 1]
                    if not raw:
                        continue
                    if len(raw) > self.max_message_bytes:
                        raise MCPGatewayError("stdio MCP frame exceeds size limit")
                    try:
                        message = json.loads(raw)
                    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                        raise MCPGatewayError("invalid JSON-RPC frame from stdio server") from exc
                    if not isinstance(message, dict):
                        raise MCPGatewayError("JSON-RPC frame must be an object")
                    return message
                if len(self._buffer) > self.max_message_bytes:
                    raise MCPGatewayError("stdio MCP frame exceeds size limit")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise MCPGatewayError("stdio MCP request timed out")
                if not selector.select(remaining):
                    raise MCPGatewayError("stdio MCP request timed out")
                chunk = os.read(
                    self.process.stdout.fileno(),
                    min(8192, self.max_message_bytes + 1 - len(self._buffer)),
                )
                if not chunk:
                    raise MCPGatewayError("stdio MCP process closed its output")
                self._buffer.extend(chunk)
        finally:
            selector.close()

    def request(self, message: dict[str, Any]) -> dict[str, Any]:
        request_id = message.get("id")
        if not isinstance(request_id, int):
            raise MCPGatewayError("MCP request id must be an integer")
        with self._lock:
            self._write(message)
            deadline = time.monotonic() + self.timeout_seconds
            while True:
                response = self._read_message(deadline)
                if response.get("id") is None:
                    # Server notifications are untrusted and intentionally ignored by this client.
                    continue
                if response.get("id") != request_id:
                    raise MCPGatewayError("unexpected stdio JSON-RPC response id")
                return response

    def notify(self, message: dict[str, Any]) -> None:
        if "id" in message:
            raise MCPGatewayError("notifications must not contain an id")
        with self._lock:
            self._write(message)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.process.stdin.close()
        except OSError:
            pass
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait()
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()


class StreamableHTTPMCPTransport:
    """MCP request/response transport through an EgressProxy implementation."""

    def __init__(
        self,
        endpoint: str,
        egress: EgressProxy | EgressProxyClient,
        *,
        protocol_version: str = "2025-03-26",
        timeout_seconds: float = 20,
        max_message_bytes: int = 1_048_576,
    ) -> None:
        if not endpoint.startswith(("https://", "http://")):
            raise ValueError("MCP endpoint must be HTTP(S)")
        self.endpoint = endpoint
        self.egress = egress
        self.protocol_version = protocol_version
        self.timeout_seconds = timeout_seconds
        self.max_message_bytes = max_message_bytes
        self.session_id: str | None = None
        self._lock = threading.Lock()
        self._closed = False

    @staticmethod
    def _sse_messages(data: bytes) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        for event in data.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n\n"):
            event_data = [
                line[5:].lstrip() for line in event.splitlines() if line.startswith("data:")
            ]
            if not event_data:
                continue
            joined = "\n".join(event_data)
            try:
                parsed = json.loads(joined)
            except json.JSONDecodeError as exc:
                raise MCPGatewayError("invalid JSON-RPC SSE event") from exc
            if not isinstance(parsed, dict):
                raise MCPGatewayError("SSE JSON-RPC event must be an object")
            messages.append(parsed)
        return messages

    def request(self, message: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise MCPGatewayError("HTTP MCP transport is closed")
        request_id = message.get("id")
        if not isinstance(request_id, int):
            raise MCPGatewayError("MCP request id must be an integer")
        body = _json_message(message, self.max_message_bytes)
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        with self._lock:
            try:
                response = self.egress.request(
                    self.endpoint,
                    method="POST",
                    headers=headers,
                    body=body,
                )
            except (EgressError, EgressDenied) as exc:
                raise MCPGatewayError("MCP HTTP egress request failed") from exc
            if response.status_code >= 400:
                raise MCPGatewayError("remote MCP server returned an HTTP error")
            session_id = response.headers.get("mcp-session-id")
            if session_id:
                self.session_id = session_id
            content_type = response.headers.get("content-type", "").lower()
            if "text/event-stream" in content_type:
                messages = self._sse_messages(response.body)
            else:
                try:
                    parsed = json.loads(response.body)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise MCPGatewayError("invalid MCP HTTP JSON response") from exc
                messages = [parsed] if isinstance(parsed, dict) else []
            for candidate in messages:
                if candidate.get("id") == request_id:
                    return candidate
            raise MCPGatewayError("MCP HTTP response did not contain matching request id")

    def notify(self, message: dict[str, Any]) -> None:
        if "id" in message:
            raise MCPGatewayError("notifications must not contain an id")
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        try:
            response = self.egress.request(
                self.endpoint,
                method="POST",
                headers=headers,
                body=_json_message(message, self.max_message_bytes),
            )
        except (EgressError, EgressDenied) as exc:
            raise MCPGatewayError("MCP HTTP notification failed") from exc
        if response.status_code >= 400:
            raise MCPGatewayError("remote MCP notification returned an HTTP error")

    def close(self) -> None:
        self._closed = True
        # MCP session deletion is transport-specific; never send an unverified DELETE here.


class MCPGateway:
    """Policy-gated MCP client/proxy that labels all remote data as untrusted."""

    def __init__(
        self,
        *,
        policy_guard: PolicyGuard,
        audit_log: JsonlAuditLog,
        server_transports: dict[str, MCPTransport],
        protocol_version: str = "2025-03-26",
    ) -> None:
        self.policy_guard = policy_guard
        self.audit_log = audit_log
        self.server_transports = dict(server_transports)
        self.protocol_version = protocol_version
        self._initialized: set[str] = set()
        self._ids = 0
        self._lock = threading.Lock()

    def _next_id(self) -> int:
        with self._lock:
            self._ids += 1
            return self._ids

    def _request(self, server_id: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
        transport = self.server_transports.get(server_id)
        if transport is None:
            raise MCPGatewayError("MCP server is not registered")
        request_id = self._next_id()
        message = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        response = transport.request(message)
        return _validate_jsonrpc_response(response, request_id)

    def initialize(self, server_id: str) -> dict[str, Any]:
        result = self._request(
            server_id,
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "ARSENAL-BRIDGE", "version": "0.1.0"},
            },
        )
        selected_version = result.get("protocolVersion")
        if not isinstance(selected_version, str):
            raise MCPGatewayError("MCP initialize response missing protocolVersion")
        transport = self.server_transports[server_id]
        if isinstance(transport, StreamableHTTPMCPTransport):
            transport.protocol_version = selected_version
        transport.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._initialized.add(server_id)
        return result

    def list_tools(self, server_id: str) -> UntrustedToolCatalog:
        if server_id not in self._initialized:
            raise MCPGatewayError("MCP server has not been initialized")
        result = self._request(server_id, "tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list) or any(not isinstance(tool, dict) for tool in tools):
            raise MCPGatewayError("invalid MCP tools/list result")
        return UntrustedToolCatalog(server_id=server_id, tools=tools, untrusted=True)

    def call_tool(
        self,
        *,
        tenant_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> UntrustedMCPResult:
        if server_id not in self._initialized:
            raise MCPGatewayError("MCP server has not been initialized")
        execution_id = str(uuid4())
        try:
            digest = self.policy_guard.authorize_mcp_tool_call(
                tenant_id=tenant_id,
                server_id=server_id,
                tool_name=tool_name,
                arguments=arguments,
            )
        except PolicyDenied as exc:
            self.audit_log.write_denial(
                execution_id=execution_id,
                tenant_id=tenant_id,
                command=f"mcp:{server_id}/{tool_name}",
                policy_version=self.policy_guard.policy_version,
                reason_code=str(exc) or "MCP_POLICY_DENIED",
            )
            raise
        audit_command = f"mcp:{server_id}/{tool_name}"
        self.audit_log.write_intent(
            execution_id=execution_id,
            tenant_id=tenant_id,
            command=audit_command,
            args_sha256=digest,
            policy_version=self.policy_guard.policy_version,
        )
        started = time.monotonic()
        try:
            result = self._request(
                server_id,
                "tools/call",
                {"name": tool_name, "arguments": arguments},
            )
            self.audit_log.write_result(
                execution_id=execution_id,
                tenant_id=tenant_id,
                command=audit_command,
                args_sha256=digest,
                policy_version=self.policy_guard.policy_version,
                status="tool_error" if result.get("isError") else "completed",
                exit_code=1 if result.get("isError") else 0,
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                output_bytes=len(_json_message(result, 1_048_576)),
            )
            return UntrustedMCPResult(execution_id, server_id, tool_name, result, True)
        except Exception:
            self.audit_log.write_result(
                execution_id=execution_id,
                tenant_id=tenant_id,
                command=audit_command,
                args_sha256=digest,
                policy_version=self.policy_guard.policy_version,
                status="failed",
                exit_code=None,
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                output_bytes=0,
            )
            raise

    def close(self) -> None:
        for transport in self.server_transports.values():
            transport.close()
        self._initialized.clear()
