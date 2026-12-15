"""Socket-pinned outbound HTTP proxy with DNS/redirect checks and an internal RPC API."""

from __future__ import annotations

import base64
import binascii
import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import Field

from .schemas import StrictModel


class EgressDenied(PermissionError):
    """Destination, address, redirect, or request is not permitted."""


class EgressError(RuntimeError):
    """A bounded outbound request failed."""


@dataclass(frozen=True)
class EgressResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes
    final_url: str
    untrusted: bool = True


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a previously validated numeric address, not DNS again."""

    def __init__(self, host: str, port: int, address: str, *, timeout: float, tls: bool, context):
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._use_tls = tls
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        if self._use_tls:
            try:
                sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
        self.sock = sock


class EgressProxy:
    """Allowlisted HTTP(S) client; every DNS result and redirect is checked at connection time."""

    _ALLOWED_SCHEMES = {"http", "https"}
    _ALLOWED_METHODS = {"GET", "HEAD", "POST"}
    _SAFE_HEADERS = {
        "accept",
        "content-type",
        "mcp-protocol-version",
        "mcp-session-id",
        "last-event-id",
    }

    def __init__(
        self,
        allowed_hosts: set[str],
        *,
        timeout_seconds: float = 10,
        max_request_bytes: int = 1_048_576,
        max_response_bytes: int = 1_048_576,
        max_redirects: int = 4,
        resolver: Callable | None = None,
        connection_factory: Callable | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.allowed_hosts = frozenset(self._normalize_host(host) for host in allowed_hosts)
        self.timeout_seconds = timeout_seconds
        self.max_request_bytes = max_request_bytes
        self.max_response_bytes = max_response_bytes
        self.max_redirects = max_redirects
        self.resolver = resolver or socket.getaddrinfo
        self.connection_factory = connection_factory or self._make_connection
        self.ssl_context = ssl_context or ssl.create_default_context()
        if timeout_seconds <= 0 or max_request_bytes < 0 or max_response_bytes < 0:
            raise ValueError("egress limits must be positive")
        if not 0 <= max_redirects <= 10:
            raise ValueError("max_redirects must be in [0, 10]")

    @staticmethod
    def _normalize_host(host: str) -> str:
        value = host.strip().rstrip(".").lower()
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError:
            try:
                return value.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError("invalid allowlist hostname") from exc

    @staticmethod
    def _blocked_ip(address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return True
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        # `is_global` rejects loopback, private, link-local, multicast, unspecified, reserved,
        # carrier-grade NAT and other non-public ranges. Explicit metadata ranges are also denied.
        if not ip.is_global or ip.is_multicast:
            return True
        blocked = (
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("100.100.100.200/32"),
            ipaddress.ip_network("fd00:ec2::254/128"),
        )
        return any(ip.version == network.version and ip in network for network in blocked)

    def _validated_addresses(self, hostname: str, port: int) -> list[str]:
        if hostname not in self.allowed_hosts:
            raise EgressDenied("EGRESS_HOST_NOT_ALLOWLISTED")
        try:
            literal = ipaddress.ip_address(hostname)
        except ValueError:
            try:
                results = self.resolver(hostname, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise EgressError("DNS resolution failed") from exc
            addresses = list(dict.fromkeys(item[4][0] for item in results))
        else:
            addresses = [literal.compressed]
        if not addresses:
            raise EgressDenied("EGRESS_DNS_EMPTY")
        # Reject the entire hostname if any answer is prohibited, even if another answer is public.
        if any(self._blocked_ip(address) for address in addresses):
            raise EgressDenied("EGRESS_ADDRESS_BLOCKED")
        return addresses

    def _make_connection(self, scheme: str, hostname: str, port: int, address: str):
        return _PinnedHTTPConnection(
            hostname,
            port,
            address,
            timeout=self.timeout_seconds,
            tls=scheme == "https",
            context=self.ssl_context,
        )

    @staticmethod
    def _origin(parts) -> tuple[str, str, int]:
        default_port = 443 if parts.scheme == "https" else 80
        return (parts.scheme, parts.hostname or "", parts.port or default_port)

    def _parse_url(self, url: str):
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            if scheme not in self._ALLOWED_SCHEMES or not parts.hostname:
                raise EgressDenied("EGRESS_SCHEME_OR_HOST_INVALID")
            if parts.username is not None or parts.password is not None:
                raise EgressDenied("EGRESS_URL_CREDENTIALS_FORBIDDEN")
            hostname = self._normalize_host(parts.hostname)
            port = parts.port or (443 if scheme == "https" else 80)
            if port not in (80, 443) or (scheme == "http" and port != 80) or (
                scheme == "https" and port != 443
            ):
                raise EgressDenied("EGRESS_PORT_BLOCKED")
            path = parts.path or "/"
            target = urlunsplit(("", "", path, parts.query, ""))
            return scheme, hostname, port, target, parts
        except ValueError as exc:
            if isinstance(exc, EgressDenied):
                raise
            raise EgressDenied("EGRESS_URL_INVALID") from exc

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> EgressResponse:
        method = method.upper()
        if method not in self._ALLOWED_METHODS:
            raise EgressDenied("EGRESS_METHOD_BLOCKED")
        body = body or b""
        if len(body) > self.max_request_bytes:
            raise EgressDenied("EGRESS_REQUEST_TOO_LARGE")
        safe_headers = {"Accept": "application/json, text/event-stream"}
        for key, value in (headers or {}).items():
            if key.lower() not in self._SAFE_HEADERS:
                raise EgressDenied("EGRESS_HEADER_BLOCKED")
            if any(char in key + value for char in "\r\n\x00"):
                raise EgressDenied("EGRESS_HEADER_INVALID")
            safe_headers[key] = value
        if body:
            safe_headers.setdefault("Content-Type", "application/json")

        current_url = url
        previous_origin = None
        for redirect_index in range(self.max_redirects + 1):
            scheme, hostname, port, target, parts = self._parse_url(current_url)
            addresses = self._validated_addresses(hostname, port)
            address = addresses[0]
            origin = (scheme, hostname, port)
            hop_headers = dict(safe_headers)
            if previous_origin is not None and origin != previous_origin:
                hop_headers = {
                    key: value
                    for key, value in hop_headers.items()
                    if key.lower() not in {"mcp-session-id", "last-event-id"}
                }
            connection = self.connection_factory(scheme, hostname, port, address)
            try:
                connection.request(method, target, body=body or None, headers=hop_headers)
                response = connection.getresponse()
                response_headers = {key.lower(): value for key, value in response.getheaders()}
                status = int(response.status)
                location = response_headers.get("location")
                response_body = response.read(self.max_response_bytes + 1)
                if len(response_body) > self.max_response_bytes:
                    raise EgressDenied("EGRESS_RESPONSE_TOO_LARGE")
            except (OSError, http.client.HTTPException, TimeoutError) as exc:
                raise EgressError("outbound connection failed") from exc
            finally:
                connection.close()

            if status in {301, 302, 303, 307, 308} and location:
                if redirect_index >= self.max_redirects:
                    raise EgressDenied("EGRESS_REDIRECT_LIMIT")
                next_url = urljoin(current_url, location)
                _, next_host, next_port, _, _ = self._parse_url(next_url)
                # Validate immediately before continuing; request loop re-resolves and pins again.
                self._validated_addresses(next_host, next_port)
                old_origin = self._origin(parts)
                if status == 303 or (status in {301, 302} and method == "POST"):
                    method, body = "GET", b""
                    safe_headers.pop("Content-Type", None)
                previous_origin = old_origin
                current_url = next_url
                continue
            return EgressResponse(status, response_headers, response_body, current_url)
        raise EgressDenied("EGRESS_REDIRECT_LIMIT")


class EgressRPCRequest(StrictModel):
    url: str = Field(min_length=1, max_length=4096)
    method: str = Field(default="GET", min_length=3, max_length=8)
    headers: dict[str, str] = Field(default_factory=dict, max_length=32)
    body_b64: str = Field(default="", max_length=1_500_000)


class EgressRPCResponse(StrictModel):
    status_code: int
    headers: dict[str, str]
    body_b64: str
    final_url: str
    untrusted: bool = True


def create_egress_proxy_app(proxy: EgressProxy, shared_token: str) -> FastAPI:
    """Internal RPC adapter; bind only to the private proxy-control network."""
    if len(shared_token) < 32:
        raise ValueError("egress RPC token must be at least 32 characters")
    app = FastAPI(title="ARSENAL-BRIDGE Egress Proxy", version="0.1.0")

    def authenticate(x_egress_token: str | None = Header(default=None)) -> None:
        import hmac

        if x_egress_token is None or not hmac.compare_digest(x_egress_token, shared_token):
            raise HTTPException(status_code=401, detail="unauthorized")

    @app.post("/v1/request", response_model=EgressRPCResponse, dependencies=[Depends(authenticate)])
    async def request(payload: EgressRPCRequest) -> EgressRPCResponse:
        try:
            body = base64.b64decode(payload.body_b64, validate=True) if payload.body_b64 else b""
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="invalid body encoding") from exc
        try:
            result = proxy.request(
                payload.url,
                method=payload.method,
                headers=payload.headers,
                body=body,
            )
        except EgressDenied as exc:
            raise HTTPException(status_code=403, detail="egress denied") from exc
        except EgressError as exc:
            raise HTTPException(status_code=502, detail="egress failed") from exc
        return EgressRPCResponse(
            status_code=result.status_code,
            headers=result.headers,
            body_b64=base64.b64encode(result.body).decode("ascii"),
            final_url=result.final_url,
            untrusted=True,
        )

    return app


class EgressProxyClient:
    """Gateway-side client for the private Egress RPC service, not arbitrary Internet access."""

    def __init__(self, endpoint: str, shared_token: str, *, timeout_seconds: float = 15) -> None:
        if not endpoint.startswith("http://") or len(shared_token) < 32:
            raise ValueError("internal egress endpoint and token are required")
        self.endpoint = endpoint.rstrip("/")
        self.shared_token = shared_token
        self.timeout_seconds = timeout_seconds

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> EgressResponse:
        payload = {
            "url": url,
            "method": method,
            "headers": headers or {},
            "body_b64": base64.b64encode(body or b"").decode("ascii"),
        }
        try:
            response = httpx.post(
                f"{self.endpoint}/v1/request",
                json=payload,
                headers={"X-Egress-Token": self.shared_token},
                timeout=self.timeout_seconds,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            raise EgressError("internal egress service unavailable") from exc
        if response.status_code == 403:
            raise EgressDenied("EGRESS_DENIED")
        if response.status_code >= 400:
            raise EgressError("internal egress request failed")
        try:
            data = EgressRPCResponse.model_validate(response.json())
            decoded = base64.b64decode(data.body_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise EgressError("invalid egress service response") from exc
        return EgressResponse(
            data.status_code,
            data.headers,
            decoded,
            data.final_url,
            data.untrusted,
        )
