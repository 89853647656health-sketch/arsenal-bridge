"""Private, allowlist-driven Egress Proxy service entry point."""

from __future__ import annotations

import os
from pathlib import Path

import uvicorn

from .egress_proxy import EgressProxy, create_egress_proxy_app


def _read_secret(path_variable: str) -> str:
    path = os.environ.get(path_variable)
    if not path:
        raise RuntimeError(f"{path_variable} is required")
    value = Path(path).read_text(encoding="utf-8").strip()
    if len(value) < 32:
        raise RuntimeError(f"{path_variable} must contain at least 32 characters")
    return value


def create_app():
    allowed_hosts = {
        host.strip().lower()
        for host in os.environ.get("EGRESS_ALLOWED_HOSTS", "").split(",")
        if host.strip()
    }
    proxy = EgressProxy(
        allowed_hosts,
        timeout_seconds=float(os.environ.get("EGRESS_TIMEOUT_SECONDS", "10")),
        max_request_bytes=int(os.environ.get("EGRESS_MAX_REQUEST_BYTES", "1048576")),
        max_response_bytes=int(os.environ.get("EGRESS_MAX_RESPONSE_BYTES", "1048576")),
    )
    return create_egress_proxy_app(proxy, _read_secret("EGRESS_RPC_TOKEN_FILE"))


def main() -> None:
    # Private control network, authenticated RPC, and no published host port.
    uvicorn.run(create_app(), host="0.0.0.0", port=8081, access_log=False)  # noqa: S104  # nosec B104


if __name__ == "__main__":
    main()
