# T0064 Phase 3 — experimental implementation snapshot

This branch is an unreviewed development snapshot, **not production-ready**. A00 security review and explicit approval are required before any merge or production use. No independent review or deployment-security assessment is represented here.

## Implemented in this branch (verification pending)

- SQLite WAL ticket store with transactional one-time consumption across processes/restarts.
- Policy guard wired to persistent ticket consumption and exact tenant/server/tool MCP allowlist tuples.
- HTTP(S) egress RPC proxy with hostname allowlisting, all-answer DNS checks, public-address filtering, pinned numeric socket connects, bounded bodies, restricted methods/headers/ports, and redirect revalidation.
- MCP JSON-RPC adapters for an already launched stdio process and Streamable HTTP/SSE via the egress RPC client; tool calls are policy-gated and returned MCP content is labeled untrusted.
- Docker Compose split into `arsenal-gateway`, `arsenal-worker`, and `egress-proxy`. Gateway has only the internal worker/control networks; worker only the internal worker network; only egress proxy has an upstream bridge. Containers run as UID 10001 with read-only roots, all capabilities dropped, no-new-privileges and noexec/nosuid tmpfs. Named volumes provide the worker's required persistent ticket/audit/workspace data and gateway audit/state.

These are implementation claims, not proof of security properties. Review the code and run all checks; container-level controls do not replace kernel hardening, resource quotas, seccomp/AppArmor, orchestrator policy, or an independently reviewed threat model.

## Local Compose setup

Create three local secret files (do not commit them), each containing a random value of at least 32 bytes:

- `secrets/policy_signing_key`
- `secrets/worker_api_token`
- `secrets/egress_rpc_token`

Then set `EGRESS_ALLOWED_HOSTS` to explicit comma-separated public hostnames and run `docker compose up --build`. The gateway binds to `127.0.0.1:8000` by default. Configure `GATEWAY_BIND` only for a trusted network and after adding a real authentication dependency.

The HTTP gateway deliberately retains the deny-all authentication default. This branch does not include a production identity provider, trusted ticket-issuance/control-plane API, or a safe admin workflow for creating tenant policy. Consequently the execution API is not a turnkey user-facing service. Do not weaken the default auth to test it.

The Compose file uses a named worker volume for persistence. Protect and back up that volume. SQLite WAL is suitable for this single-host snapshot; it is not a distributed multi-host ticket store. Local stdio MCP transport accepts only an already-launched process object: no caller-controlled command string is executed, but this Compose profile does not yet provide a separately constrained MCP process supervisor. Remote MCP HTTP endpoints must be configured in `MCP_HTTP_SERVERS_JSON` and their hosts must also appear in `EGRESS_ALLOWED_HOSTS`.

## Compatibility / outstanding review

The MCP transport currently uses the protocol version configured by `MCPGateway` (default `2025-03-26`); negotiate and test against the intended MCP specification revision before claiming compatibility. This code does not establish host/container isolation, resource quotas, durable remote audit, cross-host replay prevention, an identity provider, approval workflows, or production readiness.

## Verification performed in this workspace

- `python -m pytest -q`: **52 passed**, one Starlette/httpx deprecation warning.
- `python -m ruff check .`: **passed**.
- `python -m bandit -r gateway`: **passed; no issues identified** (6 narrowly scoped suppressions, including required container binds and a pre-launched subprocess transport).
- `python -m pip wheel --no-deps . -w /tmp/arsenal-wheel`: **wheel built successfully** (`arsenal_bridge-0.2.0-py3-none-any.whl`).
- `python -m compileall -q gateway tests` and `git diff --check`: **passed**.
- `docker compose config` and Docker image build/run: **not run**; Docker CLI is not installed in this workspace. PyYAML parsed the Compose YAML syntax, but that is not a substitute for Compose schema/interpolation validation.

Passing local checks do not constitute independent security review or establish production readiness.
