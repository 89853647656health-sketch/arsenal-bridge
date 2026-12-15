# ARSENAL-BRIDGE

**A security-first execution gateway for AI agents.**

ARSENAL-BRIDGE is an open-source project exploring a controlled boundary between AI agents and the tools they use: MCP servers, command-line utilities, and external services.

The project is being developed around least privilege, explicit policy enforcement, isolated execution, and auditable behavior.

> **Development status:** early development. Not production-ready. Do not expose it to untrusted users, agents, networks, or workloads until the security model, implementation, and deployment configuration have been independently reviewed.

## Project goals

- Provide a consistent gateway for agent-to-tool execution.
- Support the Model Context Protocol (MCP) with clearly documented compatibility.
- Apply policy checks before tool execution.
- Separate network-facing integrations from local command execution.
- Run untrusted workloads inside constrained isolation boundaries.
- Keep credentials out of execution environments and logs.
- Make security properties testable and limitations explicit.

## Security principles

1. **Deny by default.** No tool, command, path, or network destination is implicitly trusted.
2. **Least privilege.** Each integration receives only the permissions it requires.
3. **Isolation by design.** Network-connected MCP components and local execution workers must use separate security boundaries.
4. **Bounded execution.** Time, output, memory, CPU, process count, and storage are limited.
5. **No secret propagation.** Credentials are scoped to the component that needs them and are never passed to arbitrary workloads.
6. **Verifiable claims.** Security statements must be backed by tests, configuration evidence, and independent review.

## Planned capabilities

- MCP client/server integration and session lifecycle management.
- Policy engine and tool-level authorization.
- Sandboxed CLI execution with strict command and argument policies.
- Resource and output limits.
- Network egress controls and SSRF defenses.
- Structured audit events with secret redaction.
- Docker-based development and deployment profiles.
- Python API, examples, and bilingual documentation.

Capabilities will be marked supported only after implementation and tests exist. The roadmap is not a compatibility guarantee.

## Repository status

Phase 1 architecture, threat model, security requirements, and authorization matrix are **approved by A00 as Design Baseline v0.1**. Phase 2 adds an MVP core under `gateway/`. That core is still early development. It is not a hardened deployment and it is not production-ready.

Do not expose it to untrusted users, agents, networks, or workloads. `ARSENAL_ENV=development` is local-only: the process refuses to bind a public address, and the local subprocess runner is not a container boundary.

- [Architecture](ARCHITECTURE.md)
- [Threat model](THREAT_MODEL.md)
- [Security requirements](SECURITY_REQUIREMENTS.md)
- [Authorization matrix](AUTHORIZATION_MATRIX.md)
- [Phase 2 decisions](docs/PHASE2_DECISIONS.md)
- [Requirement traceability](docs/TRACEABILITY.md)

### Phase 2 MVP

Implemented and covered by automated tests:

- Deny-by-default `PolicyGuard` over a declarative YAML/JSON policy engine, with a fail-closed OPA/Rego adapter boundary.
- Local HMAC authentication (issuer, audience, signature, expiry, scopes, tenant, session, single-use `jti`). This is not an external OIDC deployment.
- `ExecutionTicket` bound to the request digest, tenant, subject, audience, policy version, expiry, and a single-use id.
- High/critical approval records that are action-bound, short-lived, and single-use.
- Tenant-scoped idempotency keys.
- Append-only audit interface. The intent record is written before dispatch. Tests use memory; PostgreSQL is an insert-only adapter.
- Streaming CLI runner: registered executable, structured argv, fixed working directory, minimal environment, no shell, bounded output, rlimits, process-tree cancellation, and a private network namespace.
- Descriptor-relative workspace reads (`openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`).
- Rootless Docker and gVisor isolation profiles. The profiles are validated and rendered. This phase does not start a container.

Not implemented: MCP, secrets broker, egress proxy, live PostgreSQL durability, external identity provider, signed policy bundles, and a human approval UI.

### Local checks

```bash
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
bandit -c pyproject.toml -r gateway
pytest
```

Development startup requires an explicit environment and a loopback bind:

```bash
export ARSENAL_ENV=development
export ARSENAL_BIND_HOST=127.0.0.1
export ARSENAL_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export ARSENAL_TOKEN_ISSUER=arsenal-dev
export ARSENAL_TOKEN_AUDIENCE=arsenal-gateway
python -m gateway
```

## Contributing

Contributions will be governed by [CONTRIBUTING.md](CONTRIBUTING.md) once the contributor workflow is published. Security vulnerabilities should be reported privately; see [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. The complete text is in [LICENSE](LICENSE). A dependency-license review and SBOM are still required before a distributable release.
