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

The repository is in early development and is not production-ready. Initial Phase 1 architecture and security-design documents are being prepared under task T0064 and are **drafts pending A00 review**. No Gateway, MCP, policy, secrets, audit, or execution capability is claimed implemented by those documents. Treat the project as design-stage until reviewed implementation and verification evidence exists.

- [Architecture (draft)](ARCHITECTURE.md)
- [Threat model (draft)](THREAT_MODEL.md)
- [Security requirements (draft)](SECURITY_REQUIREMENTS.md)
- [Authorization matrix (draft)](AUTHORIZATION_MATRIX.md)

Do not expose the project to untrusted users, agents, networks, or workloads until implementation, deployment configuration, and security controls have been independently reviewed.

## Contributing

Contributions will be governed by [CONTRIBUTING.md](CONTRIBUTING.md) once the contributor workflow is published. Security vulnerabilities should be reported privately; see [SECURITY.md](SECURITY.md).

## License

Apache-2.0 is the intended project license. The complete license text and dependency-license review will be added before a distributable release.
