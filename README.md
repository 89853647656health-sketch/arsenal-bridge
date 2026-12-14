<div align="center">

# ARSENAL-BRIDGE

### A security-first execution gateway for AI agents

**MCP connectivity · Policy enforcement · Isolated execution · Auditable actions**

[![Development Status](https://img.shields.io/badge/status-early%20development-orange)](https://github.com/89853647656health-sketch/arsenal-bridge)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Security](https://img.shields.io/badge/security-under%20development-yellow)](SECURITY.md)

[Project Website](https://arsenal-ai.onrender.com) · [Threat Model](docs/THREAT_MODEL.md) · [Security Policy](SECURITY.md) · [Русская версия](README.ru.md)

<img src="assets/arsenal-ai-qr.svg" alt="Scan to visit ARSENAL.AI" width="168">

**WHERE INTELLIGENCE BECOMES PEACE**

</div>

---

ARSENAL-BRIDGE is an open-source project exploring a controlled boundary between AI agents and the tools they use: MCP servers, command-line utilities, and external services.

The project is being developed around least privilege, explicit policy enforcement, isolated execution, and auditable behavior.

> **Development status: early development.** This repository is not production-ready. Do not expose it to untrusted users, agents, networks, or workloads until the security model, implementation, and deployment configuration have been independently reviewed.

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

The implementation, threat model, test suite, and operational documentation are being built incrementally. Until a reviewed release is published, treat all components as experimental.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security vulnerabilities should be reported privately; see [SECURITY.md](SECURITY.md).

## Brand assets

The ARSENAL.AI wordmark, tagline, QR destination, and usage guidance are documented in [docs/BRAND.md](docs/BRAND.md).

## License

Apache-2.0 is the intended project license. The complete license text and dependency-license review will be added before a distributable release.
