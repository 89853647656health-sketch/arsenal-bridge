<div align="center">
  <img src="assets/arsenal-bridge-logo.svg" alt="ARSENAL-BRIDGE Logo" width="120" />
  <h1>ARSENAL-BRIDGE</h1>
  <p><strong>Execution gateway infrastructure for AI agents</strong></p>
  <p>Open-source · Model-agnostic · Built on Zero-Trust architectural principles · By <strong>ARSENAL.AI</strong></p>

  <p>
    <a href="https://github.com/89853647656health-sketch/arsenal-bridge/actions/workflows/ci.yml"><img src="https://github.com/89853647656health-sketch/arsenal-bridge/actions/workflows/ci.yml/badge.svg" alt="CI workflow status" /></a>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB.svg" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/Status-Early%20Development%20(v0.1.0a1)-amber.svg" alt="Status: Early Development" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  </p>

  <p>
    <a href="README.md">English</a> ·
    <a href="README.ru.md">Русский</a> ·
    <a href="docs/ARCHITECTURE.md">Architecture</a> ·
    <a href="SECURITY.md">Security Policy</a>
  </p>
</div>

---

## What ARSENAL-BRIDGE Is

ARSENAL-BRIDGE is an open-source project to build a controlled execution gateway between AI agents and the tools they use. Its purpose is to prevent an agent from receiving unrestricted access to a host system or internal network. The design uses explicit authorization, separated execution boundaries, and resource limits.

**Current status:** early development (version `0.1.0a1`). The repository contains the project foundation, an initial tool-authorization function, unit tests for that function, and a configured continuous-integration workflow. It does **not** yet contain a working MCP gateway, a command execution sandbox, or production-grade network isolation. Do not use it to run untrusted workloads.

## How It Works

The diagram below describes the intended architecture. It is a design target, not a claim that all components are implemented.

```mermaid
flowchart TD
    Agent[AI Agent / LLM] --> Request[Structured Tool Request]
    Request --> Guard[Policy Check]
    Guard -->|Denied| Reject[Reject Request]
    Guard -->|Approved local operation| CLI[Isolated CLI Worker]
    Guard -->|Approved remote operation| MCP[MCP Integration Worker]
    Guard -->|Approved deterministic task| Code[Restricted Code Worker]
    CLI --> Result[Output Validation and Redaction]
    MCP --> Result
    Code --> Result
    Result --> Agent
```

## Security Architecture

ARSENAL-BRIDGE is being designed around **Zero-Trust architectural principles**: treat model-generated requests and tool outputs as untrusted until they have been validated.

The intended security controls include:

- **Explicit authorization:** deny tools that are not explicitly allowed. The current policy function checks exact tool identifiers only; it does not yet validate argument schemas or execute tools.
- **Separation of execution planes:** network-facing integrations and local execution workers must run with separate identities, credentials, filesystem access, and network policies.
- **Environment hygiene:** secrets must be limited to the component that needs them and excluded from arbitrary execution environments.
- **Bounded execution:** future workers must enforce time, output, CPU, memory, process, and storage limits.
- **Network protection:** future network controls must address redirects, private and link-local destinations, DNS rebinding, and connection-time validation.
- **Filesystem protection:** future execution isolation must prevent path traversal, symlink escapes, and time-of-check/time-of-use races.

These are design requirements, not claims that the controls are already active. See [the threat model](docs/THREAT_MODEL.md) and [the security policy](SECURITY.md).

## Current Implementation Status

| Component | Status in this branch | What is actually present |
|---|---|---|
| Python package foundation | Implemented | Package metadata and a minimal importable package |
| Tool authorization | Implemented - basic | Exact tool-name allowlist; deny-by-default behavior |
| Unit tests | Written, not locally run | Tests for allowed, unknown, and invalid tool identifiers |
| CI workflow | Configured, result not yet verified here | GitHub Actions workflow runs Ruff, pytest, and Bandit |
| CLI execution worker | Planned | No executor or sandbox is present yet |
| Filesystem sandbox | Planned | No filesystem confinement implementation is present yet |
| MCP client and gateway | Planned | No MCP transport, session handling, or server integration is present yet |
| Code execution worker | Planned | No isolated Code Mode runner is present yet |
| SSRF and egress protection | Planned | No connection-time destination enforcement is present yet |
| Secret broker and audit pipeline | Planned | Not implemented |

**Verification note:** the tests and CI workflow are present in the branch, but local pytest, Ruff, Bandit, and Gitleaks results have not been recorded as passed. Check the [CI workflow](https://github.com/89853647656health-sketch/arsenal-bridge/actions/workflows/ci.yml) for the actual GitHub Actions result.

## Installation

The package currently provides only the initial policy foundation. It is not yet a runnable MCP gateway or sandbox.

```bash
git clone https://github.com/89853647656health-sketch/arsenal-bridge.git
cd arsenal-bridge
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Quick Start

Run the current unit tests:

```bash
pytest -v
```

At this stage, the tests cover only the basic tool-authorization function. They do not verify process isolation, MCP behavior, network defenses, or sandbox security.

## Roadmap

- [x] Initialize the repository and publish the initial architecture and threat model.
- [x] Add the basic deny-by-default tool-authorization function.
- [x] Add unit tests for the initial authorization behavior.
- [x] Configure the initial CI workflow.
- [x] Add the ARSENAL.AI brand assets and Apache License 2.0 text.
- [ ] Implement argument-schema validation and policy decision tests.
- [ ] Build a hardened CLI worker with streaming output limits and process-tree termination.
- [ ] Implement filesystem confinement and symlink-safe operations.
- [ ] Implement MCP transport, authentication, authorization, and session handling.
- [ ] Add connection-time SSRF defenses and controlled network egress.
- [ ] Separate network integration workers from local execution workers.
- [ ] Implement a restricted Code Mode worker.
- [ ] Add secret scoping, audit events, and deployment hardening.
- [ ] Complete independent security review and publish reproducible verification results.

## Security Disclosure

ARSENAL-BRIDGE is experimental and is not suitable for production use. Do not include credentials or personal data in public issues. Review [SECURITY.md](SECURITY.md) for the current vulnerability-reporting guidance. Private GitHub vulnerability reporting should be used when it is enabled for this repository.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. Contributions that affect execution, authorization, networking, secrets, or isolation must include appropriate tests and an explanation of their security impact.

## ARSENAL.AI Brand

The project is built by **ARSENAL.AI**.

**WHERE INTELLIGENCE BECOMES PEACE**

- [Brand usage and QR destination](docs/BRAND.md)
- [ARSENAL.AI website](https://arsenal-ai.onrender.com)

<div align="center">
  <img src="assets/arsenal-ai-qr.svg" alt="ARSENAL.AI website QR code" width="150" />
</div>

## License

This project is licensed under the [Apache License, Version 2.0](LICENSE).
