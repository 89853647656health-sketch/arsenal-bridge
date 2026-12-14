# Architecture

**Status:** target architecture, not a description of fully implemented behavior.

## Logical components
1. Agent-facing interface - authenticated entry point for supported MCP clients.
2. Protocol gateway - validates protocol messages, sessions, schemas, and request limits.
3. Policy decision point - evaluates identity, tool, operation, arguments, workspace, and risk context.
4. Integration workers - connect to approved MCP servers with narrowly scoped credentials and network egress.
5. Execution workers - run approved local operations in a separate, constrained isolation boundary.
6. Audit pipeline - records security-relevant metadata while redacting secrets and minimizing personal data.

## Request lifecycle
Agent -> Authentication -> Protocol validation -> Policy decision -> Isolated worker -> Output validation and redaction -> Agent.

A request must fail closed if identity, policy, worker isolation, or required validation is unavailable.

## Separation of trust
Network-capable integration workers and local execution workers use separate service identities, filesystem mounts, credentials, and network policies. The gateway must not forward its full environment or secrets into arbitrary workloads.

## Design constraints
- Deny by default.
- Explicit tool and operation permissions.
- Typed arguments; no arbitrary shell interpolation.
- Bounded input, output, execution time, and resource consumption.
- No implicit trust in tool output or agent-provided instructions.
- Reproducible builds and pinned dependencies for release artifacts.

Implementation diagrams will be added as components become real and are tested.
