# Threat Model

**Status:** initial working document; not a completed security assessment.

## Scope
ARSENAL-BRIDGE is intended to mediate actions initiated by AI agents and executed through MCP integrations, command-line tools, or external services.

## Assets
- Host and container integrity.
- User and service credentials.
- Files outside explicitly assigned workspaces.
- Internal network services and metadata endpoints.
- Integrity of tool inputs and outputs.
- Audit records and policy configuration.

## Adversaries and failure modes
- Malicious or compromised agent.
- Hostile or compromised MCP server.
- Prompt-injected content returned by a tool.
- Malicious repository or workspace content.
- Compromised dependency or container image.
- Accidental operator misconfiguration.

## Principal threats and required controls

| Threat | Required control |
|---|---|
| Arbitrary command execution | No general-purpose shell; operation-level allowlists and typed arguments |
| Path traversal and symlink escape | Descriptor-based path handling plus OS/container isolation |
| SSRF and DNS rebinding | Validate destinations at connection time; block private, loopback, link-local and metadata ranges; control redirects and egress |
| Secret exfiltration | Credential scoping, sanitized environments, output redaction, no secrets in worker containers |
| Resource exhaustion | Streaming output caps, process-tree termination, CPU/memory/PID/disk limits and hard timeouts |
| Cross-tool privilege escalation | Separate workers and network policies by trust class |
| Audit tampering or leakage | Structured minimal events, restricted write path, secret and personal-data minimization |

## Security boundaries
Network-facing MCP connectors and local command-execution workers must not share an unrestricted security context. A single shared container or broad executable allowlist is not an acceptable isolation boundary.

## Assumptions and limitations
Container isolation is defense in depth, not a substitute for host hardening or stronger sandboxing where required. DNS validation alone does not prevent rebinding unless enforcement is bound to the actual connection. Path canonicalization alone does not eliminate time-of-check/time-of-use races.

## Open questions
- Supported MCP protocol revisions and transport matrix.
- Supported operating systems and container runtimes.
- Whether stronger isolation such as gVisor or microVMs is required for particular profiles.
- Authentication, tenancy, and authorization model.
- Audit retention and privacy requirements.

Revise this document alongside implementation and obtain independent review before making production security claims.
