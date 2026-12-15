# Security Requirements and Verification Traceability

**Status:** APPROVED by A00 as Design Baseline v0.1.
**Date:** 2026-12-14
**Purpose:** Turn the ARSENAL-BRIDGE security principles into testable requirements. Implementation status is recorded in `docs/TRACEABILITY.md` and is not implied by this document.

## Requirement format

IDs `SR-###` are stable references for code, tests, reviews and release evidence. A requirement is complete only when its implementation, automated/manual evidence, and operational instructions are linked in the release evidence package. `TBD` items must be resolved or explicitly accepted before the relevant feature is enabled.

| ID | Requirement | Verification / required evidence | Priority |
|---|---|---|---|
| SR-001 | Every operation is denied unless an authenticated identity and explicit applicable policy grant are present. | Positive and negative authorization matrix tests; policy outage tests | P0 |
| SR-002 | Authentication validates issuer, audience, signature, expiry, scopes, tenant, session status and applicable replay protections. | Token matrix tests including wrong issuer/audience, expired, revoked, malformed and replayed tokens | P0 |
| SR-003 | Agents cannot create/modify identities, grants, policies, tool registrations, approval state or secret definitions. | API authorization tests for agent/admin route separation | P0 |
| SR-004 | Every decision uses server-validated principal, agent, tenant, session, tool/version, operation, canonical arguments/resource, risk, approval and limits. | Policy input contract tests and decision trace review | P0 |
| SR-005 | Policy decisions are exactly `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`; error, timeout, unknown schema or unavailable engine fails closed. | Unit and fault-injection tests | P0 |
| SR-006 | An execution authorization is bound to request digest, tenant, subject, audience, policy version, expiry and single-use ID. | Mutation, replay, cross-tenant and expiry tests | P0 |
| SR-007 | High/critical actions require separate authorized human approval; approval is action-bound, short-lived, single-use and audited. | Approval UX/API tests; altered request and replay tests | P0 |
| SR-008 | Every invocation has a unique execution ID and tenant-scoped idempotency key; same key with different request digest is rejected. | Concurrent duplicate and key-conflict tests | P0 |
| SR-009 | Non-idempotent operations are not automatically retried; uncertain side effects are represented explicitly and reconciled. | Crash/timeout integration tests | P0 |
| SR-010 | Required audit intent is durably recorded before side-effect dispatch; failure to record blocks dispatch. | Audit outage and crash-point tests | P0 |
| SR-011 | Audit records include actor/agent/tenant references, tool/action, execution ID, policy and approval references, outcome, duration, limits and refusal reason without secret values. | Schema and automated canary-secret scans | P0 |
| SR-012 | Audit storage resists unauthorized update/delete and supports retention, export, integrity verification and recovery. | Tamper, access-control, backup/restore and retention tests | P0 |
| SR-013 | Gateway and MCP connector processes never execute untrusted code/CLI payloads. | Architecture review; process/runtime boundary tests | P0 |
| SR-014 | Worker containers/runtimes are non-root, non-privileged, no host PID/network, minimal capabilities, read-only root, no-new-privileges and constrained by OS/runtime controls. | Effective configuration inspection and negative deployment tests | P0 |
| SR-015 | A worker has no network access by default; any allowed egress traverses the enforcement proxy and is authorized per operation. | Network namespace and packet-capture tests | P0 |
| SR-016 | CLI programs are selected from immutable registrations and launched with structured argv, fixed working directory and controlled environment; shell interpretation is prohibited. | Code review/static check and injection tests | P0 |
| SR-017 | Each CLI operation defines a schema for allowed arguments, values and dangerous combinations; executable allowlisting alone is insufficient. | Schema tests and adversarial argument corpus | P0 |
| SR-018 | File operations are confined using race-resistant descriptor-relative mechanisms; path normalization alone is insufficient. | Traversal, symlink, hard-link and TOCTOU tests | P0 |
| SR-019 | Workspace mounts are scoped, read-only where appropriate, and separated from temporary/persistent user data; host system/secret paths are unavailable. | Mount inspection and cross-boundary tests | P0 |
| SR-020 | Archive extraction blocks traversal, links/special files as appropriate, excessive expansion, file-count bombs and size overruns. | Zip Slip/decompression-bomb test corpus | P0 |
| SR-021 | Egress enforcement blocks loopback, private, link-local, multicast, metadata and other prohibited destinations at connect time. | DNS/IP matrix with IPv4, IPv6 and mapped-address cases | P0 |
| SR-022 | DNS validation is bound to the actual connection; each redirect is re-authorized and revalidated; prohibited schemes/ports are denied. | DNS rebinding and redirect integration tests | P0 |
| SR-023 | Secrets are not placed in model prompts, arbitrary worker environments, logs, traces or unredacted tool results. | Canary-secret end-to-end tests across every output channel | P0 |
| SR-024 | Secrets Broker issues credentials scoped by caller, tool, operation, audience and lifetime; access is revocable and separately audited. | Scope, TTL, wrong-audience and revoke tests | P0 |
| SR-025 | Inbound user tokens are never passed through as credentials to downstream services. | Connector integration tests and code review | P0 |
| SR-026 | Stdout/stderr are processed as bounded streams; output caps are enforced during execution and truncation is explicit. | Large-output stress test with memory measurement | P0 |
| SR-027 | Runtime limits (wall time, CPU, memory, PIDs, disk, output, network requests/concurrency) are enforced while work runs. | Stress/fork-bomb/timeout tests and runtime telemetry | P0 |
| SR-028 | Timeout/cancellation terminates the complete local descendant process tree and releases workspace/credentials. | Process-tree tests and post-cancel resource checks | P0 |
| SR-029 | Queue depth, concurrency, request rate, retries and response size are bounded; overload is rejected predictably. | Saturation and DoS tests | P0 |
| SR-030 | All external content including MCP results, files, skills, API data and CLI output is labeled and handled as untrusted; it cannot alter policy. | Prompt-injection and chained-tool regression suite | P0 |
| SR-031 | Skills load lazily, have origin/integrity/version metadata, and grant no permissions by virtue of content. | Tampered-skill and privilege-escalation tests | P1 |
| SR-032 | Cross-tenant object access is prevented on every API, cache, storage, workspace and audit query. | Tenant-isolation and IDOR tests/fuzzing | P0 |
| SR-033 | Admin access is separate from agent access and includes strong authentication, CSRF protection, least-privilege roles and auditable sensitive changes. | Admin API/UI security test suite | P0 |
| SR-034 | Telemetry excludes secrets and raw sensitive arguments/results; metrics use bounded-cardinality labels. | Trace/log schema review and secret scanning | P0 |
| SR-035 | Dependencies are pinned and license/CVE checked; releases include an SBOM and verifiable signature/provenance. | CI artifacts and independent verification instructions | P1 |
| SR-036 | CI uses least-privilege credentials; untrusted pull-request code cannot access release signing credentials. | Workflow permission review and adversarial CI test | P0 |
| SR-037 | Startup/deployment validation refuses security-critical unsafe configuration or clearly disables the affected capability. | Negative configuration tests | P0 |
| SR-038 | Every supported claim maps to executable test/configuration evidence; experimental and unsupported capabilities are labeled. | Release checklist and documentation review | P0 |
| SR-039 | Stable release is blocked by open critical/high security findings or missing independent review and A00 written approval. | Release workflow protection and signed approval record | P0 |

## Risk profile rule

Profiles may strengthen isolation but must not turn off `P0` controls. `Development` may use mock services or reduced topology only when it is clearly labeled non-production, cannot be mistaken for a hardened profile, and does not silently enable privileged execution or unrestricted egress.

## Traceability

Threats in `THREAT_MODEL.md` reference the matching requirement IDs by control topic. Implementation work should add explicit links from requirement IDs to source modules, tests, configuration and release artifacts. Unverified requirements remain `NOT IMPLEMENTED` or `NOT VERIFIED`; do not infer completion from a service starting successfully.
