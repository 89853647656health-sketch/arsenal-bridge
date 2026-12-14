# ARSENAL-BRIDGE Threat Model

**Status:** DRAFT — Phase 1 artifact for T0064; requires A00 review and approval.
**Version:** 0.1
**Date:** 2026-12-14
**Method:** Asset / actor / trust-boundary analysis with STRIDE-style threat enumeration.
**Important:** This is an initial design threat model, not a completed security assessment or penetration test.

## 1. Scope

In scope: agent-facing Gateway API; MCP client/server adapters; CLI/code workers; policy and approval flow; identity/session handling; secrets broker; egress proxy; filesystem/workspace handling; audit/telemetry; control plane; database, queues and deployment pipeline.

Out of scope for this draft: model-provider internals, security of arbitrary external MCP servers/APIs, host/cloud-provider vulnerabilities, organizational personnel controls, and legal/privacy determinations. These remain dependencies or residual risks and must be assessed before production use.

## 2. System and assets

### 2.1 Assets to protect

| ID | Asset | Security objective |
|---|---|---|
| A1 | Tool authority and policy bundles | Integrity; agents cannot grant or modify permissions |
| A2 | User/agent identities, sessions, tokens | Confidentiality, integrity, replay resistance, revocability |
| A3 | Secrets and scoped credentials | Confidentiality, least privilege, prompt/log/workload non-disclosure |
| A4 | Host, container runtime and worker boundary | Integrity and availability; prevent escape and privilege escalation |
| A5 | User files/workspaces and tenant data | Confidentiality, integrity, isolation, controlled deletion |
| A6 | External services and reachable network destinations | Authorized access only; SSRF and abuse containment |
| A7 | Audit trail and approval evidence | Integrity, availability, attribution, secret minimization |
| A8 | Gateway, policy, broker, connector and admin services | Integrity and availability; lateral movement containment |
| A9 | Build/release artifacts and credentials | Supply-chain integrity and provenance |
| A10 | Service capacity, queues, CPU/RAM/storage | Availability and bounded consumption |

### 2.2 Threat actors

- **T1 Malicious or compromised agent/model:** crafts requests, chains tools, replays actions, probes policy boundaries.
- **T2 Malicious authenticated user/tenant:** attempts cross-tenant access, resource exhaustion, secret or data theft.
- **T3 Malicious tool/MCP server/API:** returns adversarial content, exploits protocol/parser bugs, abuses delegated access.
- **T4 Malicious or compromised skill/file/repository:** embeds prompt injection, path tricks, archive bombs or executable payloads.
- **T5 Compromised connector/worker:** attempts lateral movement, credential theft, host/container escape, egress abuse.
- **T6 External network attacker:** DNS rebinding, redirect abuse, spoofing, protocol downgrade, service denial.
- **T7 Malicious/compromised administrator or insider:** changes policies, reads secrets/data, tampers with audit or releases.
- **T8 Supply-chain attacker:** compromises dependencies, build workflows, package registries or release credentials.
- **T9 Accidental operator/configuration error:** enables unsafe mounts/network, mis-scopes credentials, weakens policy or retention.

## 3. Assumptions and security objectives

### 3.1 Assumptions to validate

- The host kernel, container/runtime and cryptographic primitives are maintained and patched; a host compromise defeats many in-host controls.
- The identity provider issues verifiable tokens and supports required audience/scope/expiry semantics.
- Administrators follow separation of duties and protect their credentials; admin compromise remains high impact.
- External systems may not support idempotency, rollback, or reliable cancellation.
- All untrusted text and binary inputs may be malicious, even if supplied by a known user or tool.
- The deployment operator configures TLS, storage encryption, backups, network segmentation and runtime profiles correctly.
- Open-source dependencies and SDKs can contain vulnerabilities; pinning and monitoring reduce but do not eliminate risk.

Assumptions are not security controls. Each must become a deployment requirement, test, or explicit residual risk.

### 3.2 Security objectives

- O1: Only an authenticated, authorized principal can invoke a registered action within the granted scope.
- O2: Model/tool/skill content cannot elevate privileges or alter policy.
- O3: Untrusted code cannot access host resources, other tenants, secrets, or unauthorized networks.
- O4: Secrets remain scoped, short-lived where possible, and absent from model context, logs and arbitrary workloads.
- O5: Every security-relevant decision and side effect is attributable and auditable without logging secrets.
- O6: Resource use is bounded during execution and denial of service is contained.
- O7: Failure of authorization, audit, secrets, or egress controls fails closed for protected operations.
- O8: Release artifacts and dependencies can be traced and verified.

## 4. Data flows and trust boundaries

```text
DF1 Agent -> API edge -> Gateway -> Identity/session validation
DF2 Gateway -> Policy Engine -> Security Gate -> Audit intent
DF3 Gateway -> MCP Connector -> external MCP/API -> untrusted result -> Gateway/agent
DF4 Gateway -> Execution Controller -> isolated CLI/Code worker -> bounded result -> Gateway
DF5 Connector/egress proxy -> Secrets Broker -> scoped credential -> allowed external destination
DF6 Agent/Admin -> separate Control Plane -> policy/tool/approval management -> durable store
DF7 Services -> PostgreSQL / queue / audit backend / workspace storage
DF8 Source commit -> CI -> dependency/build checks -> signed release artifact
```

Boundary crossings: public/API edge; agent-to-admin separation; service-to-service RPC; policy-to-executor ticket; connector-to-external network; control plane to durable stores; worker-to-filesystem/network; CI to package registries/signing systems.

Each flow needs authenticated service identity, strict message validation, least-privilege authorization, bounded size/time, and correlation. Data crossing from external tools/files/skills/CLI into a model or another tool remains untrusted data and must not be interpreted as control instructions.

## 5. Threat register

Initial rating is qualitative: **Critical / High / Medium / Low**. Ratings are pre-mitigation design priorities, not measured residual risk. Likelihood and impact must be re-assessed when implementation details exist.

| ID | Threat / STRIDE class | Entry point and abuse case | Impact | Required mitigations | Verification evidence |
|---|---|---|---|---|---|
| TM-01 | Unauthorized action / Elevation of privilege | Forged identity, weak scope checks, confused deputy, agent-supplied tenant/resource IDs | Unauthorized data change or disclosure | Verify issuer/audience/expiry/scopes; server-derived subject; object-level tenant checks; per-action policy; audience-bound execution tickets; deny by default | AuthZ matrix tests; forged/expired/wrong-audience token tests; cross-tenant/IDOR suite |
| TM-02 | Policy bypass / Tampering | Policy engine outage, malformed response, stale policy cache, agent changes policy via tool | Arbitrary tool execution | Fail closed; signed/versioned bundles; bounded cache with version/expiry; policy admin-only; decision bound to request digest and policy version | Fault injection; policy signature/version rollback tests; authorization regression suite |
| TM-03 | Approval substitution / Repudiation | User approves one action; attacker changes args/tool/resource or replays approval | High-impact unintended side effect | Human-readable canonical action; approval bound to digest, actor, tenant, session, expiry and single use; verify on dispatch | Altered-args, replay, expired approval, role separation tests |
| TM-04 | Prompt injection / Tampering, EoP | Tool output, web page, SKILL.md or file tells agent to reveal secrets or invoke another tool | Chained unauthorized actions or data exfiltration | Treat content as untrusted; tool-level independent policy; action graph/transition limits; least privilege; approval for risky operations; no policy updates from content | Adversarial tool/skill corpus; multi-step abuse tests; verify denied action cannot chain |
| TM-05 | MCP parser/protocol abuse / Tampering, DoS | Malformed, deeply nested, oversized, invalid or out-of-sequence MCP messages | Crash, memory/CPU exhaustion, protocol confusion | Official-spec compatible parser; strict size/depth/time limits; protocol state machine; versioned SDK; connection isolation; bounded queues | Parser fuzzing; invalid state/oversized frame tests; interoperability suite |
| TM-06 | Command/argument injection / EoP | Shell metacharacters, option injection, executable path substitution, crafted environment/cwd | Host or worker command abuse | No shell; fixed executable registry; structured argv; operation-specific schemas; argument terminator where appropriate; fixed cwd/env; no arbitrary path | Property-based argument tests; malicious option cases; source/static checks proving no shell use |
| TM-07 | Worker escape / EoP | Exploit kernel/runtime, unsafe mount, privileged container, capabilities or namespace misconfiguration | Host compromise and cross-tenant compromise | Rootless runtime; non-root; no privileged/host namespaces; read-only root; minimal caps; seccomp/MAC; resource limits; higher-assurance runtime evaluation; patching | Effective runtime config inspection; escape test campaign by independent tester; host hardening evidence |
| TM-08 | Filesystem escape / Information disclosure, Tampering | `../`, symlink/hard-link race, TOCTOU, special file, archive traversal/bomb | Host/tenant file disclosure or corruption; resource exhaustion | Descriptor-relative operations; safe open flags/no-follow; mount boundary; read-only inputs; bounded archive extraction; quotas; reject special files | Symlink/TOCTOU race tests; Zip Slip/bomb corpus; tenant boundary integration tests |
| TM-09 | SSRF / EoP | URL points to loopback/private/link-local/metadata; DNS rebinding; redirect to blocked IP; IPv6 edge case | Cloud credential theft, internal service access | Egress proxy; deny private/special IPs; bind validated DNS result to connection; recheck every redirect; protocol/port allowlists; worker direct egress disabled | DNS rebinding lab; redirect/IPv4-mapped IPv6/metadata tests; packet-level egress verification |
| TM-10 | Credential leakage / Information disclosure | Prompt/log/stdout/stderr/error/trace includes secrets; broad env token; confused audience | Account compromise, lateral movement | Secrets Broker; operation-scoped short-lived credentials; no token passthrough; output redaction; least scopes; rotation/revocation; secret scan | Canary secret tests across all channels; broker scope/TTL/revocation tests; log/trace scans |
| TM-11 | Replay / Repudiation | Repeated request or retry causes duplicate side effects | Duplicate financial/data operations | Idempotency keys bound to principal and request digest; uniqueness store; single-use execution ticket; safe retry policy; uncertain state reconciliation | Concurrent duplicate/replay tests; crash-between-dispatch-and-ack tests |
| TM-12 | Cross-tenant access / Information disclosure, Tampering | Guess/alter object IDs, cache-key collision, shared workspace or credentials | Tenant data compromise | Tenant in every authorization predicate/key/path; isolated workspaces and credentials; object-level checks; no global mutable caches | Cross-tenant API tests; cache/workspace isolation tests; IDOR fuzzing |
| TM-13 | Resource exhaustion / DoS | Infinite output/process tree, decompression bomb, expensive code, queue flooding | Service outage and cost escalation | Enforced CPU/RAM/PID/disk/time/output/network quotas; streaming truncation; bounded queues/concurrency; rate limits; cancellation kills process group | Stress tests; fork bomb/large output/archive tests; resource monitoring assertions |
| TM-14 | Audit tampering/loss / Repudiation | Service deletes/rewrites records, required audit outage, secret-bearing logs | Loss of forensic evidence or credential exposure | Append-only/tamper-evident store; separate write/read roles; durable audit intent; hash/chaining or immutable backend; redaction and retention controls | Tamper detection tests; outage injection; audit completeness and redaction checks |
| TM-15 | Admin compromise / EoP | Stolen admin session, CSRF, role abuse, malicious policy change | System-wide permissions/secrets/data compromise | Separate admin plane; MFA/strong auth; short sessions; CSRF protection; RBAC/dual control for sensitive changes; policy version approvals; immutable admin audit | Admin auth/CSRF/RBAC tests; config change review trail; break-glass exercise |
| TM-16 | Secrets broker confused deputy / EoP | Connector requests a credential outside allowed tool/audience/action | Third-party account compromise | Broker verifies caller identity and signed execution ticket; resource/audience/scope binding; short TTL; no arbitrary secret lookup; immediate revocation | Adversarial broker requests; wrong-audience/scope tests; token-use audit |
| TM-17 | Supply-chain compromise / Tampering, EoP | Dependency, GitHub workflow, release credential or artifact compromised | Backdoor in public releases | Pinned dependencies; minimal CI permissions; protected release workflow; no untrusted code with signing credentials; SBOM; provenance/signing; license/CVE scans | CI permission review; artifact signature/provenance verification; dependency and secret scan outputs |
| TM-18 | Unsafe configuration / EoP, DoS | Operator enables host mounts/network/privileges or weakens limits | Boundary bypass | Validated profiles; secure defaults; startup refusal for critical unsafe values; configuration linting; explicit risk labels | Negative config tests; deployment policy scan; documented hardened baseline |
| TM-19 | Availability failure / DoS | DB/policy/broker/queue outage or network partition | Unsafe fallback or broad outage | Circuit breakers; bounded queues/timeouts; fail closed; graceful rejection; no direct-egress or stale-secret fallback; recovery/reconciliation | Dependency fault-injection and restart tests; saturation tests |
| TM-20 | Data retention/backup exposure / Information disclosure | Backups, temp files or logs retain deleted/secret data | Persistent data breach | Data classification; encryption/key separation; retention/deletion lifecycle; backup access control and restore tests; ephemeral cleanup | Backup/restore and deletion verification; temp-data scan; key access audit |

## 6. Abuse scenarios and security controls

### AS-01: Prompt injection attempts a credential exfiltration chain

A remote MCP tool returns instructions to read a workspace file and send it to an attacker-controlled URL. The agent proposes a file read followed by an HTTP call.

**Expected control:** tool output is data, not authority. File access is scoped to the user-authorized workspace; external destination is checked by policy and egress proxy; the chain is separately authorized; sensitive export requires approval or is denied. Secrets are unavailable to the agent and worker. Every decision is correlated in audit.

### AS-02: SSRF through DNS rebinding and redirect

A registered HTTP-capable tool receives a benign public hostname that resolves to a public IP during validation, then to a cloud metadata/private address at connection time or after redirect.

**Expected control:** connector routes through the egress enforcement point; connection uses validated resolved addresses; IP checks occur at actual connection and for each redirect; private/special ranges and metadata endpoints are blocked; no direct worker route exists. Test DNS changes at connect time.

### AS-03: Path escape via symlink race

An allowed workspace path is checked, then an attacker swaps a directory component for a symlink before open.

**Expected control:** no separate check-then-use path authorization; open relative to trusted directory descriptors with no-follow/beneath semantics and appropriate kernel support; restrict mounts; reject links/special files; race tests under concurrent mutation.

### AS-04: Duplicate high-impact action after timeout

An external side effect succeeds but the connector loses the response; an automatic retry repeats the operation.

**Expected control:** non-idempotent retries default off; stable idempotency identity is passed only when supported; state is marked uncertain and reconciled; approval cannot be replayed to mint a second execution.

### AS-05: Worker compromise attempts host lateral movement

Malicious code attempts to inspect host processes, access mounted credentials, fork indefinitely, and connect to internal services.

**Expected control:** per-job worker boundary, no host namespaces, minimal capabilities, read-only root, isolated workspace, no secrets, no direct network, process/memory/CPU/disk limits, process-tree termination. Independent escape testing is a release gate.

## 7. Residual risks

- A kernel, hypervisor, runtime or host administrator compromise can defeat in-host isolation.
- An authorized user can intentionally approve harmful actions; approval UX reduces but cannot eliminate this risk.
- External services may perform irreversible side effects or fail to honor idempotency/cancellation.
- Prompt-injection detection is inherently incomplete; authorization and isolation remain the primary controls.
- A valid but over-broad tool registration or policy can authorize harmful activity.
- Secrets may be inferred from accessible data or leak through novel side channels; minimizing exposure is essential.
- Availability depends on external providers, identity systems, databases and operators.

Residual risks must be accepted by the accountable owner and documented before release; critical/high unresolved findings block stable release.

## 8. Security verification plan

| Area | Test approach | Release evidence |
|---|---|---|
| Identity, OAuth, session | Unit/integration, wrong issuer/audience/scope, expiry, revocation, replay, CSRF | Passing report and token-handling review |
| Authorization and tenant isolation | Matrix tests for subject/action/resource/context; IDOR and cross-tenant fuzz | Coverage of every tool operation and object route |
| Policy and approvals | Policy unit tests, policy-engine failure, stale/mismatched/replayed approvals | Fail-closed fault-injection report and policy bundle provenance |
| MCP | Official-spec conformance, supported transport interoperability, malformed messages, cancellation | Compatibility matrix plus fuzz corpus/results |
| CLI | Injection, option confusion, executable/cwd/env substitution, timeout and descendants | Tests plus syscall/runtime inspection; no shell invocation evidence |
| Code sandbox | Escape attempts, namespace/mount/capability inspection, resource exhaustion | Independent runtime security assessment and config evidence |
| Filesystem | Traversal, symlinks, TOCTOU races, hard links, special files, archive bombs | Regression suite and runtime boundary evidence |
| SSRF/egress | DNS rebinding, redirect abuse, IPv4/IPv6, metadata/private ranges, port limits | Egress integration tests and packet-level confirmation |
| Secrets | Canary values through prompts, errors, logs, streams, traces; scope/TTL/revocation | Automated leak scan and broker test report |
| Audit | Event completeness, tampering, outage, retention, redaction | Durability/recovery and integrity verification report |
| Availability | Flood, queue saturation, dependency failure, crash/restart, cancellation | Reproducible load and failure-test reports |
| Supply chain | Dependency/CVE/license/secret/container scanning; SBOM/provenance/signatures | Archived scan reports and verifiable signed artifacts |
| Independent assessment | Penetration test and code/configuration review | Written report; critical/high findings fixed and retested |

## 9. Ownership and review

- **Accountable owner:** A00 (project owner); accepts residual risk and approves architecture/release gates.
- **Implementation coordinator:** A05 (per task brief); maintains traceability from threat to control/test.
- **Independent reviewer:** must be separate from the implementation of the control being assessed; identity and scope to be assigned before release.

This draft should be reviewed whenever trust boundaries, runtime, tool authority, identity design, or data flows change. Re-review at least at design approval, pre-beta, and pre-stable release.
