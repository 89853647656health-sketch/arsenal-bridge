# ARSENAL-BRIDGE Architecture

**Status:** APPROVED by A00 as Design Baseline v0.1. Phase 2 records how the open decisions in section 10 were resolved for the MVP in `docs/PHASE2_DECISIONS.md`.
**Version:** 0.1
**Date:** 2026-12-14
**Scope:** Security architecture and trust boundaries. This document is a design proposal, not evidence that any component is implemented or secure.

## 1. Goals and non-goals

ARSENAL-BRIDGE mediates agent-initiated actions against explicitly registered tools and resources. Its security boundary must ensure that a compromised or manipulated agent cannot grant itself new authority, invoke unapproved capabilities, or escape the execution boundary.

The initial design targets a self-hostable, provider-neutral service, with MCP as a protocol adapter and separate adapters for CLI, code, APIs, and skills. Model output, tool output, skill content, and external data are untrusted inputs.

This document does not claim production readiness, complete MCP compatibility, a proven sandbox, or a final choice of isolation runtime. Such claims require implementation evidence and independent verification.

## 2. Architectural invariants

1. **Default deny:** absent, invalid, stale, or unavailable policy decisions reject the action.
2. **Authority is external to model content:** prompts, tool results, and skills cannot change identity, policy, grants, or approval state.
3. **Authorize the exact action:** decisions bind subject, tenant, session, tool/version, action, canonical arguments/resource, risk, limits, and policy version.
4. **Separate network from execution:** network-facing connectors do not share a privileged runtime with untrusted code/CLI workers.
5. **No ambient secrets:** workers receive no general-purpose credentials; scoped credentials are brokered only for explicitly authorized operations.
6. **Bounded resources:** limits are enforced while an operation runs, including output, memory, CPU, process count, storage, network and wall-clock time.
7. **Approval is explicit and bound:** approval is a short-lived, single-use grant bound to a canonical action digest and actor/session; edits to the action invalidate it.
8. **Audit is a security dependency:** execution does not start if a required durable audit-intent event cannot be recorded. Completion events are retried and reconciled.
9. **Cancellation is end-to-end:** cancellation reaches the worker process group/container and is reflected in state and audit.
10. **Security claims are evidence-based:** a feature is supported only when tests, configuration, and operational documentation demonstrate it.

## 3. Logical architecture

```text
 Agent / Admin
      | authenticated API (TLS; OAuth 2.1/PKCE where applicable)
      v
+------------------- Gateway Service -------------------+
| API & session boundary -> input validation -> router   |
+--------------------------+----------------------------+
                           | typed, authenticated RPC
              +------------+-------------+
              v                          v
       Policy Engine                 Audit Service
       ALLOW / DENY /                append-only events,
       REQUIRE_APPROVAL              redaction, export
              |                          ^
              +------------+-------------+
                           | authorized execution ticket
                  +--------+---------+
                  v                  v
        MCP Connector Service   Execution Control Service
        (network-facing)         (no arbitrary code execution)
          |          |                    |
          |          +--> Egress Proxy    +--> isolated worker broker
          |                                   | (one job / bounded lease)
          v                                   v
     external MCP/API                 CLI / Code Workers
                                      (no network by default)
                  Secrets Broker <--> scoped short-lived credentials
                  Control Plane  <--> admin-only config / approval UX
                  PostgreSQL / queue / ephemeral workspace storage
```

The diagram shows logical roles, not a commitment to one deployment topology. Security-sensitive services should have separate identities, credentials, network policies, and deployment units. A local development profile may co-locate components only if the limitation is explicit and cannot be mistaken for a hardened deployment.

### 3.1 Components and responsibilities

| Component | Responsibilities | Must not |
|---|---|---|
| Gateway Service | Authenticate callers; validate schemas and limits; create execution IDs; bind idempotency; route typed requests; enforce request lifecycle | Execute arbitrary code; hold broad tool secrets; make authorization decisions from model-provided claims |
| Identity/session layer | Verify issuer, audience, expiry, scopes, tenant and session state; revocation/replay controls | Forward inbound tokens to tools as credentials |
| Policy Engine | Evaluate immutable policy inputs; return `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`; expose policy version/reason code | Fail open, infer grants from prompts, or mutate policies from agent calls |
| Security Gate | Verify the policy decision and approval ticket match the exact request; enforce one-time execution ticket and limits | Accept stale/mismatched approval or bypass policy on retry |
| MCP Connector Service | Manage MCP client sessions, discover and invoke registered servers; validate protocol messages; isolate each connector identity | Execute local code; forward caller bearer tokens; let remote tool content alter policy |
| Execution Control Service | Create/terminate worker jobs; apply runtime profiles and limits; collect bounded streams | Run untrusted workload in Gateway or connector process |
| CLI adapter | Resolve registered executable by fixed identity; validate operation-specific argument schema; use structured argv and fixed cwd | Invoke a shell, accept arbitrary executable paths, or use user-controlled command strings |
| Code worker | Run code in ephemeral isolated workspace with resource and network restrictions | Share host namespaces, privileged capabilities, or unrestricted host mounts |
| Egress Proxy | Enforce destination/port/protocol policy at connection time; revalidate redirects and DNS/IP outcomes | Trust URL parsing alone or permit worker direct egress |
| Secrets Broker | Store/reference secrets; issue operation-scoped, short-lived credentials to authorized connector/proxy | Place secrets in prompts, general worker environments, audit payloads, or tool output |
| Audit Service | Record redacted, correlated, tamper-evident events and retention state | Store secret values or silently drop required audit events |
| Control Plane/Admin UI | Manage identities, tool registrations, policy versions, approvals, sessions and limits under separate admin auth | Share agent-facing credentials or expose administrative APIs to agents |
| PostgreSQL | Durable metadata, policy/config versions, sessions, idempotency and audit references | Be treated as the sole trust boundary; allow cross-tenant object access |
| Queue/cache (optional) | Bounded coordination and non-authoritative caches | Become authoritative for permissions, approvals, or secrets without integrity checks |

## 4. Request and execution lifecycle

1. **Authenticate:** verify token signature/issuer/audience/expiry/scopes, tenant binding, session status and replay controls. Reject invalid or indeterminate identity.
2. **Parse and validate:** enforce content-type, body size, schema, canonicalization, tool registration/version and operation-specific limits. Do not resolve user input into arbitrary executable paths.
3. **Create request identity:** issue unique execution ID and idempotency key; bind it to caller, tenant, session and request digest. Reuse of a key with a different digest is rejected.
4. **Policy decision:** evaluate complete, canonical context. On policy timeout, malformed response, unavailable engine, or unknown decision, fail closed. Record decision and policy version.
5. **Approval gate:** if required, create a pending approval showing a safe human-readable summary and exact action digest. No side effect occurs before a valid, unexpired, single-use approval binds to that digest.
6. **Audit intent:** durably record the authorized execution intent before dispatch. If audit durability cannot be established, do not dispatch.
7. **Dispatch:** issue a narrowly scoped execution ticket to the selected connector/worker. Ticket includes allowed tool/action, request digest, resource limits, expiry, and audience; it is single-use.
8. **Enforce runtime controls:** run the operation in its appropriate boundary. Apply time, CPU, memory, PID, disk, output and network limits during execution. Capture stdout/stderr incrementally with bounded buffers and truncation markers.
9. **Validate result:** validate result schema/size; redact known secrets; classify all external content as untrusted. Never treat result text as policy or approval.
10. **Finalize:** persist outcome, usage and trace links; release credentials; terminate worker and clean temporary data according to retention policy. On uncertain completion, mark the state indeterminate and require reconciliation rather than blindly retrying a side effect.

### 4.1 Retries, idempotency and cancellation

Retries are adapter-specific and disabled by default for non-idempotent operations. A retry must reuse the same execution identity and must not create a second side effect. The connector must declare idempotency semantics. Cancellation is best effort at protocol level but mandatory at the local worker boundary: kill the full process group/container, stop streams, revoke job credentials, and record final state. A timeout does not imply the external side effect was rolled back.

## 5. Deployment and trust boundaries

### 5.1 Trust zones

- **Z0 — Untrusted inputs:** model-generated requests, MCP/tool responses, files, web content, skills, CLI output, and other agent messages.
- **Z1 — Public/API edge:** authenticated but adversarial callers; rate-limited gateway ingress.
- **Z2 — Control plane:** admin identities, policy/configuration and approval workflows; separate routes and identity provider policy.
- **Z3 — Trusted control services:** policy, audit, broker and execution control; mutually authenticated service calls, narrow APIs and distinct service identities.
- **Z4 — Connector/egress zone:** outbound network connections to registered destinations; no worker privileges or host access.
- **Z5 — Worker zone:** ephemeral untrusted workloads with no direct egress by default, no secrets by default and constrained filesystem/process/resource access.
- **Z6 — Data zone:** metadata database, audit store, secrets backend and workspace storage; separate keys and access policies by data class.

Trust does not automatically flow across a zone boundary. Each crossing requires authenticated identity, schema validation, authorization, resource bounds and audit correlation.

### 5.2 Required isolation properties

Worker isolation must be verified against the actual runtime and host configuration. Baseline candidate: rootless containers/user namespaces, non-root UID, read-only root, private temporary workspace, no privileged mode, no host PID/network, minimal capabilities, seccomp, `no-new-privileges`, CPU/memory/PID/storage limits and AppArmor/SELinux when available. Worker egress is disabled unless explicitly routed through the egress proxy.

Docker alone is not a sufficient security claim. Higher-risk profiles must evaluate gVisor, Kata Containers or microVMs. Runtime choice is an open architecture decision pending compatibility, escape-resistance, operational complexity and performance testing.

### 5.3 Filesystem and network controls

Filesystem access uses directory handles / descriptor-relative operations and restrictive mounts rather than a `realpath` check alone. Reject traversal, symlink escape, hard-link surprises, unsafe archive members, decompression bombs and race-prone check-then-open flows. Source inputs are mounted read-only; temporary outputs are isolated and size-limited.

Egress policy is enforced where sockets are opened, not merely during URL parsing. Resolve and validate all A/AAAA results, bind connection to validated resolution, reject loopback/private/link-local/multicast/metadata addresses, constrain ports and schemes, and repeat checks after each redirect. DNS pinning/rebinding behavior, proxies and IPv4-mapped IPv6 require explicit tests. Workers have no direct egress route.

## 6. Identity, authorization and approval model

The authorization subject is a verified principal plus agent identity, tenant, session and delegated scopes. Tool registrations are immutable/versioned capability descriptions: operation, schema, risk, resource scope, filesystem/network grants, limits and approval requirement. Agents cannot register or change tools, policies, identities, secrets or their own grants.

Policy input is server-derived wherever possible. Agent-supplied fields are treated as requested intent, not authority. Decisions and execution tickets bind to a canonical request digest, policy version, expiry, tenant and audience. Tenant and object authorization are checked on every lookup to prevent IDOR and confused-deputy behavior.

Approvals for high/critical risk are performed in the authenticated control plane by an authorized human. Approval content is presented from canonical server-side request data; it is short-lived, single-use, action-bound and audited. Critical actions require a documented recovery/compensation path where possible. An approval does not waive runtime safety controls.

## 7. Data classification and retention

| Data class | Examples | Handling |
|---|---|---|
| Credentials | OAuth tokens, API keys, signing keys | Dedicated secret manager; encrypted; scoped issuance; never in prompts/logs/results; rotation/revocation |
| Sensitive user data | Files, tool arguments/results, personal data | Minimize; tenant-scoped; encrypt in transit/at rest; explicit retention and deletion |
| Security metadata | Policy versions, grants, approval state, execution IDs | Integrity-protected; access-controlled; durable audit references |
| Operational telemetry | Latency, status, resource usage | Redact identifiers where practical; bounded labels; avoid argument/result payloads |
| Ephemeral work data | Worker filesystem, temporary artifacts | Per-job isolation; quotas; cleanup policy; no unintended persistence |

Final retention periods, encryption/key ownership, backup and legal/privacy requirements are deployment decisions and must be set before production release.

## 8. Failure behavior

| Failure | Required behavior |
|---|---|
| Policy Engine unavailable/invalid | Deny protected operation; no fallback allow |
| Identity/revocation service unavailable | Deny new protected operation; existing session behavior must follow explicit short-lived cached policy, default deny |
| Audit intent cannot be durably recorded | Do not dispatch side effect |
| Secrets Broker unavailable | Fail operation; never use stale/shared fallback credential |
| Worker/connector timeout | Stop local execution; mark uncertain external side effects; no blind retry |
| Queue full/rate limit | Reject or defer with bounded response; never create unbounded in-memory work |
| Egress proxy unavailable | No direct worker egress fallback |
| Database unavailable | Reject operations requiring durable authorization, idempotency or audit state |
| Invalid/missing config or runtime hardening | Refuse startup or disable the affected capability |

## 9. Observability and audit

Each event carries a correlation/trace ID, execution ID, tenant and principal references, tool/version, action category, policy decision and version, approval reference, outcome, duration and resource usage. Payloads are minimized and redacted. No passwords, bearer tokens, secret headers or full secret-bearing payloads are logged. Audit storage should be append-only or tamper-evident with access separation, export and retention controls. OpenTelemetry traces and Prometheus metrics must use bounded-cardinality labels and must not include secrets or raw arguments.

## 10. Open decisions / approval gates

1. Exact MCP protocol revision(s), supported transports and SDK versions at implementation time; verify against official spec and interoperability tests.
2. Policy Engine deployment and language/runtime (OPA/Rego is the proposed default); define policy bundle signing, update and rollback.
3. Worker runtime by risk profile (rootless container baseline vs gVisor/Kata/microVM); complete comparative test before high-risk use.
4. Durable audit implementation and acknowledgment semantics, including outage behavior and reconciliation.
5. Identity provider/OAuth deployment, token lifecycle and admin MFA requirements.
6. Secrets backend adapter and key-management responsibility.
7. Data retention, tenant model, backup/restore and regional data requirements.
8. Supported host OS/kernel/container engine and minimum security configuration.
9. Whether local development may run a reduced topology, and how it is clearly prevented from being used as production.

No open decision may be silently treated as a security guarantee. A00 approval is required before the architecture is marked APPROVED and before transition to implementation gates.

## 11. Phase 1 exit criteria

- A00-approved architecture, threat model, security requirements and authority matrix.
- Named trust boundaries, data flows, threat actors, assumptions and residual risks.
- Traceable security requirements with verification evidence planned.
- Runtime, identity, policy, secrets, audit and deployment decisions either resolved or assigned owners and deadlines.
- No claim of implementation or production readiness without evidence.
