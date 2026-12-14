# Authorization and Risk Matrix

**Status:** DRAFT — Phase 1 artifact for T0064; requires A00 review and approval.
**Date:** 2026-12-14
**Purpose:** Define minimum authorization inputs, risk classification and approval boundaries. This is a proposed baseline, not an implemented policy.

## 1. Mandatory decision inputs

Policy evaluation must consume a server-constructed record containing at least:

| Field | Source / validation |
|---|---|
| `principal_id`, `principal_type` | Verified identity provider / service identity; never trust caller-supplied identity claims without token validation |
| `agent_id` | Registered agent identity bound to the authenticated principal and tenant |
| `tenant_id` | Authenticated context; check object ownership on every resource lookup |
| `session_id` | Server-managed session; active, unexpired, revocable |
| `tool_id`, `tool_version`, `operation_id` | Immutable registered catalog entry |
| `arguments_digest`, `resource_scope` | Canonicalized validated request; secrets excluded from digest representation where needed but exact execution binding preserved |
| `risk_class` | Registry/policy-derived; caller cannot lower it |
| `requested_scopes`, `effective_grants` | Server-side grant store; least privilege |
| `approval_reference` | Trusted control-plane record bound to exact digest; absent until valid approval |
| `limits` | Policy/tool profile maxima; agent can request lower values only |
| `network/filesystem capabilities` | Tool registration and enforced runtime policy; not model instructions |
| `policy_version`, `issued_at`, `expires_at` | Trusted policy/runtime metadata |
| `idempotency_key`, `execution_id` | Server-created or validated against tenant/principal/request digest |

The engine returns one of `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`, plus policy version and a stable, non-sensitive reason code. Human-readable error detail must not expose secrets or internal topology.

## 2. Risk classes and default handling

| Class | Description and examples | Default policy | Required safeguards |
|---|---|---|---|
| **A — Low** | Read-only access to explicitly granted, non-sensitive resources; local bounded metadata lookup | Allow only if principal, tenant, resource and scope match | Strict schema, size/rate limits, audit decision and outcome; data minimization |
| **B — Medium** | Temporary-file creation, bounded computation, non-persistent transformations, read-only API fetch through approved egress | Allow only if tool/resource policy matches; deny network by default | Isolated worker; quotas; bounded output; no general secrets; cleanup; audit |
| **C — High** | Persistent data mutation, sending messages, modifying settings, external writes or transactions that can be compensated | `REQUIRE_APPROVAL` by default; any automatic grant must be narrowly documented and explicitly approved by A00 | Separate human authorization, action-bound approval, revalidation at dispatch, idempotency/reconciliation, detailed audit |
| **D — Critical** | Deletion, permission/identity changes, infrastructure control, financial or irreversible operations | `REQUIRE_APPROVAL`; no model-only authorization and no broad standing grant by default | Explicit informed approval by authorized role; independent authority check; step-up auth where applicable; single-use action-bound grant; rollback/compensation plan where technically available; enhanced monitoring and audit |

Risk is assigned at the tool operation and resource level from a controlled registry. The effective risk is the highest applicable classification across tool, requested action, data sensitivity and side effect. A tool result or agent cannot downgrade risk.

## 3. Role and capability matrix (proposed)

Legend: **Y** permitted within explicit scope; **N** not permitted; **A** requires separate approval and/or dedicated workflow. Actual role names and identity source are open decisions.

| Capability | Agent principal | End user | Tool/connector service | Policy administrator | Security auditor | Platform operator |
|---|---:|---:|---:|---:|---:|---:|
| Discover tools available to its tenant/session | Y | Y | N | Y | Y | Y |
| Invoke an operation within current grant | Y | A | N | N | N | N |
| Approve its own high/critical request | N | A* | N | N | N | N |
| Register/change tool definitions | N | N | N | A | Y (read) | A (deployment only) |
| Change policy/grants | N | N | N | A | Y (read) | N (runtime) |
| Retrieve secret value | N | N | N | N | N | N |
| Request scoped credential for an execution | N | N | Y** | N | N | N |
| Read audit records | N | scoped user view only | N | scoped | Y | scoped operational metadata |
| View/redact result payload | scoped | scoped | operation-local | N by default | N by default | N by default |
| Cancel own execution | Y | Y | operation-local | Y | N | A |
| Disable a tool / revoke a grant | N | N | N | A | N | A (emergency only, audited) |

`A*` End user can approve only when the request is permitted by the configured separation-of-duties rule; critical operations may require a different approver.
`Y**` Connector can request a scoped credential only with a valid one-time execution ticket; the broker validates tool, operation, audience, tenant, resource and expiry. The connector never receives arbitrary secret-manager access.

## 4. Approval lifecycle

1. Policy returns `REQUIRE_APPROVAL` with a stable request reference; no side effect is dispatched.
2. Control Plane authenticates approver and checks role, tenant, separation of duties and step-up requirements.
3. UI displays canonical operation, destination/resource, exact scope, side effects, data exposure, reversibility and expiry. It must not rely on model-supplied summary text.
4. Approval record binds to request digest, tool/version, operation, resource, tenant, requesting principal, approver, policy version, expiry and single-use nonce.
5. At dispatch, Security Gate rechecks all bindings and current policy. Any changed input, expired/revoked grant, policy change requiring re-evaluation or replay rejects the action.
6. Approval and execution outcomes are auditable. Failed/expired approvals are not reusable.

## 5. Denial conditions

Deny if identity is missing/invalid/expired/revoked; tenant or resource ownership is ambiguous; tool/operation is unregistered; schema or canonicalization fails; policy is unavailable/indeterminate; limits exceed policy; required approval is absent/invalid; execution ticket is stale/replayed; destination is blocked; required audit durability is unavailable; secret broker returns an invalid scope; or runtime isolation cannot be established.

## 6. Open authorization decisions

- Final role names and mapping to external identity provider claims.
- Separation-of-duties rules for self-approval, high-risk and critical actions.
- Whether any class C action can be pre-authorized for tightly scoped service accounts.
- Data sensitivity labels and how they affect risk escalation.
- Policy update signing, review, rollout and rollback authority.
- Emergency access/break-glass process, scope, maximum duration and post-event review.

These decisions require A00 approval and must be captured in versioned policy before production enforcement.
