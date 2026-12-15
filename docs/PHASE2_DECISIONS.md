# Phase 2 decisions

These decisions resolve the open items in `ARCHITECTURE.md` section 10 for the MVP core. They are not a claim that the corresponding production controls are finished.

| Architecture section 10 item | MVP decision |
|---|---|
| MCP protocol revision and SDK | Not in this phase. No MCP adapter is shipped. |
| Policy engine | Declarative YAML/JSON rules behind `PolicyGuard`. `OpaRegoEvaluator` is a fail-closed adapter boundary and does not call a network service. Bundle signing, rollout, and rollback are not implemented. |
| Worker runtime | Baseline profile is rootless Docker (`read_only`, `cap_drop: ALL`, `no-new-privileges`, tmpfs `noexec,nosuid`, internal network, non-root user). High-risk profile uses the same controls with the gVisor runtime name `runsc`. Neither runtime is started in tests or by the MVP launcher. |
| Local development | `ARSENAL_ENV=development` or `test` is required. Those modes bind loopback only and may use the local subprocess runner. Production refuses that runner and refuses an in-memory audit store. |
| Audit | Append-only store interface. The execution-intent event is written before dispatch. PostgreSQL DDL revokes update and delete. Tests do not require a live server. Crash acknowledgement and reconciliation remain open. |
| Identity | Local HMAC tokens checked for issuer, audience, signature, expiry, scopes, tenant, session, and `jti` replay. Not an external OIDC deployment. One process key can forge tokens if the process is compromised. |
| Secrets backend | Not implemented. The runner does not inherit the parent environment. |
| Retention and tenancy | Tenant id is part of authorization, tickets, and idempotency. Retention periods are not set. |
| Host baseline | Tests assume Linux with `openat2` and unprivileged user/network namespaces. If `openat2` is unavailable, file reads fail closed. |

No item above is a security guarantee beyond the tests named in `docs/TRACEABILITY.md`.
