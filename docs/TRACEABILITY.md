# Security requirement traceability

Status values mean:

- **Verified** — the MVP has code and an automated test for the behavior described.
- **Partial** — a control exists, and the gap is stated. Do not treat it as done.
- **Not implemented** — no MVP control is claimed.

The local subprocess runner is a development executor. It is not a container boundary and production configuration refuses it.

| ID | Status | Code | Tests | Notes |
|---|---|---|---|---|
| SR-001 | Verified | `gateway/policy.py` `PolicyGuard`, `gateway/service.py` | `tests/test_sr001_default_deny.py` | Missing identity, grant, rule, or a failed evaluator denies. No runner call. |
| SR-002 | Verified | `gateway/identity.py` | `tests/test_sr002_authentication.py` | Local HMAC verifier. Not an external IdP. Tokens are single-use via `jti`. |
| SR-003 | Verified | `gateway/api.py`, `gateway/service.py` | `tests/test_sr003_agent_boundary.py` | Agent principals cannot change grants, policy, tools, or approvals, even with admin scopes. |
| SR-004 | Verified | `gateway/policy.py` `server_context` | `tests/test_sr004_policy_context.py` | Tenant, principal, and risk come from the token and tool registry. Limits cannot be raised. |
| SR-005 | Verified | `gateway/policy.py` | `tests/test_sr005_fail_closed.py` | Unknown effects, timeouts, empty versions, and the OPA adapter deny. |
| SR-006 | Verified | `gateway/tickets.py` `ExecutionTicket` | `tests/test_sr006_execution_ticket.py` | Signature, tenant, audience, expiry, and single-use id. |
| SR-007 | Verified | `gateway/approvals.py`, `gateway/service.py` | `tests/test_sr007_approval.py` | Class C/D require a different approver. Class D requires a policy administrator. Altered requests, expiry, replay, and policy-version changes deny. |
| SR-008 | Verified | `gateway/idempotency.py`, `gateway/service.py` | `tests/test_sr008_idempotency.py` | Same key and digest run once. A different digest conflicts. Keys are scoped by tenant and principal. |
| SR-009 | Not implemented | — | — | The MVP does not automatically retry. Uncertain external side effects and reconciliation are not built. |
| SR-010 | Verified | `gateway/audit.py`, `gateway/service.py` | `tests/test_sr010_audit_before_dispatch.py` | Intent is appended before `runner.start`. An audit failure does not dispatch. Live PostgreSQL crash tests are not included. |
| SR-011 | Partial | `gateway/audit.py` | `tests/test_sr010_audit_before_dispatch.py` | Records include actor, tenant, tool, execution id, policy, digest, limits, and outcome. Raw arguments and a canary value are absent. Not every output channel is scanned. |
| SR-012 | Partial | `gateway/audit.py`, `gateway/audit_schema.sql` | `tests/test_sr010_audit_before_dispatch.py` | Memory hash chain and insert-only SQL. No live tamper-evident database test. |
| SR-013 | Not verified | `gateway/runner.py` | — | Development co-locates the runner in a child of the gateway process. Production refuses that runtime, and the container launcher fails closed. |
| SR-014 | Partial | `gateway/isolation.py` | `tests/test_isolation_profiles.py` | Rootless, read-only, `cap_drop: ALL`, `no-new-privileges`, and tmpfs options are specified. No running container is inspected. |
| SR-015 | Partial | `gateway/launch_limited.py` | `tests/test_sr027_runtime_limits.py` | The local child enters a network namespace with no route. There is no egress proxy for an allowed destination. CI clears Ubuntu's AppArmor restriction on unprivileged user namespaces so that test can run. |
| SR-016 | Verified | `gateway/runner.py`, `gateway/launch_limited.py`, `gateway/catalog.py` | `tests/test_sr016_cli_launch.py` | Registered inode, argv list, `shell=False`, fixed cwd, and an environment that does not inherit parent secrets. |
| SR-017 | Verified | `gateway/catalog.py` | `tests/test_sr017_argument_schema.py` | Schema and forbidden combinations. A rejected argument does not start the tool. |
| SR-018 | Verified | `gateway/workspace.py` | `tests/test_sr018_filesystem.py` | `openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`. Hard links (`nlink != 1`), symlinks, `..`, and absolute paths are denied. Fail closed if `openat2` is missing. The local child is not a filesystem sandbox. |
| SR-019 | Not implemented | — | — | No mount isolation of host paths from the local child. |
| SR-020 | Not implemented | — | — | Archive extraction is not implemented. |
| SR-021 | Not implemented | — | — | No egress proxy. The local child has no route, which is not the same control. |
| SR-022 | Not implemented | — | — | No redirect or DNS-rebinding proxy. |
| SR-023 | Partial | `gateway/runner.py`, `gateway/audit.py` | `tests/test_sr010_audit_before_dispatch.py`, `tests/test_sr016_cli_launch.py` | Parent secrets are not copied into the child environment or the audit record. There is no broker and no full canary scan of every channel. |
| SR-024 | Not implemented | — | — | No secrets broker. |
| SR-025 | Not implemented | — | — | No downstream connector. Inbound tokens are not forwarded because there is no connector. |
| SR-026 | Verified | `gateway/runner.py` | `tests/test_sr026_bounded_streams.py` | Chunk callback total and retained stdout/stderr stay within the cap, and truncation is flagged. |
| SR-027 | Partial | `gateway/launch_limited.py`, `gateway/runner.py`, `gateway/isolation.py` | `tests/test_sr027_runtime_limits.py` | Tested locally: wall clock, CPU rlimit, address-space rlimit, file-size rlimit, pid rlimit, output cap, and no network route. Container cgroup limits are specified and not executed. |
| SR-028 | Verified | `gateway/runner.py` `signal_tree` | `tests/test_sr028_cancel_process_tree.py` | SIGKILL of the child, a grandchild that called `setsid`, and the process group when the child is the leader. |
| SR-029 | Not implemented | — | — | Body size is limited on the HTTP boundary. Queue and rate limits are not. |
| SR-030 | Partial | `gateway/policy.py` | `tests/test_sr004_policy_context.py` | Tool arguments cannot change risk, tenant, or policy. No prompt-injection corpus. |
| SR-031 | Not implemented | — | — | Skills are not loaded. |
| SR-032 | Partial | `gateway/idempotency.py`, `gateway/service.py` | `tests/test_sr008_idempotency.py` | Idempotency and cancellation are tenant-scoped. There is no full IDOR corpus. |
| SR-033 | Partial | `gateway/api.py` | `tests/test_sr003_agent_boundary.py` | Admin routes are separate from agent routes. No CSRF UI and no MFA. |
| SR-034 | Partial | `gateway/audit.py`, `gateway/main.py` | `tests/test_sr010_audit_before_dispatch.py` | Audit stores digests rather than raw arguments. Metrics are not emitted. Access logs are disabled. |
| SR-035 | Not implemented | `pyproject.toml` | — | Direct dependencies are version-bounded. No lockfile, SBOM, or signed release. |
| SR-036 | Partial | `.github/workflows/ci.yml` | — | Workflow permission is `contents: read`. No signing credentials are present. No adversarial CI test. |
| SR-037 | Verified | `gateway/config.py`, `gateway/main.py` | `tests/test_sr037_startup.py` | `ARSENAL_ENV` is required. Development and test refuse non-loopback binds, public production settings refuse the local runner and the memory audit. |
| SR-038 | Partial | `docs/TRACEABILITY.md`, `README.md` | — | This table is the claim map. Unlisted behavior is not claimed. |
| SR-039 | Not implemented | — | — | No stable release and no independent review record. |
