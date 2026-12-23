# Architecture

Averoft Gate sits inline at the **tool execution boundary** between AI agents (or MCP clients) and business systems.

## Request Evaluation Precedence

Every `POST /v1/evaluate` and `POST /mcp` (`tools/call`) request executes in deterministic order:

1. **Authentication & Scope Check** — Validates JWT, scoped `ag_live_...` API token, or break-glass admin key (unless running explicit `demo` mode). Enforces route-level scope (`evaluate` / `mcp`) and tenant isolation.
2. **Idempotency Replay** — Returns cached response if `idempotency_key` was already evaluated for the tenant.
3. **Kill Switch (`frozen_agents`)** — Instant `deny` (`kill-switch-active`). Cannot be bypassed by Break-Glass grants or allow rules.
4. **Stateless MRTR Continuation Token** — If `continuation_token` is present, verifies HMAC-SHA256 signature against all keys in `GATE_SECRET_KEYS`, checks expiry, and verifies exact match on `agent_id`, `tool`, `tenant_id`, and canonical JSON SHA-256 hash of `arguments`.
5. **Velocity Rate Limiter** — Sliding-window per-`(tenant, agent, rule)` circuit breaker preventing runaway loops.
6. **Break-Glass Temporary Grants** — Checks active, non-revoked time-bound grant (audited override; never overrides Kill Switch).
7. **Stateful Segregation of Duties (SoD)** — Queries the per-tenant `action_ledger` to prevent the same actor/session from executing conflicting actions on the same resource.
8. **Static Priority YAML Rules + Rolling Cumulative Spend Caps** — Both are evaluated and the **strictest** outcome wins (`deny` > `require_approval` with higher `quorum` > `allow`).
9. **Redaction & Hash-Chained Audit Write** — Strips sensitive keys and custom regex PII patterns, appends event linked to `prev_hash` in SQLite WAL, and optionally forwards to SIEM/webhooks/ChatOps.
