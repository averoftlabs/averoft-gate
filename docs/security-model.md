# Security Model

## Authentication & Authorization
- **Secure by default:** `GATE_AUTH_REQUIRED=true` is mandatory unless `GATE_DEMO_MODE=true` is explicitly set (or invoked via `averoft-gate demo` bound to `127.0.0.1`).
- **Signing keys:** Loaded from `GATE_SECRET_KEYS` (comma-separated for zero-downtime key rotation). Index `0` signs; all keys verify. Startup refuses missing keys, keys shorter than 16 characters, and known placeholder strings.
- **Local users:** Passwords hashed using stdlib `scrypt` (`N=16384, r=8, p=1`) with per-user 16-byte random salt and constant-time comparison.
- **API tokens:** Generated with `ag_live_` prefix and stored strictly as SHA-256 hashes. Every token is bound to a single `tenant_id`, a list of `roles`, and a list of `scopes` enforced on every route.
- **RBAC:** Approval decisions verify the authenticated user, API token, or mapped ChatOps reviewer holds one of the approval's `required_roles`. Policy edits, Kill Switch, Break-Glass, user management, and token issuance require privileged roles *and* matching scopes.
- **Agent Identity & Delegated-Operator Authorization:** API tokens bind strictly to registered agents (`bound_token_id` / `bound_agent_id`). JWT users acting directly resolve to `user:<id>`; acting as a registered agent requires matching role *and* membership in `authorized_operators` (when configured). Arbitrary unregistered `agent_id` claims are rejected (`403`, logged as `unregistered-agent-id`).
- **Fail-Closed Transaction Ceilings:** `max_tx_amount` must be a finite positive number (never `Infinity`/`NaN`). Monetary tools missing their amount field, or passing malformed/non-finite/negative/boolean amounts, fail closed with HTTP `403`.
- **Explicit Administrative Override:** `admin_key` and `platform_admin` bypasses emit an `admin_identity_override` (`rule_id=admin-override`, `severity=high`) audit event whenever asserting an `agent_id`, keeping overrides clearly separated from normal delegated-agent execution.

## Tamper-Evident Audit Log
- Each tenant maintains an independent SHA-256 hash chain (`prev_hash` → `event_hash`) covering tenant ID, timestamp, event type, actor, action, rule ID, reason, and redacted payload JSON.
- `GET /v1/audit/verify` recomputes every link from the genesis hash.

## Anti-Tampering Human Approvals
- High-risk tool calls pause without holding open connections by issuing an HMAC-SHA256 `continuation_token` binding `approval_id`, `agent_id`, `tool`, `tenant_id`, `arguments_hash`, and `exp`.
- Modifying even one character of the arguments when resuming triggers `continuation-tamper` (`deny`, `critical`).

## ChatOps Security
- Slack interactive callbacks verify `X-Slack-Signature` (`v0=`) and reject timestamps older than 300 seconds.
- Microsoft Teams callbacks verify `X-Averoft-Gate-Signature` (`sha256=`) with constant-time comparison.
- Both require a non-empty reviewer identity and validate approval lookup within the target tenant.

## OIDC / SSO Hardening
- Authorization Code flow with **PKCE (`S256`)**, random `state`, and random `nonce` bound to an `HttpOnly`, `SameSite=Lax` signed cookie.
- Callback validates `id_token` `iss`, `aud`, `exp`, and `nonce` claims.
