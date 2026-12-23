# Changelog

All notable changes to **Averoft Gate** are documented here.

## [0.6.1] - 2026-12-23 (Pre-Release Hardening — Beta)
### Fixed
- **PostgreSQL & SQLite upgrade migrations (schema v3):** Added explicit idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` migrations for `authorized_operators_json`, `external_identities_json`, and `bound_agent_id` in `PostgresStorage._init_schema()`, and bumped `SCHEMA_VERSION` to `3`.
- **Missing transaction amount bypass closed:** `_check_tx_amount_limit()` now fails closed (`403`) when a monetary tool (matching active `spend_limits` or default monetary tool patterns) omits its amount field while `max_tx_amount` is configured, without blocking read-only tools.
- **Infinite transaction ceiling rejected:** Added finite-positive `@field_validator` on `AgentRegisterRequest.max_tx_amount` rejecting `Infinity`, `-Infinity`, `NaN`, and JSON `1e309` (use `null` for unlimited).
- **CLI evidence export policy metadata fixed:** `averoft-gate export-evidence` now reads the actual active policy name and version from storage instead of hardcoded `exported-policy` / `0.2.0`.
- **Bundled standard policy presets in wheel:** Added `src/averoft_gate/bundled_policies/*.yaml` via package-data with automatic fallback in `GateService`.
- Updated `SECURITY.md`, `docs/security-model.md`, and `docs/limitations.md`, and cleaned up Starlette cookie deprecation warnings in OIDC E2E tests.

## [0.6.0] - 2026-12-23 (Delegation, Fail-Closed Amounts & Override Audit — Beta)
### Security & Alignment
- **Fail-closed transaction amount validation:** `_check_tx_amount_limit()` rejects booleans, malformed strings, `NaN`, `Infinity`, `-Infinity`, negative values, and amounts exceeding `max_tx_amount` with HTTP `403` across both API-token and JWT execution paths.
- **Explicit delegated-agent operator authorization:** Added `authorized_operators` to the Agent Identity Registry (`storage.py`, `pg_storage.py`, `POST /v1/agents`). When configured, only listed user emails/`user:<id>` (or `tenant_admin`/`platform_admin`) may invoke the agent—sharing the same role alone is rejected (`403`, audited as `operator-not-delegated`).
- **Audited admin identity override:** `admin_key` and `platform_admin` bypasses now emit an explicit `admin_identity_override` (`rule_id=admin-override`, `severity=high`) audit event when asserting an `agent_id`.
- **Aligned TypeScript SDK version** (`@averoft-labs/gate-sdk@0.6.0`) and **pre-initialized worker connections** in the live CI PostgreSQL/Redis concurrency tests.

## [0.5.1] - 2026-12-23 (JWT Identity Closure & CI Integration Hardening — Beta)
### Security & Testing
- **Closed JWT unregistered `agent_id` bypass:** Non-`platform_admin` JWT users can act directly only as `user:<id>` (or omitted `agent_id`); supplying any other `agent_id` must match a registered agent in `/v1/agents` (otherwise rejected with `403` and logged as `unregistered-agent-id`).
- **Added end-to-end OIDC login/callback test** (`tests/test_v051_oidc_e2e.py`) exercising PKCE `S256`, HttpOnly state cookie, `RS256` JWKS verification, nonce check, and `GATE_OIDC_ROLE_MAP` privilege stripping.
- **Upgraded CI `ha-integration` job** to run live 8-thread concurrent duplicate voting, 2-person distinct quorum voting on `postgres:16-alpine`, and 12-thread concurrent Lua rate-limit bursts on `redis:7-alpine`.
- Fixed version/wording consistency across `README.md`, `docs/limitations.md`, `docs/deployment.md`, and Helm chart.

## [0.5.0] - 2026-12-23 (Concurrency & Unified Identity Hardening — Beta)
### Security & Reliability
- **Fixed P0 concurrent approval voting race:** Both SQLite (`BEGIN IMMEDIATE` + single lock) and PostgreSQL (`SELECT ... FOR UPDATE`) now execute read, expiry check, duplicate-reviewer check, quorum calculation, and commit atomically, backed by a normalized `approval_votes` table with a database-level `PRIMARY KEY (approval_id, reviewer_lower)` constraint.
- **Fixed P0 Redis rate-limiter TOCTOU race:** Replaced two separate pipelines with a single atomic Redis Lua script (`SLIDING_WINDOW_LUA`).
- **Fixed P0 unified identity enforcement across JWT & MCP `stdio`:** JWT users can no longer spoof unowned `agent_role` values or bypass registered agent limits; `stdio-proxy` now pins strictly to `--agent-id` / `--agent-role` and rejects untrusted `_meta` overrides.
- **Hardened OIDC verification:** Added minimum RSA key size (`>=2048`), JWK `use`/`alg` checks, required `kid` on multi-key JWKS, `nbf` validation, and multi-audience `azp` validation.
- **Added 20-round concurrent duplicate-voting & distinct quorum stress tests** (`tests/test_v05_concurrency_and_identity.py`).

## [0.4.0] - 2026-12-23 (Roadmap Complete — Beta)
### Added
- **OIDC JWKS cryptographic signature verification (`src/averoft_gate/oidc.py`):** Verifies `RS256` and `ES256` `id_token` signatures against provider JWKS with TTL caching and refresh-on-miss, plus `iss`/`aud`/`exp`/`iat`/`nonce` validation (`averoft-gate[sso]`).
- **Safe external OIDC role mapping (`GATE_OIDC_ROLE_MAP`):** Prevents external IdP claims from automatically granting `platform_admin`, `admin`, or `tenant_admin`.
- **Full runtime PostgreSQL adapter (`PostgresStorage`):** Method-for-method parity with SQLite `GateStorage`, `JSONB` columns, `schema_migrations`, and per-tenant `pg_advisory_xact_lock` for safe multi-replica SHA-256 hash-chain appends (`averoft-gate[postgres]`).
- **Redis distributed rate limiter (`RedisRateLimiter`):** Atomic sorted-set sliding-window circuit breaker enabled via `GATE_REDIS_URL` (`averoft-gate[redis]`).
- **Web Console UI updates:** Added **Agent Identity & Authority Registry** panel inside the Kill Switch tab and **External ChatOps IDs** field on user creation.

## [0.3.0] - 2026-12-23 (Enterprise Authorization & Agent Identity — Beta)
### Security
- **Trusted Agent Identity & Authority Registry:** Added `agents` table and `/v1/agents` API binding credentials (`bound_token_id`) to server-side `assigned_role`, `permitted_tools`, `max_tx_amount`, `environment`, `status`, and `expires_at`. Spoofing `agent_id` or `agent_role` on `/v1/evaluate` or `/mcp` is now rejected (`403`) and logged as `identity-spoof-attempt`.
- **Separated `platform_admin` from `tenant_admin`:** Tenant-bound API tokens can never cross tenant boundaries, even if assigned `admin` or `platform_admin` roles.
- **Unified approval role enforcement:** Required approval role checks now apply uniformly across JWT users, API tokens, Slack interactive callbacks, and Teams callbacks. ChatOps reviewers must map via `external_identities` to internal users; callback-supplied `role` values are ignored.
- **`stdio-proxy` signing-key safety:** Validates settings and generates a secure ephemeral CSPRNG key (with warning) if `GATE_SECRET_KEYS` is unset.
- **Non-root Docker image:** Runs as dedicated user `10001:10001` with `HEALTHCHECK`.

### Changed
- Expanded Helm `templates/secret.yaml` and `values.yaml` to cover all supported secret environment variables.
- Expanded `.github/workflows/ci.yml` with TypeScript SDK build, Helm lint/template, Docker build, `pip-audit`, and `gitleaks` secret scan.
- Added [`docs/deployment.md`](docs/deployment.md) covering enforcement boundary, egress isolation, and hardened Docker execution.

## [0.2.0] - 2026-12-23 (Security Hardening Release — Beta)
### Security
- **Secure-by-default authentication:** `GATE_AUTH_REQUIRED` now defaults to `true`. Anonymous access is permitted **only** when both `GATE_DEMO_MODE=true` and `GATE_AUTH_REQUIRED=false` (or via `averoft-gate demo` on `127.0.0.1` with an ephemeral CSPRNG key).
- **Refuse insecure signing secrets:** Startup validation rejects missing keys, short keys (`<16` chars), and known placeholder secrets.
- **API token scope enforcement:** Scoped `ag_live_...` tokens now enforce route-level scopes (`evaluate`, `mcp`, `approvals:read`, `approvals:write`, `policy:read`, `policy:write`, `audit:read`, `agents:manage`, `tokens:manage`, `users:manage`, `tenants:manage`, `metrics:read`, `simulate`) in addition to RBAC roles and tenant binding.
- **Closed-by-default CORS:** `GATE_CORS_ORIGINS` now defaults to empty (same-origin only) instead of wildcard `*`.
- **Hardened OIDC SSO flow:** Added PKCE (`S256`), `nonce` validation, HttpOnly `SameSite=Lax` signed state cookie, and `id_token` `iss`/`aud`/`exp`/`nonce` verification.
- **Honest PostgreSQL fail-fast:** Setting `GATE_DATABASE_URL` to a PostgreSQL URL now fails fast with `NotImplementedError` instead of silently falling back to SQLite.
- **ChatOps callback hardening:** Enforced non-empty reviewer identity, valid decision enum, and tenant-scoped approval lookup.

### Changed
- Split Kubernetes Helm `Secret` into `templates/secret.yaml` with `existingSecret` support and removed hardcoded placeholder secret values from `values.yaml`.
- Properly packaged TypeScript SDK (`sdks/typescript/src`, `dist/`, `tsconfig.json`, `exports`).
- Adjusted package status classifier to `Development Status :: 4 - Beta`.
- Clarified audit evidence report disclaimers and PostgreSQL/HA roadmap status.
- Added `docs/` (`architecture.md`, `security-model.md`, `limitations.md`), `CODE_OF_CONDUCT.md`, issue/PR templates, and expanded security/concurrency tests.

## [0.1.0] - 2026-12-22 (Initial MVP)
- Deterministic YAML policy engine, stateful SoD, rolling spend caps, rate limits, Kill Switch, Break-Glass grants, HMAC continuation tokens, HTTP & stdio MCP proxies, Python/TS SDKs, SHA-256 hash-chained audit logs, compliance evidence exports (JSON/CSV/PDF), web console, and CLI.
