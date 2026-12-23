# Known Limitations & Deployment Notes

All core roadmap items (**Agent Identity Registry w/ `authorized_operators`**, **OIDC JWKS `RS256`/`ES256` verification**, **runtime `PostgresStorage` adapter**, and **atomic Lua Redis distributed rate limiting**) are implemented as of **`v0.6.1` (Beta)**. Remaining operational notes:

1. **Optional extras required for HA / SSO:** Install `averoft-gate[sso]` for `cryptography` (OIDC JWKS), `averoft-gate[postgres]` for `psycopg[binary]`, `averoft-gate[redis]` for `redis`, or `averoft-gate[ha]` for all three.
2. **Live Postgres/Redis concurrency verification:** Local Windows tests cover SQLite concurrency (20-round 8-thread stress test), Postgres method-signature parity, atomic Lua burst logic, and end-to-end mocked OIDC PKCE/JWKS callback flow. Live concurrent voting against `postgres:16-alpine` and concurrent Lua bursts against `redis:7-alpine` are defined in GitHub Actions CI (`ha-integration` job) — confirm those CI jobs pass and validate failover in staging before production HA rollout.
3. **Evidence reports ≠ certification:** JSON/CSV/PDF exports map controls to SOC 2, ISO 27001, and OWASP LLM06 to *support* security reviews and audit preparation; they do not independently certify compliance.
4. **Enforcement boundary:** Averoft Gate only governs calls that pass through it. Combine with network egress isolation and upstream credential isolation as documented in [`docs/deployment.md`](deployment.md).
5. **External package registries:** Official PyPI (`pip install averoft-gate`) and npm (`@averoftlabs/gate-sdk`) publishing are release-ops steps after tagging `v0.6.1` on GitHub. Standard policy presets are bundled inside the Python wheel (`averoft_gate/bundled_policies/`).
