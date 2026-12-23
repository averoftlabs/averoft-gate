# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.6.x` (Beta) | Yes |
| `< 0.6.0` | No — upgrade to `0.6.1+` |

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.

Email **`security@averoft.com`** with:
- Clear description and impact
- Reproduction steps or proof-of-concept
- Affected version / commit

We aim to acknowledge reports within **48 hours** and coordinate responsible disclosure.

## Mandatory Production Deployment Controls
1. **Signing Keys (`GATE_SECRET_KEYS`):** Always supply a unique 32+ byte random secret (comma-separated for zero-downtime key rotation; index `0` signs, all keys verify). Startup fails fast on missing, short (`<16` chars), or known placeholder keys.
2. **Authentication (`GATE_AUTH_REQUIRED=true`):** Enabled by default. **Never** run `averoft-gate demo` or set `GATE_DEMO_MODE=true` on any internet-facing or production host—demo mode grants anonymous administrative access strictly for local evaluation.
3. **CORS (`GATE_CORS_ORIGINS`):** Empty (same-origin only) by default. Specify exact trusted origins if you host a separate frontend.
4. **TLS Termination:** Place Averoft Gate behind HTTPS (Caddy, Nginx, Envoy, or cloud ingress) so JWTs, API tokens, and OIDC cookies are always encrypted in transit.
5. **Least-Privilege Credentials & Agent Registration:** Issue scoped `ag_live_...` API tokens bound to registered agents (`/v1/agents`) with `permitted_tools`, finite `max_tx_amount`, and explicit `authorized_operators`.
6. **Enforcement Boundary:** Isolate backend ERP/SQL credentials behind Gate so agents cannot bypass Gate directly (see [`docs/deployment.md`](docs/deployment.md)).
7. **Audit Integrity Checks:** Periodically call `GET /v1/audit/verify` and archive exported evidence reports externally.

## Optional Security Backends
- **OIDC / SSO (`averoft-gate[sso]`):** Authorization Code + PKCE (`S256`) + `nonce` + `RS256`/`ES256` JWKS verification + explicit `GATE_OIDC_ROLE_MAP`.
- **PostgreSQL (`averoft-gate[postgres]`):** Runtime adapter with `SELECT ... FOR UPDATE` atomic voting, `approval_votes` uniqueness constraint, and `pg_advisory_xact_lock` hash-chain serialization.
- **Redis (`averoft-gate[redis]`):** Atomic Lua sliding-window distributed rate limiter.

## Known Operational Notes
See [`docs/limitations.md`](docs/limitations.md) — validate live PostgreSQL/Redis CI jobs and staging failover before production HA rollouts.
