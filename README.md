# Averoft Gate

**AI Agent Identity, Authorization & Runtime Governance.**

An infrastructure layer that enables enterprises to register AI agents, assign delegated authority, enforce business policies, require human approvals, and maintain verifiable records of agent activity.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: Beta v0.6.1](https://img.shields.io/badge/status-beta_v0.6.1-0ea5e9.svg)](CHANGELOG.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-HTTP_%2B_stdio-22c55e.svg)](#universal-mcp--sdk-connectivity)

Built for **enterprise AI agents**, **MCP servers and clients**, **financial and ERP automation**, **autonomous business workflows**, and **multi-agent systems**.

<p align="center">
  <img src="docs/assets/averoft-gate-demo.gif" alt="Averoft Gate intercepting a live attack chain: $24,500 PO paused, SoD self-approval denied, split-PO rolling cap hit, and payroll exfiltration blocked" width="860" />
</p>

---

## Why Averoft Gate

Prompt guardrails break when an agent is manipulated mid-execution. **Averoft Gate** sits deterministically at the **action layer**—between your agents and real business systems (ERPs, finance ledgers, SQL databases, cloud APIs).

### Available Today (`v0.6.1` Beta)
- **Secure-by-Default Auth, RBAC & Multi-Tenancy** — authentication mandatory by default (`GATE_AUTH_REQUIRED=true`), startup rejection of weak/placeholder secrets, local `scrypt` users + HMAC JWTs, **scoped `ag_live_...` API tokens** (`evaluate`, `mcp`, `approvals:write`, `policy:write`, `audit:read`, etc.), multi-key HMAC rotation (`GATE_SECRET_KEYS`), and per-tenant isolation (policies, ledgers, audit chains).
- **Agent Identity & Authority Registry** — bind API tokens to server-side agent identities (`GET/POST /v1/agents`), `assigned_role`, `permitted_tools`, `max_tx_amount`, `environment`, `expires_days`, and revocation. Client-supplied identity/role spoofing is blocked (`403`) and logged as `identity-spoof-attempt`.
- **OIDC / SSO with JWKS Verification (`averoft-gate[sso]`)** — Authorization Code flow with **PKCE (`S256`)**, `nonce`, HttpOnly `SameSite=Lax` state cookie, **cryptographic `RS256` / `ES256` JWKS verification** (with refresh-on-miss caching), claim checks (`iss`, `aud`, `exp`, `iat`, `nonce`), and safe explicit role mapping (`GATE_OIDC_ROLE_MAP`).
- **PostgreSQL & Redis Backends (Beta, `averoft-gate[ha]`)** — full runtime **`PostgresStorage`** adapter (`GATE_DATABASE_URL`, with `pg_advisory_xact_lock` serializing per-tenant audit chains and `SELECT ... FOR UPDATE` atomic voting) and atomic Lua **`RedisRateLimiter`** (`GATE_REDIS_URL`). Validate multi-replica failover and recovery in staging before production HA use. Default remains single-node SQLite WAL + in-memory limiter for zero-infra pilots.
- **Deterministic Business Policy Engine** — priority YAML rules (fail-closed), stateful **Segregation of Duties (SoD)**, rolling cumulative **spend caps** (catches split-PO smurfing), **strictest-outcome precedence**, **velocity circuit breakers**, `hidden_tools`, and **policy versioning, unified diff, and 1-click rollback**.
- **Kill Switch & Break-Glass** — instant per-agent or tenant-wide (`*`) Freeze Agent kill switch (overrides Break-Glass grants) + audited temporary time-bound grants.
- **Stateless Human-in-the-Loop Approvals & ChatOps** — HMAC-SHA256 `continuation_token`s with canonical JSON anti-tampering hashes, N-person quorum voting, SLA auto-escalation, and signed **Slack / Microsoft Teams** interactive callbacks.
- **Universal MCP & SDK Connectivity** — HTTP MCP JSON-RPC 2.0 proxy (`POST /mcp` with `tools/list` filtering), local **`stdio` MCP proxy** (`averoft-gate stdio-proxy`), REST guard (`POST /v1/evaluate` with idempotency keys), **Python `@gate.protect` SDK**, and packaged zero-dependency **TypeScript/Node SDK** ([`sdks/typescript/`](sdks/typescript/)).
- **Audit Hash Chain & Evidence Reporting** — per-tenant **SHA-256 hash-chained audit log**, automatic secret + custom regex PII redaction, **JSON / CSV / PDF** audit evidence exports, SIEM forwarding, **Prometheus `/metrics`**, and OpenTelemetry span hooks.

> **Important Note on Compliance:** Averoft Gate generates audit evidence and control-mapping reports to *support* SOC 2, ISO 27001, and OWASP-aligned security assessment activities. It does **not** independently establish certification or compliance.

---

## Optional Extras
- `pip install "averoft-gate[sso]"` — `cryptography` for OIDC `RS256`/`ES256` JWKS verification
- `pip install "averoft-gate[postgres]"` — `psycopg[binary]` for runtime PostgreSQL storage
- `pip install "averoft-gate[redis]"` — `redis` for distributed sliding-window rate limiting
- `pip install "averoft-gate[ha]"` — installs all three above

See [`docs/limitations.md`](docs/limitations.md) for operational notes and registry release status.

---

## Console Preview

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/01-overview.png" alt="Overview & Live Simulator" />
      <br /><sub><b>Overview &amp; Live Simulator</b> — Intercepts high-value POs, SoD violations, split-PO smurfing &amp; payroll leaks.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/02-approvals.png" alt="Human-in-the-Loop Approval Queue" />
      <br /><sub><b>Approval Queue</b> — HMAC-signed pauses, quorum voting, escalation timers &amp; Slack/Teams callbacks.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/03-policy.png" alt="Policy Studio, Diff & Rollback" />
      <br /><sub><b>Policy Studio &amp; Diff</b> — YAML rules, hidden tools, PII redaction, dry-run tester &amp; 1-click rollback.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/04-audit.png" alt="SHA-256 Audit Chain & Compliance Packs" />
      <br /><sub><b>Audit Chain &amp; Compliance Packs</b> — Tamper-evident SHA-256 verification &amp; JSON/CSV/PDF exports.</sub>
    </td>
  </tr>
</table>

---

## Quickstart

### 1. Local Demo (Evaluation Only)
Starts cleanly on `127.0.0.1:8080` with an ephemeral random key and anonymous demo access (**never** expose demo mode to the internet):
```bash
git clone https://github.com/averoftlabs/averoft-gate.git
cd averoft-gate
python -m venv .venv
# Windows: .venv\Scripts\activate   |   macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
averoft-gate demo
```
Open **`http://127.0.0.1:8080`** and click **Run Full Attack Chain** (zero LLM API keys required).

### 2. Production Mode (Secure-by-Default)
```bash
# Generate a strong 32-byte signing key
export GATE_SECRET_KEYS="$(python -c 'import secrets; print(secrets.token_hex(32))')"

# Bootstrap your first local administrator
averoft-gate create-admin --email admin@company.com --password "StrongPassword!123"

# Start with authentication required (default)
averoft-gate serve --host 0.0.0.0 --port 8080
```

### 3. Docker Compose
```bash
export GATE_SECRET_KEYS="$(python -c 'import secrets; print(secrets.token_hex(32))')"
docker compose up --build
```

### 4. Kubernetes Helm Chart
```bash
helm install gate ./deploy/helm/averoft-gate \
  --set-string secretValues.GATE_SECRET_KEYS="$(python -c 'import secrets; print(secrets.token_hex(32))')"
# Or recommended for production: reference an externally managed Secret
helm install gate ./deploy/helm/averoft-gate --set existingSecret=my-averoft-gate-secret
```

---

## Universal MCP & SDK Connectivity

- **Local `stdio` MCP Proxy (Claude Desktop, Cursor, CLI agents):**
  Set `GATE_SECRET_KEYS` for persistent continuation tokens across restarts (otherwise a secure ephemeral key is generated for the session):
  ```bash
  export GATE_SECRET_KEYS="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  averoft-gate stdio-proxy --policy policies/enterprise_erp.yaml -- python your_mcp_server.py
  ```
- **Python Decorator SDK:**
  ```python
  from averoft_gate.sdk import AveroftGateClient

  gate = AveroftGateClient("http://127.0.0.1:8080", api_key="ag_live_...")

  @gate.protect(tool="approve_purchase_order", agent_id="finance-bot", agent_role="finance")
  def approve_po(po_id: str, amount: float):
      return f"Approved {po_id} for ${amount}"
  ```
- **TypeScript / Node SDK:** see [`sdks/typescript/README.md`](sdks/typescript/README.md).
- **CI Policy Validation & Regression Tests:**
  ```bash
  averoft-gate check policies/enterprise_erp.yaml
  averoft-gate test-policy policies/enterprise_erp.yaml policies/tests/enterprise_erp.test.yaml
  ```

---

## Documentation
- [`docs/architecture.md`](docs/architecture.md) — Request pipeline & evaluation precedence
- [`docs/security-model.md`](docs/security-model.md) — Auth, RBAC, token scopes, HMAC & threat model
- [`docs/deployment.md`](docs/deployment.md) — Enforcement boundary, egress isolation & hardened Docker/Helm
- [`docs/limitations.md`](docs/limitations.md) — Honest current constraints & roadmap
- [`SECURITY.md`](SECURITY.md) — Disclosure policy & production hardening checklist
- [`CHANGELOG.md`](CHANGELOG.md) — Release history

---

## Built by Averoft Labs

**Averoft Gate** is open-source R&D by **Averoft Labs** focused on bounded autonomy and verifiable runtime controls for AI agents.

- **License:** Apache 2.0 (free to use, modify, and self-host; Averoft trademarks reserved).
- **Enterprise Services:** Need custom **SAP / NetSuite / Odoo / Procore / custom ERP MCP connectors**, policy design, SSO/Kubernetes rollout, or SLA support? Visit [averoft.com](https://averoft.com).
