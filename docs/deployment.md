# Deployment & Enforcement Boundary Guide

## The Critical Security Rule: Enforcement Boundary
Averoft Gate can only govern actions that **actually pass through it**. If an AI agent holds direct ERP/database/cloud credentials and network egress to upstream systems, it can bypass Gate entirely.

### Production Architecture Checklist
1. **Network Egress Isolation:** Place AI agents on a restricted subnet/namespace that can reach **only** Averoft Gate (`:8080`) and your LLM endpoint—not internal ERPs, databases, or upstream MCP servers.
2. **Upstream Credential Isolation:** Store ERP, SQL, and cloud credentials exclusively behind Gate (or upstream MCP servers reachable only by Gate). Agents receive only scoped `ag_live_...` Gate API tokens.
3. **Register Agents Server-Side:** Use `POST /v1/agents` to bind each agent's `bound_token_id` to its `assigned_role`, `permitted_tools`, `max_tx_amount`, and `environment`. Client-supplied `agent_id` / `agent_role` claims are rejected on mismatch.
4. **Short-Lived Credentials & Revocation:** Configure `expires_days` on agents and `ttl_days` on API tokens. Revoke immediately via `POST /v1/agents/{id}/revoke` or activate the Kill Switch (`POST /v1/agents/freeze`).
5. **Monitor Direct Access:** Alert on any direct network traffic from agent workloads to protected backend systems bypassing Gate.

## Hardened Docker Execution
The image runs as dedicated non-root user `10001:10001`. Example hardened invocation:
```bash
docker run --rm -p 8080:8080 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --tmpfs /tmp \
  -v "$(pwd)/data:/data" \
  -v "$(pwd)/policies:/app/policies:ro" \
  -e GATE_SECRET_KEYS="$(python -c 'import secrets; print(secrets.token_hex(32))')" \
  -e GATE_AUTH_REQUIRED=true \
  averoft-gate:0.6.1
```

## Supported Kubernetes Secret Keys (Helm)
When using `existingSecret` (recommended) or `secretValues`, supported keys include:
`GATE_SECRET_KEYS` (required), `GATE_ADMIN_API_KEY`, `GATE_SLACK_SIGNING_SECRET`, `GATE_SLACK_WEBHOOK_URL`, `GATE_TEAMS_SIGNING_SECRET`, `GATE_TEAMS_WEBHOOK_URL`, `GATE_WEBHOOK_SECRET`, `GATE_SIEM_SECRET`, `GATE_OIDC_CLIENT_SECRET`.
