import asyncio
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings
from averoft_gate.mcp_stdio import filter_stdio_tools_list_response, handle_stdio_message
from averoft_gate.policy_tester import run_policy_test_suite
from averoft_gate.security import hash_password
from averoft_gate.service import GateService
from averoft_gate.tokens import mint_continuation_token, verify_continuation_token


def _client(tmp_path: Path, **overrides) -> TestClient:
    auth_req = overrides.pop("auth_required", False)
    demo_mode = overrides.pop("demo_mode", not auth_req)
    cfg = Settings(
        db_path=tmp_path / "v1.db",
        policy_path=Path("policies/enterprise_erp.yaml"),
        secret_key="key-v2-active-0123456789abcdef",
        secret_keys=("key-v2-active-0123456789abcdef", "key-v1-retired-0123456789abcdef"),
        auth_required=auth_req,
        demo_mode=demo_mode,
        **overrides,
    )
    return TestClient(create_app(cfg))


def test_auth_rbac_and_api_tokens(tmp_path: Path) -> None:
    client = _client(tmp_path, auth_required=True)
    app = client.app
    storage = app.state.service.storage

    # Bootstrap admin & finance reviewer
    storage.create_user(
        email="admin@averoft.test",
        display_name="Admin",
        password_hash=hash_password("AdminPass123!"),
        roles=["admin", "security_admin"],
        tenant_id="default",
    )
    storage.create_user(
        email="finance@averoft.test",
        display_name="Finance Reviewer",
        password_hash=hash_password("FinPass12345!"),
        roles=["finance"],
        tenant_id="default",
    )

    # Unauthenticated blocked
    assert client.get("/v1/stats").status_code == 401

    # Login admin
    admin_tok = client.post("/v1/auth/login", json={"email": "admin@averoft.test", "password": "AdminPass123!"}).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # Login finance user
    fin_tok = client.post("/v1/auth/login", json={"email": "finance@averoft.test", "password": "FinPass12345!"}).json()["access_token"]
    fin_hdr = {"Authorization": f"Bearer {fin_tok}"}

    # Finance CANNOT update policy (403)
    assert client.put("/v1/policy", headers=fin_hdr, json={"yaml_content": "version: '1.0'\nname: bad\n"}).status_code == 403

    # Register bot-1 first, then admin creates CFO-level approval request ($30k)
    client.post(
        "/v1/agents",
        headers=admin_hdr,
        json={"agent_id": "bot-1", "display_name": "Bot 1", "assigned_role": "admin", "permitted_tools": ["*"]},
    )
    eval_res = client.post(
        "/v1/evaluate",
        headers=admin_hdr,
        json={"agent_id": "bot-1", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-C1", "amount": 30000}},
    ).json()
    apr_id = eval_res["approval_id"]

    # Finance CANNOT approve CFO/vp_finance quorum item (403)
    assert client.post(f"/v1/approvals/{apr_id}/decision", headers=fin_hdr, json={"decision": "approve"}).status_code == 403

    # Admin creates scoped API token, evaluates with it, then revokes it
    tok_rec = client.post("/v1/tokens", headers=admin_hdr, json={"name": "erp-svc", "roles": ["agent"]}).json()
    raw_api_tok = tok_rec["token"]
    assert raw_api_tok.startswith("ag_live_")
    assert client.post(
        "/v1/evaluate",
        headers={"X-API-Key": raw_api_tok},
        json={"agent_id": "svc-1", "tool": "get_vendor_details", "arguments": {"vendor_id": "V1"}},
    ).status_code == 200
    assert client.delete(f"/v1/tokens/{tok_rec['token_id']}", headers=admin_hdr).status_code == 200
    assert client.post(
        "/v1/evaluate",
        headers={"X-API-Key": raw_api_tok},
        json={"agent_id": "svc-1", "tool": "get_vendor_details", "arguments": {}},
    ).status_code == 401


def test_multitenancy_isolation(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert client.post("/v1/tenants", json={"tenant_id": "acme-au", "name": "Acme Australia"}).status_code == 200

    # Tenant A creates PO
    client.post(
        "/v1/evaluate",
        headers={"X-Tenant-ID": "default"},
        json={"agent_id": "shared-agent", "tool": "create_purchase_order", "arguments": {"po_id": "PO-ISO", "amount": 1000}},
    )
    # Tenant B tries to approve same PO with same agent name -> NOT an SoD violation because tenants are isolated!
    r = client.post(
        "/v1/evaluate",
        headers={"X-Tenant-ID": "acme-au"},
        json={"agent_id": "shared-agent", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-ISO", "amount": 1000}},
    ).json()
    assert r["tenant_id"] == "acme-au"
    assert r["rule_type"] != "sod"

    assert client.get("/v1/audit/verify", headers={"X-Tenant-ID": "default"}).json()["valid"] is True
    assert client.get("/v1/audit/verify", headers={"X-Tenant-ID": "acme-au"}).json()["valid"] is True


def test_multi_key_hmac_rotation() -> None:
    # Token signed with retired key verifies when active key rotates
    old_tok = mint_continuation_token("key-v1-retired", "apr_1", "agent-a", "tool-x", "hash123", ttl_seconds=300)
    claims = verify_continuation_token(("key-v2-active", "key-v1-retired"), old_tok)
    assert claims["aid"] == "apr_1"


def test_kill_switch_overrides_break_glass(tmp_path: Path) -> None:
    client = _client(tmp_path)
    # Issue Break-Glass grant allowing payroll export temporarily
    bg = client.post(
        "/v1/break-glass",
        json={"agent_id": "ops-bot", "tools": ["export_payroll*"], "reason": "Audit drill", "duration_seconds": 300},
    ).json()
    r_bg = client.post(
        "/v1/evaluate",
        json={"agent_id": "ops-bot", "tool": "export_payroll_bank_file", "arguments": {}},
    ).json()
    assert r_bg["action"] == "allow"
    assert r_bg["rule_type"] == "break_glass"

    # Activate Kill Switch -> MUST override Break-Glass!
    assert client.post("/v1/agents/freeze", json={"agent_id": "ops-bot", "reason": "Suspected compromise"}).status_code == 200
    r_frozen = client.post(
        "/v1/evaluate",
        json={"agent_id": "ops-bot", "tool": "export_payroll_bank_file", "arguments": {}},
    ).json()
    assert r_frozen["action"] == "deny"
    assert r_frozen["rule_type"] == "kill_switch"

    # Unfreeze & revoke grant
    assert client.post("/v1/agents/unfreeze", json={"agent_id": "ops-bot", "reason": "Cleared"}).status_code == 200
    assert client.delete(f"/v1/break-glass/{bg['grant_id']}").status_code == 200


def test_idempotency_rate_limit_and_custom_pii_redaction(tmp_path: Path) -> None:
    client = _client(tmp_path)

    # Idempotency replay
    p = {
        "agent_id": "idemp-bot",
        "tool": "get_vendor_details",
        "arguments": {"note": "Customer SSN 123-45-6789 inside free text"},
        "idempotency_key": "idem-xyz-001",
    }
    first = client.post("/v1/evaluate", json=p).json()
    second = client.post("/v1/evaluate", json=p).json()
    assert first["decision_id"] == second["decision_id"]
    assert second["idempotent_replay"] is True

    # Custom regex PII redaction
    audit = client.get("/v1/audit?limit=5").json()
    note_val = next(e for e in audit if e["agent_id"] == "idemp-bot")["payload_redacted"]["arguments"]["note"]
    assert "123-45-6789" not in note_val
    assert "[REDACTED]" in note_val

    # Rate limit circuit breaker (policy has 30 write calls/60s)
    client.put(
        "/v1/policy",
        json={
            "yaml_content": """
version: "1.0"
name: "tight-rl"
default_action: allow
rate_limits:
  - id: tight
    name: "Max 2 calls"
    tools: ["write_*"]
    max_calls: 2
    window_seconds: 60
    action: deny
"""
        },
    )
    assert client.post("/v1/evaluate", json={"agent_id": "loop-bot", "tool": "write_row"}).json()["action"] == "allow"
    assert client.post("/v1/evaluate", json={"agent_id": "loop-bot", "tool": "write_row"}).json()["action"] == "allow"
    r3 = client.post("/v1/evaluate", json={"agent_id": "loop-bot", "tool": "write_row"}).json()
    assert r3["action"] == "deny"
    assert r3["rule_type"] == "rate_limit"


def test_policy_diff_rollback_and_escalation(tmp_path: Path) -> None:
    client = _client(tmp_path)

    # Create overdue approval and run escalation
    apr = client.post(
        "/v1/evaluate",
        json={"agent_id": "esc-bot", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-ESC", "amount": 15000}},
    ).json()
    apr_id = apr["approval_id"]
    # Backdate created_at in DB to simulate elapsed SLA
    old_ts = (datetime.now(timezone.utc) - timedelta(seconds=3600)).isoformat()
    client.app.state.service.storage._conn.execute("UPDATE approvals SET created_at = ? WHERE approval_id = ?", (old_ts, apr_id))
    client.app.state.service.storage._conn.commit()
    esc = client.post("/v1/approvals/escalate").json()
    assert esc["escalated_count"] == 1
    assert "cfo" in client.get(f"/v1/approvals/{apr_id}").json()["required_roles"]

    # Policy version, diff, and rollback
    upd = client.put("/v1/policy", json={"yaml_content": "version: '2.0'\nname: 'strict-v2'\ndefault_action: deny\n"}).json()
    assert upd["version_num"] == 2
    diff = client.get("/v1/policy/diff?from_version=1&to_version=2").json()["diff"]
    assert "strict-v2" in diff
    rb = client.post("/v1/policy/rollback/1").json()
    assert rb["name"] == "enterprise-erp"


def test_chatops_signed_callbacks(tmp_path: Path) -> None:
    client = _client(tmp_path, slack_signing_secret="slack-sec-123", teams_signing_secret="teams-sec-456")
    storage = client.app.state.service.storage
    storage.create_user(
        email="dana@co.test",
        display_name="Dana CFO",
        password_hash=hash_password("DanaPass!1234"),
        roles=["cfo", "finance"],
        tenant_id="default",
        external_identities=["slack:cfo.dana"],
    )
    storage.create_user(
        email="maya@co.test",
        display_name="Maya Controller",
        password_hash=hash_password("MayaPass!1234"),
        roles=["controller", "finance"],
        tenant_id="default",
        external_identities=["teams:maya"],
    )

    apr_id = client.post(
        "/v1/evaluate",
        json={"agent_id": "chat-bot", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-CH", "amount": 12000}},
    ).json()["approval_id"]

    # Forged Slack sig rejected
    assert client.post("/v1/integrations/slack/actions", content="payload={}", headers={"X-Slack-Signature": "v0=bad", "X-Slack-Request-Timestamp": str(int(time.time()))}).status_code == 401

    # Valid Slack interactive button approves
    ts = str(int(time.time()))
    payload_str = json.dumps({"user": {"username": "cfo.dana"}, "actions": [{"value": json.dumps({"approval_id": apr_id, "decision": "approve"})}]})
    body = urlencode({"payload": payload_str}).encode("utf-8")
    sig = "v0=" + hmac.new(b"slack-sec-123", f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    slack_res = client.post(
        "/v1/integrations/slack/actions",
        content=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig},
    )
    assert slack_res.status_code == 200
    assert "APPROVED" in slack_res.json()["text"]

    # Teams signed callback rejects a second item
    apr_id2 = client.post(
        "/v1/evaluate",
        json={"agent_id": "chat-bot", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-CH2", "amount": 12500}},
    ).json()["approval_id"]
    tbody = json.dumps({"approval_id": apr_id2, "decision": "reject", "reviewer": "maya"}).encode("utf-8")
    tsig = "sha256=" + hmac.new(b"teams-sec-456", tbody, hashlib.sha256).hexdigest()
    tres = client.post(
        "/v1/integrations/teams/actions",
        content=tbody,
        headers={"Content-Type": "application/json", "X-Averoft-Gate-Signature": tsig},
    )
    assert tres.status_code == 200
    assert tres.json()["status"] == "rejected"


def test_hidden_tools_stdio_proxy_metrics_and_compliance_exports(tmp_path: Path) -> None:
    client = _client(tmp_path)

    # Hidden tool blocked over HTTP MCP (-32004)
    hidden = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "raw_shell_exec_root", "arguments": {}}},
    )
    assert hidden.status_code == 403
    assert hidden.json()["error"]["code"] == -32004

    # stdio MCP proxy handler & tools/list filter
    svc = GateService(Settings(db_path=tmp_path / "stdio.db", policy_path=Path("policies/enterprise_erp.yaml")))
    try:
        fwd, imm = handle_stdio_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "raw_shell_exec", "arguments": {}}}, svc)
        assert fwd is False and imm["error"]["code"] == -32004

        filtered = filter_stdio_tools_list_response(
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "get_vendor"}, {"name": "raw_shell_exec_1"}]}},
            svc,
        )
        assert [t["name"] for t in filtered["result"]["tools"]] == ["get_vendor"]
    finally:
        svc.storage.close()

    # Prometheus metrics & readiness
    assert client.get("/ready").json()["ready"] is True
    metrics_text = client.get("/metrics").text
    assert "averoft_gate_audit_chain_valid 1" in metrics_text

    # Compliance exports: JSON, CSV, valid PDF
    assert client.get("/v1/compliance/export?format=json").json()["control_mappings"]["soc2"]
    assert "event_hash" in client.get("/v1/compliance/export?format=csv").text
    pdf_bytes = client.get("/v1/compliance/export?format=pdf").content
    assert pdf_bytes.startswith(b"%PDF-1.4") and pdf_bytes.rstrip().endswith(b"%%EOF")


def test_yaml_policy_regression_suite() -> None:
    results = asyncio.run(
        run_policy_test_suite(
            Path("policies/enterprise_erp.yaml"),
            Path("policies/tests/enterprise_erp.test.yaml"),
        )
    )
    assert len(results) == 6
    assert all(r.passed for r in results), [r for r in results if not r.passed]
