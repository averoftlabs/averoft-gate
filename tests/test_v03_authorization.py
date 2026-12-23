import hashlib
import hmac
import json
import time
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings
from averoft_gate.mcp_stdio import run_stdio_proxy
from averoft_gate.security import hash_password


def _make_v03_client(tmp_path: Path, **overrides) -> TestClient:
    cfg = Settings(
        db_path=tmp_path / "v03.db",
        policy_path=Path("policies/enterprise_erp.yaml"),
        secret_key="v03-strong-secret-key-0123456789abcdef",
        secret_keys=("v03-strong-secret-key-0123456789abcdef",),
        auth_required=True,
        demo_mode=False,
        **overrides,
    )
    return TestClient(create_app(cfg))


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    tok = client.post("/v1/auth/login", json={"email": email, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_agent_identity_binding_blocks_role_spoofing_and_enforces_authority(tmp_path: Path) -> None:
    client = _make_v03_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_user(
        email="admin@test.local",
        display_name="Admin",
        password_hash=hash_password("AdminPass!1234"),
        roles=["platform_admin", "tenant_admin", "security_admin"],
        tenant_id="default",
    )
    admin_hdr = _login(client, "admin@test.local", "AdminPass!1234")

    # Create API token & register bound agent with low authority
    tok_res = client.post(
        "/v1/tokens",
        headers=admin_hdr,
        json={"name": "buyer-tok", "roles": ["procurement"], "scopes": ["evaluate", "mcp"]},
    ).json()
    agent_hdr = {"X-API-Key": tok_res["token"]}

    client.post(
        "/v1/agents",
        headers=admin_hdr,
        json={
            "agent_id": "buyer-01",
            "display_name": "Site Buyer Bot",
            "owner_department": "procurement",
            "assigned_role": "procurement",
            "permitted_tools": ["get_*", "create_purchase_order"],
            "max_tx_amount": 5000,
            "bound_token_id": tok_res["token_id"],
            "expires_days": 30,
        },
    )

    # 1. Valid call within registered identity & authority succeeds
    ok = client.post(
        "/v1/evaluate",
        headers=agent_hdr,
        json={"agent_id": "buyer-01", "agent_role": "procurement", "tool": "create_purchase_order", "arguments": {"po_id": "PO-1", "amount": 2000}},
    )
    assert ok.status_code == 200 and ok.json()["action"] == "allow"

    # 2. Spoofing privileged agent_role -> BLOCKED (403) + audited as identity-spoof-attempt
    spoof_role = client.post(
        "/v1/evaluate",
        headers=agent_hdr,
        json={"agent_id": "buyer-01", "agent_role": "cfo", "tool": "get_vendor_details", "arguments": {}},
    )
    assert spoof_role.status_code == 403

    # 3. Spoofing another agent_id over MCP -> BLOCKED (403)
    spoof_mcp = client.post(
        "/mcp",
        headers=agent_hdr,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_vendor_details", "_meta": {"agent_id": "cfo-bot", "agent_role": "cfo"}},
        },
    )
    assert spoof_mcp.status_code == 403

    # 4. Calling tool outside agent's permitted_tools -> BLOCKED (403)
    bad_tool = client.post(
        "/v1/evaluate",
        headers=agent_hdr,
        json={"agent_id": "buyer-01", "agent_role": "procurement", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-1", "amount": 100}},
    )
    assert bad_tool.status_code == 403

    # 5. Exceeding agent's max_tx_amount ($5,000) -> BLOCKED (403)
    over_amt = client.post(
        "/v1/evaluate",
        headers=agent_hdr,
        json={"agent_id": "buyer-01", "agent_role": "procurement", "tool": "create_purchase_order", "arguments": {"po_id": "PO-2", "amount": 8000}},
    )
    assert over_amt.status_code == 403

    # 6. Revoked agent immediately denied
    assert client.post("/v1/agents/buyer-01/revoke", headers=admin_hdr).status_code == 200
    after_revoke = client.post(
        "/v1/evaluate",
        headers=agent_hdr,
        json={"agent_id": "buyer-01", "tool": "get_vendor_details", "arguments": {}},
    )
    assert after_revoke.status_code == 403

    audit = client.get("/v1/audit?limit=20", headers=admin_hdr).json()
    assert any(e["rule_id"] == "identity-spoof-attempt" for e in audit)


def test_tenant_bound_admin_api_token_cannot_escape_tenant(tmp_path: Path) -> None:
    client = _make_v03_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_tenant("tenant-b", "Tenant B")
    storage.create_user(
        email="plat@test.local",
        display_name="Platform Admin",
        password_hash=hash_password("PlatPass!1234"),
        roles=["platform_admin"],
        tenant_id="default",
    )
    storage.create_user(
        email="bob@tenantb.local",
        display_name="Bob B",
        password_hash=hash_password("BobPass!12345"),
        roles=["finance", "approver"],
        tenant_id="tenant-b",
    )
    plat_hdr = _login(client, "plat@test.local", "PlatPass!1234")

    # Create an approval strictly in tenant-b
    apr_b = client.post(
        "/v1/evaluate",
        headers={**plat_hdr, "X-Tenant-ID": "tenant-b"},
        json={"agent_id": "bot-b", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-B1", "amount": 15000}},
    ).json()["approval_id"]

    # Create a tenant-bound API token carrying `admin` AND `platform_admin` roles in `default`
    tok_default_admin = client.post(
        "/v1/tokens",
        headers=plat_hdr,
        json={"name": "default-admin-tok", "roles": ["admin", "platform_admin"], "scopes": ["*"]},
    ).json()["token"]
    tok_hdr = {"X-API-Key": tok_default_admin}

    # Tenant-bound API token MUST NOT see tenant-b users or tenant-b approval
    users_seen = client.get("/v1/users", headers=tok_hdr).json()
    assert all(u["tenant_id"] == "default" for u in users_seen)
    assert client.get(f"/v1/approvals/{apr_b}", headers=tok_hdr).status_code == 404
    assert client.post(f"/v1/approvals/{apr_b}/decision", headers=tok_hdr, json={"decision": "approve"}).status_code == 404
    assert client.post("/v1/tenants", headers=tok_hdr, json={"tenant_id": "evil", "name": "Evil"}).status_code == 403

    # Platform admin JWT CAN view tenant-b approval
    assert client.get(f"/v1/approvals/{apr_b}", headers=plat_hdr).status_code == 200


def test_unified_approval_roles_for_api_token_slack_and_teams(tmp_path: Path) -> None:
    client = _make_v03_client(tmp_path, slack_signing_secret="slack-v03-sec", teams_signing_secret="teams-v03-sec")
    storage = client.app.state.service.storage
    storage.create_user(
        email="admin@test.local",
        display_name="Admin",
        password_hash=hash_password("AdminPass!1234"),
        roles=["platform_admin"],
        tenant_id="default",
    )
    # Mapped ChatOps reviewer WITH CFO role
    storage.create_user(
        email="dana@company.local",
        display_name="Dana CFO",
        password_hash=hash_password("DanaPass!1234"),
        roles=["cfo", "finance"],
        tenant_id="default",
        external_identities=["slack:cfo.dana", "teams:dana.cfo"],
    )
    # Mapped ChatOps reviewer WITHOUT CFO role (only finance)
    storage.create_user(
        email="jr@company.local",
        display_name="Junior Analyst",
        password_hash=hash_password("JrPass!12345"),
        roles=["finance"],
        tenant_id="default",
        external_identities=["slack:jr.analyst"],
    )
    admin_hdr = _login(client, "admin@test.local", "AdminPass!1234")

    # $30k PO requires cfo or vp_finance (quorum 2)
    apr_id = client.post(
        "/v1/evaluate",
        headers=admin_hdr,
        json={"agent_id": "fin-bot", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-U1", "amount": 30000}},
    ).json()["approval_id"]

    # 1. API token with only `finance` role + approvals:write scope -> BLOCKED (403)!
    fin_tok = client.post(
        "/v1/tokens",
        headers=admin_hdr,
        json={"name": "fin-tok", "roles": ["finance"], "scopes": ["approvals:write"]},
    ).json()["token"]
    assert client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-API-Key": fin_tok},
        json={"decision": "approve"},
    ).status_code == 403

    def _slack_post(username: str):
        ts = str(int(time.time()))
        payload_str = json.dumps({"user": {"username": username}, "actions": [{"value": json.dumps({"approval_id": apr_id, "decision": "approve"})}]})
        body = urlencode({"payload": payload_str}).encode("utf-8")
        sig = "v0=" + hmac.new(b"slack-v03-sec", f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
        return client.post(
            "/v1/integrations/slack/actions",
            content=body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig},
        )

    # 2. Unmapped Slack user -> BLOCKED (403)!
    assert _slack_post("random.stranger").status_code == 403
    # 3. Mapped Slack user lacking CFO/vp_finance role -> BLOCKED (403)!
    assert _slack_post("jr.analyst").status_code == 403
    # 4. Mapped CFO Slack user -> ALLOWED (200, 1/2 quorum)!
    assert _slack_post("cfo.dana").status_code == 200

    # 5. Teams callback with forged free-form role for unmapped user -> BLOCKED (403)!
    bad_tbody = json.dumps({"approval_id": apr_id, "decision": "approve", "reviewer": "attacker", "role": "cfo"}).encode("utf-8")
    bad_tsig = "sha256=" + hmac.new(b"teams-v03-sec", bad_tbody, hashlib.sha256).hexdigest()
    assert client.post("/v1/integrations/teams/actions", content=bad_tbody, headers={"Content-Type": "application/json", "X-Averoft-Gate-Signature": bad_tsig}).status_code == 403


def test_stdio_proxy_rejects_empty_command_and_handles_missing_secret(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("GATE_SECRET_KEYS", raising=False)
    monkeypatch.delenv("GATE_SECRET_KEY", raising=False)
    assert run_stdio_proxy([], Path("policies/enterprise_erp.yaml"), tmp_path / "stdio.db") == 2


def test_dockerfile_runs_as_non_root() -> None:
    df = Path("Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in df
    assert "useradd" in df
