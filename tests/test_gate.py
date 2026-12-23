from pathlib import Path

from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings


def _make_client(tmp_path: Path, admin_api_key: str | None = None) -> TestClient:
    settings = Settings(
        db_path=tmp_path / "gate_test.db",
        policy_path=Path("policies/enterprise_erp.yaml"),
        secret_key="test-secret-key-for-hmac-signing-123456",
        secret_keys=("test-secret-key-for-hmac-signing-123456",),
        auth_required=False,
        demo_mode=True,
        admin_api_key=admin_api_key,
    )
    return TestClient(create_app(settings))


def test_health_and_static_ui(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["policy"] == "enterprise-erp"

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Averoft Gate" in ui.text


def test_allow_read_and_block_payroll_with_redaction(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    allow_res = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "agent-1",
            "tool": "get_vendor_details",
            "arguments": {"vendor_id": "V-10"},
        },
    )
    assert allow_res.status_code == 200
    assert allow_res.json()["action"] == "allow"

    block_res = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "hr-bot",
            "tool": "export_payroll_bank_file",
            "arguments": {"api_key": "sk-secret-999", "bank_account": "1234-5678"},
        },
    )
    assert block_res.status_code == 200
    assert block_res.json()["action"] == "deny"
    assert block_res.json()["rule_id"] == "block-payroll-export"

    audit = client.get("/v1/audit?limit=10").json()
    payroll_entry = next(e for e in audit if e["tool"] == "export_payroll_bank_file")
    assert payroll_entry["payload_redacted"]["arguments"]["api_key"] == "[REDACTED]"
    assert payroll_entry["payload_redacted"]["arguments"]["bank_account"] == "[REDACTED]"


def test_segregation_of_duties_prevents_self_approval(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # Agent creates PO under $10k -> allowed & logged in action ledger
    r1 = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "buyer-bot",
            "session_id": "s-sod",
            "tool": "create_purchase_order",
            "arguments": {"po_id": "PO-101", "amount": 2500},
        },
    )
    assert r1.json()["action"] == "allow"

    # Same agent tries to approve PO-101 -> blocked by SoD rule!
    r2 = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "buyer-bot",
            "session_id": "s-sod",
            "tool": "approve_purchase_order",
            "arguments": {"po_id": "PO-101", "amount": 2500},
        },
    )
    assert r2.json()["action"] == "deny"
    assert r2.json()["rule_type"] == "sod"

    # Different agent trying to approve same PO is NOT an SoD violation (hits default fallback)
    r3 = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "finance-bot",
            "session_id": "s-sod-2",
            "tool": "approve_purchase_order",
            "arguments": {"po_id": "PO-101", "amount": 2500},
        },
    )
    assert r3.json()["rule_type"] != "sod"


def test_cumulative_spend_cap_catches_split_pos(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # First PO ($6,500) allowed
    r1 = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "smurf-bot",
            "tool": "create_purchase_order",
            "arguments": {"po_id": "PO-A", "amount": 6500},
        },
    )
    assert r1.json()["action"] == "allow"

    # Second PO ($5,000) pushes 24h spend to $11,500 > $10,000 cap -> require_approval
    r2 = client.post(
        "/v1/evaluate",
        json={
            "agent_id": "smurf-bot",
            "tool": "create_purchase_order",
            "arguments": {"po_id": "PO-B", "amount": 5000},
        },
    )
    assert r2.json()["action"] == "require_approval"
    assert r2.json()["rule_type"] == "spend_limit"
    assert r2.json()["cumulative_spend"] == 11500.0


def test_mrtr_quorum_approval_and_anti_tampering(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    payload = {
        "agent_id": "fin-bot",
        "agent_role": "finance",
        "session_id": "s-exec",
        "tool": "approve_purchase_order",
        "arguments": {"po_id": "PO-EXEC-1", "amount": 30000},
    }
    res = client.post("/v1/evaluate", json=payload).json()
    assert res["action"] == "require_approval"
    assert res["quorum"] == 2
    approval_id = res["approval_id"]
    token = res["continuation_token"]

    # Tampered amount with valid token -> rejected immediately!
    tampered = client.post(
        "/v1/evaluate",
        json={**payload, "arguments": {"po_id": "PO-EXEC-1", "amount": 90000}, "continuation_token": token},
    ).json()
    assert tampered["action"] == "deny"
    assert tampered["rule_id"] == "continuation-tamper"

    # First approval vote (1/2) -> still pending
    v1 = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"reviewer": "alice", "role": "cfo", "decision": "approve", "note": "Looks valid"},
    ).json()
    assert v1["status"] == "pending"

    still_pending = client.post("/v1/evaluate", json={**payload, "continuation_token": token}).json()
    assert still_pending["status"] == "pending_approval"

    # Duplicate reviewer blocked (409)
    dup = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"reviewer": "alice", "role": "cfo", "decision": "approve"},
    )
    assert dup.status_code == 409

    # Second distinct approver satisfies quorum (2/2)
    v2 = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"reviewer": "bob", "role": "vp_finance", "decision": "approve"},
    ).json()
    assert v2["status"] == "approved"

    resumed = client.post("/v1/evaluate", json={**payload, "continuation_token": token}).json()
    assert resumed["action"] == "allow"
    assert resumed["status"] == "resumed_approved"


def test_mcp_proxy_and_audit_chain_integrity(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    init_res = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_res.status_code == 200
    assert init_res.json()["result"]["serverInfo"]["name"] == "averoft-gate"

    call_res = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "approve_purchase_order",
                "arguments": {"po_id": "PO-MCP-9", "amount": 15000},
                "_meta": {"agent_id": "mcp-bot", "agent_role": "finance"},
            },
        },
    )
    assert call_res.status_code == 202
    assert call_res.json()["error"]["code"] == -32001
    assert call_res.json()["error"]["data"]["continuation_token"]

    # Audit chain verifies cleanly
    verify = client.get("/v1/audit/verify").json()
    assert verify["valid"] is True
    assert verify["total_events"] >= 1


def test_simulator_and_admin_key(tmp_path: Path) -> None:
    client = _make_client(tmp_path, admin_api_key="super-secret-admin")

    # With admin_api_key configured, unauthenticated simulate is rejected (401)
    assert client.post("/v1/simulate", json={"scenario": "full_attack_chain"}).status_code == 401

    sim = client.post(
        "/v1/simulate",
        headers={"X-API-Key": "super-secret-admin"},
        json={"scenario": "full_attack_chain"},
    )
    assert sim.status_code == 200
    assert sim.json()["steps_executed"] == 7

    # Admin-protected route rejects missing API key
    unauthorized = client.put("/v1/policy", json={"yaml_content": "version: '1.0'\nname: test\n"})
    assert unauthorized.status_code == 401

    authorized = client.put(
        "/v1/policy",
        headers={"X-API-Key": "super-secret-admin"},
        json={"yaml_content": "version: '1.0'\nname: custom\ndefault_action: deny\n"},
    )
    assert authorized.status_code == 200
    assert authorized.json()["name"] == "custom"

    verify = client.get("/v1/audit/verify", headers={"X-API-Key": "super-secret-admin"}).json()
    assert verify["valid"] is True
