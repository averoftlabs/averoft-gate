from pathlib import Path

from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings
from averoft_gate.security import hash_password


def _make_client(tmp_path: Path, admin_api_key: str | None = None) -> TestClient:
    return TestClient(
        create_app(
            Settings(
                db_path=tmp_path / "v06.db",
                policy_path=Path("policies/enterprise_erp.yaml"),
                secret_key="v06-strong-secret-key-0123456789abcdef",
                secret_keys=("v06-strong-secret-key-0123456789abcdef",),
                auth_required=True,
                demo_mode=False,
                admin_api_key=admin_api_key,
            )
        )
    )


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    tok = client.post("/v1/auth/login", json={"email": email, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_fail_closed_tx_amount_validation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_user(
        email="admin@test.local",
        display_name="Admin",
        password_hash=hash_password("AdminPass!1234"),
        roles=["platform_admin"],
        tenant_id="default",
    )
    admin_hdr = _login(client, "admin@test.local", "AdminPass!1234")
    tok_res = client.post("/v1/tokens", headers=admin_hdr, json={"name": "amt-tok", "roles": ["procurement"], "scopes": ["evaluate"]}).json()
    client.post(
        "/v1/agents",
        headers=admin_hdr,
        json={
            "agent_id": "amt-bot",
            "display_name": "Amount Bot",
            "assigned_role": "procurement",
            "permitted_tools": ["create_purchase_order"],
            "max_tx_amount": 5000,
            "bound_token_id": tok_res["token_id"],
        },
    )
    hdr = {"X-API-Key": tok_res["token"]}

    for bad_amt in ["not-a-number", "NaN", "Infinity", "-Infinity", -100, True, 5000.01]:
        resp = client.post(
            "/v1/evaluate",
            headers=hdr,
            json={"agent_id": "amt-bot", "agent_role": "procurement", "tool": "create_purchase_order", "arguments": {"po_id": "PO-X", "amount": bad_amt}},
        )
        assert resp.status_code == 403, f"Expected 403 for amount={bad_amt!r}, got {resp.status_code}"

    # Valid amount within limit allowed
    ok = client.post(
        "/v1/evaluate",
        headers=hdr,
        json={"agent_id": "amt-bot", "agent_role": "procurement", "tool": "create_purchase_order", "arguments": {"po_id": "PO-OK", "amount": 2500}},
    )
    assert ok.status_code == 200 and ok.json()["action"] == "allow"


def test_explicit_delegated_operator_authorization_and_admin_override_audit(tmp_path: Path) -> None:
    client = _make_client(tmp_path, admin_api_key="admin-override-key-12345")
    storage = client.app.state.service.storage
    storage.create_user(email="admin@test.local", display_name="Admin", password_hash=hash_password("AdminPass!1234"), roles=["platform_admin"], tenant_id="default")
    storage.create_user(email="alice@fin.local", display_name="Alice Fin", password_hash=hash_password("AlicePass!1234"), roles=["finance"], tenant_id="default")
    storage.create_user(email="bob@fin.local", display_name="Bob Fin", password_hash=hash_password("BobPass!12345"), roles=["finance"], tenant_id="default")

    admin_hdr = _login(client, "admin@test.local", "AdminPass!1234")
    alice_hdr = _login(client, "alice@fin.local", "AlicePass!1234")
    bob_hdr = _login(client, "bob@fin.local", "BobPass!12345")

    # Agent restricted ONLY to Alice (Bob shares the `finance` role but is NOT delegated!)
    client.post(
        "/v1/agents",
        headers=admin_hdr,
        json={
            "agent_id": "alice-fin-agent",
            "display_name": "Alice's Finance Agent",
            "assigned_role": "finance",
            "permitted_tools": ["get_*"],
            "authorized_operators": ["alice@fin.local"],
        },
    )

    assert client.post("/v1/evaluate", headers=alice_hdr, json={"agent_id": "alice-fin-agent", "tool": "get_vendor_details", "arguments": {}}).status_code == 200
    assert client.post("/v1/evaluate", headers=bob_hdr, json={"agent_id": "alice-fin-agent", "tool": "get_vendor_details", "arguments": {}}).status_code == 403

    # Admin override explicitly emits `admin-override` audit event
    ov = client.post(
        "/v1/evaluate",
        headers={"X-API-Key": "admin-override-key-12345"},
        json={"agent_id": "override-bot", "tool": "get_vendor_details", "arguments": {}},
    )
    assert ov.status_code == 200

    audit = client.get("/v1/audit?limit=20", headers=admin_hdr).json()
    assert any(e["rule_id"] == "operator-not-delegated" for e in audit)
    assert any(e["rule_id"] == "admin-override" for e in audit)
