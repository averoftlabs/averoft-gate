import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from averoft_gate.app import create_app
from averoft_gate.cli import main as cli_main
from averoft_gate.config import Settings
from averoft_gate.models import AgentRegisterRequest
from averoft_gate.pg_storage import PostgresStorage
from averoft_gate.security import hash_password
from averoft_gate.storage import SCHEMA_VERSION, GateStorage


def test_agent_register_rejects_non_finite_max_tx_amount() -> None:
    for bad in (float("inf"), float("-inf"), float("nan"), -1.0, 0.0):
        with pytest.raises(ValidationError):
            AgentRegisterRequest(agent_id="bot-1", display_name="Bot 1", max_tx_amount=bad)

    # JSON 1e309 parses to float('inf') -> must also reject
    with pytest.raises(ValidationError):
        AgentRegisterRequest.model_validate_json('{"agent_id":"bot-1","display_name":"Bot 1","max_tx_amount":1e309}')

    # None (unlimited) and finite positive numbers accepted
    assert AgentRegisterRequest(agent_id="bot-1", display_name="Bot 1", max_tx_amount=None).max_tx_amount is None
    assert AgentRegisterRequest(agent_id="bot-1", display_name="Bot 1", max_tx_amount=5000.0).max_tx_amount == 5000.0


def test_missing_amount_fails_closed_for_monetary_tool_only(tmp_path: Path) -> None:
    client = TestClient(
        create_app(
            Settings(
                db_path=tmp_path / "amt.db",
                policy_path=Path("policies/enterprise_erp.yaml"),
                secret_key="v061-strong-secret-key-0123456789abcdef",
                secret_keys=("v061-strong-secret-key-0123456789abcdef",),
                auth_required=True,
                demo_mode=False,
            )
        )
    )
    storage = client.app.state.service.storage
    storage.create_user(
        email="admin@test.local",
        display_name="Admin",
        password_hash=hash_password("AdminPass!1234"),
        roles=["platform_admin"],
        tenant_id="default",
    )
    tok = client.post("/v1/auth/login", json={"email": "admin@test.local", "password": "AdminPass!1234"}).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {tok}"}

    tok_res = client.post(
        "/v1/tokens",
        headers=admin_hdr,
        json={"name": "buyer-tok", "roles": ["procurement"], "scopes": ["evaluate"]},
    ).json()
    client.post(
        "/v1/agents",
        headers=admin_hdr,
        json={
            "agent_id": "buyer-ceil",
            "display_name": "Buyer With Ceiling",
            "assigned_role": "procurement",
            "permitted_tools": ["get_*", "create_purchase_order"],
            "max_tx_amount": 5000,
            "bound_token_id": tok_res["token_id"],
        },
    )
    hdr = {"X-API-Key": tok_res["token"]}

    # Missing amount on monetary tool -> BLOCKED (403)
    miss = client.post(
        "/v1/evaluate",
        headers=hdr,
        json={"agent_id": "buyer-ceil", "agent_role": "procurement", "tool": "create_purchase_order", "arguments": {"po_id": "PO-NO-AMT"}},
    )
    assert miss.status_code == 403

    # Read-only tool without amount -> ALLOWED (200)
    ro = client.post(
        "/v1/evaluate",
        headers=hdr,
        json={"agent_id": "buyer-ceil", "agent_role": "procurement", "tool": "get_vendor_details", "arguments": {"vendor_id": "V-1"}},
    )
    assert ro.status_code == 200 and ro.json()["action"] == "allow"


def test_postgres_and_sqlite_upgrade_migrations(tmp_path: Path) -> None:
    # 1. Legacy SQLite DB missing newer columns upgrades cleanly to SCHEMA_VERSION=3
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE agents (
            tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, display_name TEXT NOT NULL,
            owner_department TEXT NOT NULL DEFAULT 'engineering', assigned_role TEXT NOT NULL DEFAULT 'agent',
            permitted_tools_json TEXT NOT NULL DEFAULT '["*"]', max_tx_amount REAL,
            environment TEXT NOT NULL DEFAULT 'production', bound_token_id TEXT,
            status TEXT NOT NULL DEFAULT 'active', expires_at TEXT, created_by TEXT NOT NULL,
            created_at TEXT NOT NULL, PRIMARY KEY (tenant_id, agent_id)
        )
        """
    )
    conn.commit()
    conn.close()

    upgraded = GateStorage(db_path)
    try:
        cols = {r["name"] for r in upgraded._conn.execute("PRAGMA table_info(agents)").fetchall()}
        assert "authorized_operators_json" in cols
        ver = upgraded._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()["v"]
        assert ver == SCHEMA_VERSION == 3
    finally:
        upgraded.close()

    # 2. PostgresStorage._init_schema() issues explicit ALTER TABLE ADD COLUMN IF NOT EXISTS migration
    executed_sql: list[str] = []

    class _FakeCur:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, sql, params=None): executed_sql.append(sql)

    class _FakeConn:
        def cursor(self): return _FakeCur()
        def commit(self): pass

    PostgresStorage("postgresql://fake", _conn=_FakeConn())
    assert any("ALTER TABLE agents ADD COLUMN IF NOT EXISTS authorized_operators_json" in q for q in executed_sql)


def test_cli_export_evidence_uses_actual_active_policy_metadata(tmp_path: Path) -> None:
    db_path = tmp_path / "exp.db"
    out_json = tmp_path / "evidence.json"
    storage = GateStorage(db_path)
    storage.save_policy_history("enterprise-erp", "admin", "version: '4.2'\nname: 'acme-erp-policy'\ndefault_action: deny\n")
    storage.append_audit(tenant_id="default", event_type="evaluation", action="allow", reason="test")
    storage.close()

    cli_main(["export-evidence", "--db", str(db_path), "--format", "json", "--out", str(out_json)])
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["policy"]["name"] == "acme-erp-policy"
    assert "4.2" in data["policy"]["version"]


def test_bundled_policies_present_for_wheel() -> None:
    bundled = Path("src/averoft_gate/bundled_policies")
    for fname in ("enterprise_erp.yaml", "construction_ops.yaml", "devops_guard.yaml"):
        assert (bundled / fname).exists(), f"Missing bundled policy {fname}"
