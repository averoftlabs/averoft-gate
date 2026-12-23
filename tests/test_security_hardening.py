import concurrent.futures
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings
from averoft_gate.security import (
    generate_pkce_pair,
    hash_password,
    sign_oidc_state_cookie,
    verify_oidc_state_cookie,
)
from averoft_gate.storage import GateStorage


def _secure_client(tmp_path: Path, **overrides) -> TestClient:
    cfg = Settings(
        db_path=tmp_path / "sec.db",
        policy_path=Path("policies/enterprise_erp.yaml"),
        secret_key="strong-prod-secret-key-0123456789abcdef",
        secret_keys=("strong-prod-secret-key-0123456789abcdef",),
        **overrides,
    )
    return TestClient(create_app(cfg))


def test_default_settings_require_auth_and_reject_placeholder_secrets(tmp_path: Path) -> None:
    # Missing key rejected
    with pytest.raises(RuntimeError, match="Missing signing secret"):
        create_app(Settings(db_path=tmp_path / "a.db", secret_key="", secret_keys=()))

    # Known placeholder rejected
    with pytest.raises(RuntimeError, match="placeholder"):
        create_app(
            Settings(
                db_path=tmp_path / "b.db",
                secret_key="change-me-in-production-averoft-gate",
                secret_keys=("change-me-in-production-averoft-gate",),
            )
        )

    # Disabling auth without explicit demo_mode rejected
    with pytest.raises(RuntimeError, match="GATE_AUTH_REQUIRED=false"):
        create_app(
            Settings(
                db_path=tmp_path / "c.db",
                secret_key="strong-prod-secret-key-0123456789abcdef",
                secret_keys=("strong-prod-secret-key-0123456789abcdef",),
                auth_required=False,
                demo_mode=False,
            )
        )

    # PostgreSQL URL attempts to connect via PostgresStorage (fails loudly if psycopg isn't installed)
    with pytest.raises((RuntimeError, ImportError), match="psycopg|PostgreSQL"):
        create_app(
            Settings(
                db_path=tmp_path / "d.db",
                database_url="postgresql://user:pass@localhost:5432/gate",
                secret_key="strong-prod-secret-key-0123456789abcdef",
                secret_keys=("strong-prod-secret-key-0123456789abcdef",),
            )
        )


def test_anonymous_blocked_by_default_and_cors_closed(tmp_path: Path) -> None:
    client = _secure_client(tmp_path)

    # Anonymous access rejected across all operational routes
    for method, path in [
        ("GET", "/v1/stats"),
        ("GET", "/v1/audit"),
        ("GET", "/v1/policy"),
        ("GET", "/v1/approvals"),
        ("GET", "/metrics"),
        ("POST", "/v1/evaluate"),
    ]:
        resp = client.request(method, path, json={}) if method == "POST" else client.request(method, path)
        assert resp.status_code == 401, f"Expected 401 on {method} {path}, got {resp.status_code}"

    # CORS is NOT wildcard by default
    cors_resp = client.get("/health", headers={"Origin": "https://evil.example"})
    assert cors_resp.headers.get("access-control-allow-origin") is None


def test_api_token_scope_enforcement(tmp_path: Path) -> None:
    client = _secure_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_user(
        email="root@test.local",
        display_name="Root",
        password_hash=hash_password("RootPass123!"),
        roles=["admin", "security_admin"],
        tenant_id="default",
    )
    jwt_tok = client.post("/v1/auth/login", json={"email": "root@test.local", "password": "RootPass123!"}).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {jwt_tok}"}

    # Issue a strictly evaluate-only token (even if given admin role, scope MUST still block!)
    eval_tok = client.post(
        "/v1/tokens",
        headers=admin_hdr,
        json={"name": "eval-only", "roles": ["admin"], "scopes": ["evaluate"]},
    ).json()["token"]
    eval_hdr = {"X-API-Key": eval_tok}

    # Allowed: evaluate
    ok = client.post(
        "/v1/evaluate",
        headers=eval_hdr,
        json={"agent_id": "svc", "tool": "get_vendor_details", "arguments": {"vendor_id": "V1"}},
    )
    assert ok.status_code == 200

    # Forbidden (missing required scopes)
    assert client.get("/v1/audit", headers=eval_hdr).status_code == 403
    assert client.get("/v1/policy", headers=eval_hdr).status_code == 403
    assert client.put("/v1/policy", headers=eval_hdr, json={"yaml_content": "version: '1.0'\nname: x\n"}).status_code == 403
    assert client.post("/v1/agents/freeze", headers=eval_hdr, json={"agent_id": "a"}).status_code == 403
    assert client.post("/v1/tokens", headers=eval_hdr, json={"name": "evil"}).status_code == 403
    assert client.get("/metrics", headers=eval_hdr).status_code == 403
    assert client.post("/mcp", headers=eval_hdr, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 403


def test_cross_tenant_token_and_user_isolation(tmp_path: Path) -> None:
    client = _secure_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_tenant("tenant-b", "Tenant B")
    storage.create_user(
        email="admin-a@test.local",
        display_name="Admin A",
        password_hash=hash_password("PassA123456!"),
        roles=["admin"],
        tenant_id="default",
    )
    storage.create_user(
        email="fin-b@test.local",
        display_name="Finance B",
        password_hash=hash_password("PassB123456!"),
        roles=["finance", "approver"],
        tenant_id="tenant-b",
    )
    tok_a = client.post("/v1/auth/login", json={"email": "admin-a@test.local", "password": "PassA123456!"}).json()["access_token"]
    tok_b = client.post("/v1/auth/login", json={"email": "fin-b@test.local", "password": "PassB123456!"}).json()["access_token"]

    # Register bot-a in default tenant, then create approval inside default tenant
    client.post(
        "/v1/agents",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"agent_id": "bot-a", "display_name": "Bot A", "assigned_role": "admin", "permitted_tools": ["*"]},
    )
    apr_a = client.post(
        "/v1/evaluate",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"agent_id": "bot-a", "tool": "approve_purchase_order", "arguments": {"po_id": "PO-A", "amount": 15000}},
    ).json()["approval_id"]

    # Tenant B finance user CANNOT view, vote on, or query Tenant A
    assert client.get(f"/v1/approvals/{apr_a}", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 404
    assert client.get("/v1/audit?tenant_id=default", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 403


def test_concurrent_audit_writes_and_approval_voting(tmp_path: Path) -> None:
    storage = GateStorage(tmp_path / "conc.db")
    try:
        # 25 concurrent hash-chained audit writes must keep chain 100% intact
        def _write(i: int) -> None:
            storage.append_audit(
                tenant_id="default",
                event_type="evaluation",
                agent_id=f"agent-{i}",
                tool="get_item",
                action="allow",
                reason=f"concurrent write {i}",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_write, range(25)))

        verify = storage.verify_audit_chain("default")
        assert verify.valid is True
        assert verify.total_events == 25

        # Concurrent duplicate vote by same reviewer must succeed at most once
        apr = storage.create_approval(
            tenant_id="default",
            decision_id="dec_1",
            agent_id="bot",
            agent_role="finance",
            session_id="s1",
            environment="production",
            tool="approve_purchase_order",
            arguments_redacted={"amount": 15000},
            arguments_hash="abc",
            rule_id="r1",
            rule_name="Rule",
            rule_type="policy",
            severity="high",
            reason="Need approval",
            required_roles=["finance"],
            quorum=1,
            ttl_seconds=3600,
        )

        def _vote(_: int) -> bool:
            try:
                storage.record_approval_vote(apr.approval_id, "alice", "finance", "approve", "ok")
                return True
            except ValueError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            outcomes = list(ex.map(_vote, range(4)))
        assert sum(outcomes) == 1
    finally:
        storage.close()


def test_oidc_pkce_and_state_cookie_helpers() -> None:
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43 and challenge != verifier

    cookie = sign_oidc_state_cookie("secret-key-1234567890", {"state": "st1", "nonce": "nc1", "code_verifier": verifier})
    parsed = verify_oidc_state_cookie(("secret-key-1234567890",), cookie)
    assert parsed["state"] == "st1"
    assert parsed["nonce"] == "nc1"
    assert parsed["code_verifier"] == verifier

    with pytest.raises(ValueError):
        verify_oidc_state_cookie(("wrong-key-0987654321",), cookie)


def test_helm_secret_template_and_no_hardcoded_secrets() -> None:
    helm_dir = Path("deploy/helm/averoft-gate")
    values_txt = (helm_dir / "values.yaml").read_text(encoding="utf-8")
    secret_tpl = (helm_dir / "templates/secret.yaml").read_text(encoding="utf-8")
    deploy_tpl = (helm_dir / "templates/deployment.yaml").read_text(encoding="utf-8")

    assert "replace-with-strong-random-key" not in values_txt
    assert "existingSecret" in secret_tpl
    assert "required" in secret_tpl
    assert "existingSecret" in deploy_tpl
