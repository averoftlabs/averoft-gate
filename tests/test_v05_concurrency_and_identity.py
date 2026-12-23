import base64
import concurrent.futures
import json
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings
from averoft_gate.mcp_stdio import handle_stdio_message
from averoft_gate.oidc import validate_oidc_claims, verify_id_token_signature_with_jwks
from averoft_gate.rate_limiter import RedisRateLimiter
from averoft_gate.security import hash_password
from averoft_gate.service import GateService
from averoft_gate.storage import GateStorage


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_b64u(val: int) -> str:
    return _b64u(val.to_bytes((val.bit_length() + 7) // 8, "big"))


def _make_client(tmp_path: Path) -> TestClient:
    return TestClient(
        create_app(
            Settings(
                db_path=tmp_path / "v05.db",
                policy_path=Path("policies/enterprise_erp.yaml"),
                secret_key="v05-strong-secret-key-0123456789abcdef",
                secret_keys=("v05-strong-secret-key-0123456789abcdef",),
                auth_required=True,
                demo_mode=False,
            )
        )
    )


def test_atomic_concurrent_duplicate_voting_stress(tmp_path: Path) -> None:
    """20 rounds x 8 simultaneous threads voting as the same reviewer: ALWAYS exactly 1 succeeds."""
    storage = GateStorage(tmp_path / "stress.db")
    try:
        for rnd in range(20):
            apr = storage.create_approval(
                tenant_id="default",
                decision_id=f"dec_{rnd}",
                agent_id="bot",
                agent_role="finance",
                session_id="s1",
                environment="production",
                tool="approve_purchase_order",
                arguments_redacted={"amount": 15000},
                arguments_hash="h",
                rule_id="r1",
                rule_name="Rule",
                rule_type="policy",
                severity="high",
                reason="Approve PO",
                required_roles=["finance"],
                quorum=1,
                ttl_seconds=3600,
            )

            barrier = threading.Barrier(8)

            def _vote(_: int) -> bool:
                barrier.wait()
                try:
                    storage.record_approval_vote(apr.approval_id, "Alice", "finance", "approve", "ok")
                    return True
                except ValueError:
                    return False

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(_vote, range(8)))

            assert sum(results) == 1, f"Round {rnd}: expected 1 success, got {sum(results)}"
            final = storage.get_approval(apr.approval_id)
            assert final is not None and len(final.votes) == 1 and final.status == "approved"
    finally:
        storage.close()


def test_atomic_concurrent_distinct_quorum_voting(tmp_path: Path) -> None:
    """Two distinct approvers voting simultaneously on a quorum=2 approval must BOTH persist."""
    storage = GateStorage(tmp_path / "quorum.db")
    try:
        apr = storage.create_approval(
            tenant_id="default",
            decision_id="dec_q",
            agent_id="bot",
            agent_role="finance",
            session_id="s1",
            environment="production",
            tool="approve_purchase_order",
            arguments_redacted={"amount": 35000},
            arguments_hash="h",
            rule_id="exec",
            rule_name="Exec Quorum",
            rule_type="policy",
            severity="critical",
            reason="Need 2 approvers",
            required_roles=["cfo", "vp_finance"],
            quorum=2,
            ttl_seconds=3600,
        )
        barrier = threading.Barrier(2)

        def _vote(who: tuple[str, str]) -> str:
            barrier.wait()
            rec = storage.record_approval_vote(apr.approval_id, who[0], who[1], "approve", "ok")
            return rec.status

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            list(ex.map(_vote, [("cfo.alice", "cfo"), ("vp.bob", "vp_finance")]))

        final = storage.get_approval(apr.approval_id)
        assert final is not None
        assert len(final.votes) == 2
        assert final.status == "approved"
    finally:
        storage.close()


def test_jwt_and_stdio_identity_spoofing_blocked(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    storage = client.app.state.service.storage
    storage.create_user(
        email="fin@test.local",
        display_name="Finance User",
        password_hash=hash_password("FinPass!12345"),
        roles=["finance"],
        tenant_id="default",
    )
    tok = client.post("/v1/auth/login", json={"email": "fin@test.local", "password": "FinPass!12345"}).json()["access_token"]
    fin_hdr = {"Authorization": f"Bearer {tok}"}

    # JWT user with only `finance` role CANNOT spoof `agent_role: cfo`
    spoof = client.post(
        "/v1/evaluate",
        headers=fin_hdr,
        json={"agent_id": "my-bot", "agent_role": "cfo", "tool": "get_vendor_details", "arguments": {}},
    )
    assert spoof.status_code == 403

    # JWT user CANNOT supply an arbitrary unregistered agent_id (prevents bypassing registry controls!)
    unreg = client.post(
        "/v1/evaluate",
        headers=fin_hdr,
        json={"agent_id": "my-bot", "agent_role": "finance", "tool": "get_vendor_details", "arguments": {}},
    )
    assert unreg.status_code == 403

    # Direct human action (self `user:<id>`) is allowed and attributed server-side
    fin_user = storage.get_user_by_email("fin@test.local")
    ok = client.post(
        "/v1/evaluate",
        headers=fin_hdr,
        json={"agent_id": f"user:{fin_user['user_id']}", "agent_role": "finance", "tool": "get_vendor_details", "arguments": {}},
    )
    assert ok.status_code == 200

    # Acting as a registered agent enforces its tool allow-list & max_tx_amount
    storage.register_agent(
        tenant_id="default",
        agent_id="fin-registered-1",
        display_name="Registered Finance Agent",
        owner_department="finance",
        assigned_role="finance",
        permitted_tools=["get_*"],
        max_tx_amount=1000,
        environment="production",
        bound_token_id=None,
        expires_days=30,
        created_by="system",
    )
    assert client.post(
        "/v1/evaluate",
        headers=fin_hdr,
        json={"agent_id": "fin-registered-1", "agent_role": "finance", "tool": "create_purchase_order", "arguments": {"amount": 50}},
    ).status_code == 403
    assert client.post(
        "/v1/evaluate",
        headers=fin_hdr,
        json={"agent_id": "fin-registered-1", "agent_role": "finance", "tool": "get_vendor_details", "arguments": {}},
    ).status_code == 200

    # MCP stdio proxy blocks untrusted _meta role/identity override
    svc = GateService(Settings(db_path=tmp_path / "stdio.db", policy_path=Path("policies/enterprise_erp.yaml"), secret_key="s" * 32, secret_keys=("s" * 32,), auth_required=False, demo_mode=True))
    try:
        fwd, err = handle_stdio_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_vendor_details", "_meta": {"agent_id": "cfo-bot", "agent_role": "cfo"}}},
            svc,
            agent_id="local-buyer",
            agent_role="procurement",
        )
        assert fwd is False and err is not None and err["error"]["data"]["rule_id"] == "identity-spoof-attempt"
    finally:
        svc.storage.close()


def test_redis_atomic_lua_concurrent_burst() -> None:
    lock = threading.Lock()
    buckets: dict[str, dict[str, float]] = {}

    def _lua(keys, args):
        with lock:
            k = keys[0]
            now_ms, cutoff_ms, max_calls, _ttl, member = args
            b = {m: sc for m, sc in buckets.get(k, {}).items() if sc > cutoff_ms}
            buckets[k] = b
            if len(b) >= max_calls:
                return [0, len(b)]
            b[member] = now_ms
            return [1, len(b)]

    rl = RedisRateLimiter.__new__(RedisRateLimiter)
    rl._prefix = "stress:"
    rl._script = _lua

    barrier = threading.Barrier(12)

    def _hit(_: int) -> bool:
        barrier.wait()
        allowed, _ = rl.check_and_record("t:bot:cap", max_calls=5, window_seconds=60)
        return allowed

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        allowed_flags = list(ex.map(_hit, range(12)))
    assert sum(allowed_flags) == 5


def test_oidc_hardened_checks_rsa_size_kid_use_nbf_azp() -> None:
    now = int(time.time())
    # Weak 1024-bit RSA key must be rejected
    weak_priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    wn = weak_priv.public_key().public_numbers()
    weak_jwk = {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": _int_b64u(wn.n), "e": _int_b64u(wn.e)}
    h = _b64u(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
    p = _b64u(json.dumps({"iss": "https://idp", "aud": "c", "nonce": "n", "exp": now + 60}).encode())
    sig = weak_priv.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    with pytest.raises(ValueError, match="below minimum"):
        verify_id_token_signature_with_jwks(f"{h}.{p}.{_b64u(sig)}", [weak_jwk])

    # Future nbf & multi-audience missing azp rejected
    with pytest.raises(ValueError, match="nbf"):
        validate_oidc_claims({"iss": "https://idp", "aud": "c", "nonce": "n", "exp": now + 600, "nbf": now + 300}, expected_issuer="https://idp", expected_audience="c", expected_nonce="n")
    with pytest.raises(ValueError, match="azp"):
        validate_oidc_claims({"iss": "https://idp", "aud": ["c", "other"], "nonce": "n", "exp": now + 600}, expected_issuer="https://idp", expected_audience="c", expected_nonce="n")

    # Multi-key JWKS rejects token missing kid
    with pytest.raises(ValueError, match="missing required 'kid'"):
        h_no_kid = _b64u(json.dumps({"alg": "RS256"}).encode())
        verify_id_token_signature_with_jwks(f"{h_no_kid}.{p}.{_b64u(sig)}", [weak_jwk, {**weak_jwk, "kid": "k2"}])
