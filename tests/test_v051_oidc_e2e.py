"""End-to-end OIDC Authorization Code + PKCE + JWKS RS256 callback test."""

import base64
import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from averoft_gate.app import create_app
from averoft_gate.config import Settings


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_b64u(val: int) -> str:
    return _b64u(val.to_bytes((val.bit_length() + 7) // 8, "big"))


def test_oidc_login_and_callback_e2e_pkce_jwks_role_mapping(monkeypatch, tmp_path: Path) -> None:
    issuer = "https://idp.averoft.example"
    client_id = "averoft-gate-web"
    redirect_uri = "http://testserver/v1/auth/oidc/callback"

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "idp-key-1", "use": "sig", "alg": "RS256", "n": _int_b64u(pub_nums.n), "e": _int_b64u(pub_nums.e)}

    captured = {}

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "userinfo_endpoint": f"{issuer}/userinfo",
                    "jwks_uri": f"{issuer}/jwks",
                },
            )
        if url.endswith("/jwks"):
            return httpx.Response(200, json={"keys": [jwk]})
        if url.endswith("/token"):
            now = int(time.time())
            claims = {
                "iss": issuer,
                "aud": client_id,
                "sub": "oidc-sub-42",
                "email": "dana@company.example",
                "name": "Dana CFO",
                "nonce": captured["nonce"],
                "iat": now,
                "exp": now + 600,
            }
            h = _b64u(json.dumps({"alg": "RS256", "kid": "idp-key-1", "typ": "JWT"}, separators=(",", ":")).encode())
            p = _b64u(json.dumps(claims, separators=(",", ":")).encode())
            sig = priv.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            id_token = f"{h}.{p}.{_b64u(sig)}"
            body_text = request.content.decode("utf-8")
            assert "code_verifier=" in body_text
            return httpx.Response(200, json={"access_token": "idp-access-tok", "id_token": id_token})
        if url.endswith("/userinfo"):
            # Attempted external privilege claim (`platform_admin`) must be ignored!
            return httpx.Response(
                200,
                json={"email": "dana@company.example", "name": "Dana CFO", "roles": ["Okta-CFO", "platform_admin"]},
            )
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(_mock_handler)

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _patched_client)

    cfg = Settings(
        db_path=tmp_path / "oidc_e2e.db",
        policy_path=Path("policies/enterprise_erp.yaml"),
        secret_key="oidc-e2e-strong-secret-key-0123456789",
        secret_keys=("oidc-e2e-strong-secret-key-0123456789",),
        auth_required=True,
        demo_mode=False,
        environment="development",
        oidc_issuer=issuer,
        oidc_client_id=client_id,
        oidc_client_secret="idp-secret",
        oidc_redirect_uri=redirect_uri,
        oidc_role_map={"Okta-CFO": "cfo"},
    )
    client = TestClient(create_app(cfg), base_url="http://testserver")

    # 1. Start login -> verify PKCE S256, nonce, and HttpOnly state cookie
    login_resp = client.get("/v1/auth/oidc/login", follow_redirects=False)
    assert login_resp.status_code in (302, 307)
    parsed_qs = parse_qs(urlparse(login_resp.headers["location"]).query)
    assert parsed_qs["code_challenge_method"] == ["S256"]
    assert "code_challenge" in parsed_qs
    captured["nonce"] = parsed_qs["nonce"][0]
    state = parsed_qs["state"][0]
    assert "ag_oidc_state" in login_resp.cookies

    # 2. Bad state rejected (attach state cookie directly on client to avoid Starlette deprecation warning)
    client.cookies.update(login_resp.cookies)
    bad = client.get("/v1/auth/oidc/callback?code=abc&state=wrong-state")
    assert bad.status_code == 400

    # 3. Valid callback verifies RS256 JWKS + nonce + PKCE and maps ONLY `Okta-CFO` -> `cfo`
    cb = client.get(f"/v1/auth/oidc/callback?code=auth-code-123&state={state}")
    assert cb.status_code == 200
    data = cb.json()
    assert data["email"] == "dana@company.example"
    assert data["roles"] == ["cfo"]
    assert "platform_admin" not in data["roles"]
