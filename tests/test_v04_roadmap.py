import base64
import inspect
import json
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from averoft_gate.oidc import (
    map_external_oidc_roles,
    validate_oidc_claims,
    verify_id_token_signature_with_jwks,
)
from averoft_gate.pg_storage import PostgresStorage
from averoft_gate.rate_limiter import RedisRateLimiter
from averoft_gate.storage import GateStorage


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_b64u(val: int) -> str:
    length = (val.bit_length() + 7) // 8
    return _b64u(val.to_bytes(length, "big"))


def _make_rs256_jwt(priv_key, kid: str, claims: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    pub_nums = priv_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": _int_b64u(pub_nums.n),
        "e": _int_b64u(pub_nums.e),
    }
    h = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
    p = _b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = priv_key.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64u(sig)}", jwk


def _make_es256_jwt(priv_key, kid: str, claims: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    pub_nums = priv_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "alg": "ES256",
        "x": _int_b64u(pub_nums.x),
        "y": _int_b64u(pub_nums.y),
    }
    h = _b64u(json.dumps({"alg": "ES256", "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
    p = _b64u(json.dumps(claims, separators=(",", ":")).encode())
    der_sig = priv_key.sign(f"{h}.{p}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{h}.{p}.{_b64u(raw_sig)}", jwk


def test_oidc_jwks_rs256_and_es256_signature_verification() -> None:
    now = int(time.time())
    claims = {
        "iss": "https://idp.company.example",
        "aud": "averoft-gate-client",
        "sub": "u-123",
        "email": "cfo@company.example",
        "nonce": "nonce-xyz",
        "iat": now,
        "exp": now + 600,
    }

    # RS256 valid + tampered + wrong kid
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rs_token, rs_jwk = _make_rs256_jwt(rsa_priv, "rsa-key-1", claims)
    hdr, verified = verify_id_token_signature_with_jwks(rs_token, [rs_jwk])
    assert hdr["kid"] == "rsa-key-1" and verified["email"] == "cfo@company.example"
    validate_oidc_claims(
        verified,
        expected_issuer="https://idp.company.example",
        expected_audience="averoft-gate-client",
        expected_nonce="nonce-xyz",
    )

    # Tampered payload must FAIL signature verification
    parts = rs_token.split(".")
    evil_payload = _b64u(json.dumps({**claims, "email": "attacker@evil.example"}).encode())
    with pytest.raises(ValueError, match="signature"):
        verify_id_token_signature_with_jwks(f"{parts[0]}.{evil_payload}.{parts[2]}", [rs_jwk])

    # Unknown kid must FAIL
    with pytest.raises(ValueError, match="No matching JWK"):
        verify_id_token_signature_with_jwks(rs_token, [{**rs_jwk, "kid": "other-kid"}])

    # ES256 valid
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    es_token, es_jwk = _make_es256_jwt(ec_priv, "ec-key-1", claims)
    hdr_e, verified_e = verify_id_token_signature_with_jwks(es_token, [es_jwk])
    assert hdr_e["alg"] == "ES256" and verified_e["sub"] == "u-123"

    # Bad nonce / issuer / audience rejected
    with pytest.raises(ValueError, match="nonce"):
        validate_oidc_claims(verified, expected_issuer="https://idp.company.example", expected_audience="averoft-gate-client", expected_nonce="wrong")
    with pytest.raises(ValueError, match="issuer"):
        validate_oidc_claims(verified, expected_issuer="https://evil.example", expected_audience="averoft-gate-client", expected_nonce="nonce-xyz")
    with pytest.raises(ValueError, match="audience"):
        validate_oidc_claims(verified, expected_issuer="https://idp.company.example", expected_audience="other-client", expected_nonce="nonce-xyz")


def test_oidc_external_role_mapping_blocks_auto_privilege_escalation() -> None:
    # Without explicit map: privileged claims are STRIPPED!
    assert map_external_oidc_roles(["platform_admin", "admin", "tenant_admin"], {}) == ["approver"]
    assert map_external_oidc_roles(["finance", "platform_admin"], {}) == ["finance"]

    # With explicit operator-controlled map: only mapped roles are granted
    role_map = {"Okta-CFO": "cfo", "Okta-Finance": "finance"}
    assert map_external_oidc_roles(["Okta-CFO", "platform_admin"], role_map) == ["cfo"]
    assert map_external_oidc_roles(["Unmapped-Group"], role_map) == ["approver"]


def test_postgres_storage_full_method_parity_with_sqlite() -> None:
    sqlite_methods = {
        name for name, _ in inspect.getmembers(GateStorage, predicate=inspect.isfunction) if not name.startswith("_")
    }
    pg_methods = {
        name for name, _ in inspect.getmembers(PostgresStorage, predicate=inspect.isfunction) if not name.startswith("_")
    }
    missing = sqlite_methods - pg_methods
    assert not missing, f"PostgresStorage missing methods: {sorted(missing)}"

    # Verify parameter signatures match for every shared public method
    for name in sorted(sqlite_methods):
        s_params = list(inspect.signature(getattr(GateStorage, name)).parameters.keys())
        p_params = list(inspect.signature(getattr(PostgresStorage, name)).parameters.keys())
        assert s_params == p_params, f"Signature mismatch on {name}: sqlite={s_params} vs pg={p_params}"


def test_redis_rate_limiter_atomic_sliding_window_logic() -> None:
    import threading
    from averoft_gate.rate_limiter import SLIDING_WINDOW_LUA

    assert "ZREMRANGEBYSCORE" in SLIDING_WINDOW_LUA
    assert "ZCARD" in SLIDING_WINDOW_LUA
    assert "ZADD" in SLIDING_WINDOW_LUA

    # Simulate single-threaded atomic Redis Lua execution
    lock = threading.Lock()
    store: dict[str, dict[str, float]] = {}

    def _atomic_lua(keys, args):
        with lock:
            key = keys[0]
            now_ms, cutoff_ms, max_calls, _ttl, member = args
            bucket = {m: sc for m, sc in store.get(key, {}).items() if sc > cutoff_ms}
            store[key] = bucket
            if len(bucket) >= max_calls:
                return [0, len(bucket)]
            bucket[member] = now_ms
            return [1, len(bucket)]

    rl = RedisRateLimiter.__new__(RedisRateLimiter)
    rl._prefix = "test:"
    rl._script = _atomic_lua

    assert rl.check_and_record("t:a:r", max_calls=2, window_seconds=60) == (True, 1)
    assert rl.check_and_record("t:a:r", max_calls=2, window_seconds=60) == (True, 2)
    assert rl.check_and_record("t:a:r", max_calls=2, window_seconds=60) == (False, 2)
