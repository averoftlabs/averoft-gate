"""Cryptographic OIDC ID-token JWKS verification & explicit safe role mapping.

Supports RS256 (RSA PKCS#1 v1.5 + SHA-256) and ES256 (ECDSA P-256 + SHA-256)
using `cryptography` (installed via `averoft-gate[sso]`).
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from typing import Any

import httpx

PRIVILEGED_INTERNAL_ROLES = frozenset({"platform_admin", "admin", "tenant_admin"})


def _b64url_decode_bytes(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _b64url_to_int(encoded: str) -> int:
    return int.from_bytes(_b64url_decode_bytes(encoded), "big")


class JWKSCache:
    """In-memory JWKS cache with configurable TTL and refresh-on-miss."""

    def __init__(self, ttl_seconds: int = 3600) -> None:
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}

    async def get_keys(self, jwks_uri: str, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        entry = self._cache.get(jwks_uri)
        if entry and not force_refresh and (now - entry[0]) < self.ttl_seconds:
            return entry[1]
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(jwks_uri)
            resp.raise_for_status()
            keys = resp.json().get("keys") or []
        self._cache[jwks_uri] = (now, keys)
        return keys

    def prime(self, jwks_uri: str, keys: list[dict[str, Any]]) -> None:
        """Seed cache (useful for testing or pinned JWKS deployments)."""
        self._cache[jwks_uri] = (time.time(), keys)


def _load_crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        return InvalidSignature, hashes, ec, padding, rsa, encode_dss_signature
    except ImportError as exc:
        raise RuntimeError(
            "OIDC cryptographic JWKS verification requires 'cryptography'. "
            "Install it with: pip install 'averoft-gate[sso]'"
        ) from exc


def verify_id_token_signature_with_jwks(
    id_token: str,
    jwks: list[dict[str, Any]],
    *,
    require_kid: bool | None = None,
    min_rsa_bits: int = 2048,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Cryptographically verifies an OIDC JWT (RS256 or ES256) against a JWKS list.

    Checks JWK `use`, `alg`, minimum RSA key size (>=2048 bits), and requires `kid`
    when multiple keys are published (or when `require_kid=True`).
    """
    InvalidSignature, hashes, ec, padding, rsa, encode_dss_signature = _load_crypto()

    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed OIDC id_token.")
    h_b64, p_b64, s_b64 = parts

    try:
        header = json.loads(_b64url_decode_bytes(h_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode_bytes(p_b64).decode("utf-8"))
        signature = _b64url_decode_bytes(s_b64)
    except Exception as exc:
        raise ValueError(f"Failed to decode OIDC id_token: {exc}") from exc

    alg = str(header.get("alg", ""))
    kid = header.get("kid")
    if alg not in ("RS256", "ES256"):
        raise ValueError(f"Unsupported OIDC id_token algorithm '{alg}' (only RS256/ES256 allowed).")

    kid_required = (len(jwks) > 1) if require_kid is None else require_kid
    if kid_required and not kid:
        raise ValueError("OIDC id_token missing required 'kid' header.")

    candidates = [k for k in jwks if (kid is None or k.get("kid") == kid)]
    if not candidates:
        raise ValueError(f"No matching JWK found for kid='{kid}'.")

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    for jwk in candidates:
        if jwk.get("use") and jwk.get("use") != "sig":
            continue
        if jwk.get("alg") and jwk.get("alg") != alg:
            continue
        kty = jwk.get("kty")
        try:
            if alg == "RS256" and kty == "RSA":
                modulus = _b64url_to_int(jwk["n"])
                if modulus.bit_length() < min_rsa_bits:
                    raise ValueError(f"RSA JWK key size {modulus.bit_length()} bits is below minimum {min_rsa_bits}.")
                pub = rsa.RSAPublicNumbers(e=_b64url_to_int(jwk["e"]), n=modulus).public_key()
                pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
                return header, claims
            if alg == "ES256" and kty == "EC" and jwk.get("crv") == "P-256":
                if len(signature) != 64:
                    continue
                r = int.from_bytes(signature[:32], "big")
                s = int.from_bytes(signature[32:], "big")
                der_sig = encode_dss_signature(r, s)
                pub_ec = ec.EllipticCurvePublicNumbers(
                    x=_b64url_to_int(jwk["x"]),
                    y=_b64url_to_int(jwk["y"]),
                    curve=ec.SECP256R1(),
                ).public_key()
                pub_ec.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
                return header, claims
        except InvalidSignature:
            continue
        except ValueError:
            raise
        except Exception:
            continue

    raise ValueError("OIDC id_token cryptographic signature verification failed.")


def validate_oidc_claims(
    claims: dict[str, Any],
    *,
    expected_issuer: str,
    expected_audience: str,
    expected_nonce: str,
    clock_skew_seconds: int = 60,
) -> dict[str, Any]:
    now = int(time.time())
    if str(claims.get("iss", "")).rstrip("/") != expected_issuer.rstrip("/"):
        raise ValueError("OIDC id_token issuer mismatch.")
    aud = claims.get("aud")
    if isinstance(aud, list):
        if expected_audience not in aud:
            raise ValueError("OIDC id_token audience mismatch.")
        if len(aud) > 1 and str(claims.get("azp", "")) != expected_audience:
            raise ValueError("OIDC multi-audience id_token missing or mismatched 'azp' claim.")
    elif aud != expected_audience:
        raise ValueError("OIDC id_token audience mismatch.")
    if int(claims.get("exp", 0)) < (now - clock_skew_seconds):
        raise ValueError("OIDC id_token has expired.")
    nbf = claims.get("nbf")
    if nbf is not None and int(nbf) > (now + clock_skew_seconds):
        raise ValueError("OIDC id_token is not yet valid (nbf).")
    iat = claims.get("iat")
    if iat is not None and int(iat) > (now + clock_skew_seconds):
        raise ValueError("OIDC id_token issued in the future.")
    if not secrets.compare_digest(str(claims.get("nonce", "")), expected_nonce):
        raise ValueError("OIDC id_token nonce mismatch.")
    return claims


def map_external_oidc_roles(
    external_roles: Any,
    role_map: dict[str, str],
    *,
    default_role: str = "approver",
) -> list[str]:
    """Explicitly map IdP group/role claims to internal Averoft Gate roles.

    Security invariant: external IdP claims can NEVER directly grant privileged
    internal roles (`platform_admin`, `admin`, `tenant_admin`) unless explicitly
    configured in `role_map` by an operator.
    """
    if isinstance(external_roles, str):
        raw_list = [external_roles]
    elif isinstance(external_roles, (list, tuple, set)):
        raw_list = [str(r) for r in external_roles]
    else:
        raw_list = []

    mapped: list[str] = []
    for ext in raw_list:
        if ext in role_map:
            internal = role_map[ext].strip()
            if internal and internal not in mapped:
                mapped.append(internal)
        elif not role_map:
            # When no explicit role map is set, ignore privileged claims!
            norm = ext.strip().lower()
            if norm and norm not in PRIVILEGED_INTERNAL_ROLES and norm not in mapped:
                mapped.append(norm)

    return mapped or [default_role]
