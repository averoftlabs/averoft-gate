from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from .tokens import _b64url_decode, _b64url_encode

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${base64.b64encode(salt).decode('ascii')}${base64.b64encode(derived).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_api_token() -> tuple[str, str, str]:
    """Returns (raw_token, prefix, sha256_hash)."""
    raw = f"ag_live_{secrets.token_urlsafe(32)}"
    prefix = raw[:14]
    token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_pkce_pair() -> tuple[str, str]:
    """Returns (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = _b64url_encode(digest)
    return verifier, challenge


def mint_session_jwt(
    secret_key: str,
    *,
    user_id: str,
    email: str,
    display_name: str,
    roles: list[str],
    tenant_id: str,
    ttl_seconds: int = 28800,
) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "email": email,
        "name": display_name,
        "roles": roles,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_session_jwt(secret_keys: str | Sequence[str], token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT token.")
    h_b64, p_b64, s_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    keys = (secret_keys,) if isinstance(secret_keys, str) else tuple(secret_keys)
    valid = False
    for k in keys:
        expected = _b64url_encode(hmac.new(k.encode("utf-8"), signing_input, hashlib.sha256).digest())
        if hmac.compare_digest(expected, s_b64):
            valid = True
            break
    if not valid:
        raise ValueError("Invalid JWT signature.")
    payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Session token has expired.")
    return payload


def sign_oidc_state_cookie(secret_key: str, data: dict[str, Any], ttl_seconds: int = 300) -> str:
    payload = {**data, "exp": int(time.time()) + ttl_seconds}
    encoded = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64url_encode(hmac.new(secret_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest())
    return f"{encoded}.{sig}"


def verify_oidc_state_cookie(secret_keys: Sequence[str], cookie_val: str) -> dict[str, Any]:
    parts = cookie_val.split(".")
    if len(parts) != 2:
        raise ValueError("Malformed OIDC state cookie.")
    encoded, sig = parts
    matched = False
    for k in secret_keys:
        expected = _b64url_encode(hmac.new(k.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest())
        if hmac.compare_digest(expected, sig):
            matched = True
            break
    if not matched:
        raise ValueError("Invalid OIDC state cookie signature.")
    payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("OIDC session expired.")
    return payload


def decode_jwt_unverified_claims(token: str) -> dict[str, Any]:
    """Extract claims from an ID token received directly over TLS from the OIDC token endpoint."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed OIDC id_token.")
    return json.loads(_b64url_decode(parts[1]).decode("utf-8"))


@dataclass
class AuthPrincipal:
    principal_id: str
    email: str
    display_name: str
    roles: list[str]
    tenant_id: str
    auth_method: str  # "demo_anonymous" | "jwt" | "api_token" | "admin_key"
    scopes: list[str] = field(default_factory=lambda: ["*"])

    def has_any_role(self, allowed_roles: Sequence[str]) -> bool:
        if "platform_admin" in self.roles and self.auth_method != "api_token":
            return True
        if "admin" in self.roles or "tenant_admin" in self.roles:
            return True
        lowered = {r.lower() for r in self.roles}
        return any(r.lower() in lowered for r in allowed_roles)

    def is_platform_admin(self) -> bool:
        """Global cross-tenant access is strictly forbidden for tenant-bound API tokens."""
        return self.auth_method != "api_token" and "platform_admin" in self.roles

    def has_scope(self, required_scope: str) -> bool:
        if "*" in self.scopes:
            return True
        if required_scope in self.scopes:
            return True
        # Support prefix wildcards like "approvals:*"
        prefix = required_scope.split(":", 1)[0] + ":*"
        return prefix in self.scopes
