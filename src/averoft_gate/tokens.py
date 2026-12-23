from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Sequence


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _normalize_keys(keys: str | Sequence[str]) -> tuple[str, ...]:
    if isinstance(keys, str):
        return (keys,)
    return tuple(k for k in keys if k)


def mint_continuation_token(
    secret_key: str | Sequence[str],
    approval_id: str,
    agent_id: str,
    tool: str,
    arguments_hash: str,
    ttl_seconds: int = 3600,
    tenant_id: str = "default",
) -> str:
    keys = _normalize_keys(secret_key)
    active_key = keys[0]
    kid = hashlib.sha256(active_key.encode("utf-8")).hexdigest()[:8]
    payload = {
        "aid": approval_id,
        "agt": agent_id,
        "tol": tool,
        "arg": arguments_hash,
        "ten": tenant_id,
        "kid": kid,
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    encoded = _b64url_encode(raw)
    sig = hmac.new(active_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64url_encode(sig)}"


def verify_continuation_token(secret_keys: str | Sequence[str], token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("Malformed continuation token.")
    encoded, sig_b64 = parts
    keys = _normalize_keys(secret_keys)

    matched = False
    for key in keys:
        expected_sig = hmac.new(key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
        if hmac.compare_digest(sig_b64, _b64url_encode(expected_sig)):
            matched = True
            break
    if not matched:
        raise ValueError("Invalid continuation token signature.")

    payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Continuation token has expired.")
    return payload


def canonical_args_hash(arguments: dict[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_webhook_payload(secret: str, body_bytes: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_signature(secret: str, body_bytes: bytes, signature_header: str) -> bool:
    expected = sign_webhook_payload(secret, body_bytes)
    return hmac.compare_digest(expected, signature_header.strip())


def verify_slack_signature(signing_secret: str, timestamp: str, body_bytes: bytes, signature: str, max_skew: int = 300) -> bool:
    try:
        ts_int = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts_int) > max_skew:
        return False
    basestring = f"v0:{timestamp}:".encode("utf-8") + body_bytes
    digest = hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    expected = f"v0={digest}"
    return hmac.compare_digest(expected, signature.strip())
