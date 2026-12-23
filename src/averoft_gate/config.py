from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

KNOWN_INSECURE_SECRETS = frozenset(
    {
        "",
        "change-me",
        "change-me-in-production-averoft-gate",
        "replace-with-strong-random-key",
        "replace-with-32-byte-random-secret-key-1",
        "replace-me-with-strong-32-byte-random-secret",
        "replace-me-with-strong-random-secret",
        "secret",
        "dev-secret",
    }
)


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_keys() -> tuple[str, ...]:
    multi = os.getenv("GATE_SECRET_KEYS", "").strip()
    if multi:
        keys = tuple(k.strip() for k in multi.split(",") if k.strip())
        if keys:
            return keys
    single = os.getenv("GATE_SECRET_KEY", "").strip()
    return (single,) if single else ()


def _parse_role_map() -> dict[str, str]:
    raw = os.getenv("GATE_OIDC_ROLE_MAP", "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("GATE_OIDC_ROLE_MAP must be a JSON object mapping external roles to internal roles.")
    return {str(k): str(v) for k, v in parsed.items()}


@dataclass(frozen=True)
class Settings:
    host: str = field(default_factory=lambda: os.getenv("GATE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("GATE_PORT", "8080")))
    db_path: Path = field(default_factory=lambda: Path(os.getenv("GATE_DB_PATH", "data/averoft_gate.db")))
    database_url: str | None = field(default_factory=lambda: os.getenv("GATE_DATABASE_URL") or None)
    redis_url: str | None = field(default_factory=lambda: os.getenv("GATE_REDIS_URL") or None)
    policy_path: Path = field(default_factory=lambda: Path(os.getenv("GATE_POLICY_PATH", "policies/enterprise_erp.yaml")))

    # Multi-key rotation: index 0 is active signing key; all keys accepted for verification.
    secret_keys: tuple[str, ...] = field(default_factory=_parse_keys)
    secret_key: str = field(default_factory=lambda: (_parse_keys()[0] if _parse_keys() else ""))

    # Secure-by-default authentication: mandatory unless explicit demo mode is enabled.
    auth_required: bool = field(default_factory=lambda: _bool_env("GATE_AUTH_REQUIRED", True))
    demo_mode: bool = field(default_factory=lambda: _bool_env("GATE_DEMO_MODE", False))
    admin_api_key: str | None = field(default_factory=lambda: os.getenv("GATE_ADMIN_API_KEY") or None)
    session_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("GATE_SESSION_TTL_SECONDS", "28800")))
    default_tenant: str = field(default_factory=lambda: os.getenv("GATE_DEFAULT_TENANT", "default"))

    # Optional OIDC / SSO (Authorization Code + PKCE S256 + nonce + JWKS signature verification)
    oidc_issuer: str | None = field(default_factory=lambda: os.getenv("GATE_OIDC_ISSUER") or None)
    oidc_client_id: str | None = field(default_factory=lambda: os.getenv("GATE_OIDC_CLIENT_ID") or None)
    oidc_client_secret: str | None = field(default_factory=lambda: os.getenv("GATE_OIDC_CLIENT_SECRET") or None)
    oidc_redirect_uri: str | None = field(default_factory=lambda: os.getenv("GATE_OIDC_REDIRECT_URI") or None)
    oidc_roles_claim: str = field(default_factory=lambda: os.getenv("GATE_OIDC_ROLES_CLAIM", "roles"))
    oidc_role_map: dict[str, str] = field(default_factory=_parse_role_map)

    # Integrations (ChatOps, MCP Upstream, SIEM)
    webhook_url: str | None = field(default_factory=lambda: os.getenv("GATE_WEBHOOK_URL") or None)
    webhook_secret: str | None = field(default_factory=lambda: os.getenv("GATE_WEBHOOK_SECRET") or None)
    slack_signing_secret: str | None = field(default_factory=lambda: os.getenv("GATE_SLACK_SIGNING_SECRET") or None)
    slack_webhook_url: str | None = field(default_factory=lambda: os.getenv("GATE_SLACK_WEBHOOK_URL") or None)
    teams_webhook_url: str | None = field(default_factory=lambda: os.getenv("GATE_TEAMS_WEBHOOK_URL") or None)
    teams_signing_secret: str | None = field(default_factory=lambda: os.getenv("GATE_TEAMS_SIGNING_SECRET") or None)
    siem_url: str | None = field(default_factory=lambda: os.getenv("GATE_SIEM_URL") or None)
    siem_secret: str | None = field(default_factory=lambda: os.getenv("GATE_SIEM_SECRET") or None)
    mcp_upstream_url: str | None = field(default_factory=lambda: os.getenv("GATE_MCP_UPSTREAM_URL") or None)

    environment: str = field(default_factory=lambda: os.getenv("GATE_ENV", "production"))
    cors_origins: str = field(default_factory=lambda: os.getenv("GATE_CORS_ORIGINS", ""))
    escalation_check_interval: int = field(default_factory=lambda: int(os.getenv("GATE_ESCALATION_INTERVAL", "30")))

    def effective_secret_keys(self) -> tuple[str, ...]:
        ordered: list[str] = []
        if self.secret_key:
            ordered.append(self.secret_key)
        for k in self.secret_keys:
            if k and k not in ordered:
                ordered.append(k)
        return tuple(ordered)

    def allows_anonymous_access(self) -> bool:
        return self.demo_mode and not self.auth_required

    def validate(self) -> None:
        keys = self.effective_secret_keys()
        if not keys:
            raise RuntimeError(
                "Missing signing secret. Set GATE_SECRET_KEYS (recommended, 32+ random chars) "
                "or run `averoft-gate demo` for an ephemeral local demo."
            )
        if not self.demo_mode:
            for k in keys:
                if k.strip().lower() in KNOWN_INSECURE_SECRETS:
                    raise RuntimeError(
                        "Refusing to start with a known placeholder signing secret. "
                        "Generate a strong key: python -c \"import secrets; print(secrets.token_hex(32))\""
                    )
                if len(k.strip()) < 16:
                    raise RuntimeError(
                        "Refusing to start with a weak signing secret (< 16 characters). "
                        "Generate a strong key: python -c \"import secrets; print(secrets.token_hex(32))\""
                    )
        if not self.auth_required and not self.demo_mode:
            raise RuntimeError(
                "GATE_AUTH_REQUIRED=false is forbidden outside explicit demo mode. "
                "Keep authentication enabled, or set GATE_DEMO_MODE=true for local non-production demos only."
            )
