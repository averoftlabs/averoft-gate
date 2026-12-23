"""Full runtime PostgreSQL storage adapter for multi-replica Averoft Gate deployments.

Activated automatically when `GATE_DATABASE_URL` starts with `postgresql://` or `postgres://`.
Install optional extra:
    pip install "averoft-gate[postgres]"

Multi-replica safety:
- Hash-chained audit log appends serialize per tenant via `pg_advisory_xact_lock`.
- Approvals, agents, tokens, tenants, kill switch, and break-glass grants share PostgreSQL state.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .models import (
    ApprovalRecord,
    ApprovalVote,
    AuditEvent,
    AuditVerifyResult,
    PolicyVersionRecord,
)
from .storage import GENESIS_HASH, SCHEMA_VERSION, compute_event_hash


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_dt(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str):
        dt = datetime.fromisoformat(val)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return _utc_now()


def _loads_if_str(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


def _tenant_lock_id(tenant_id: str) -> int:
    digest = hashlib.sha256(f"averoft-gate-audit:{tenant_id}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


POSTGRES_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT,
    roles_json JSONB NOT NULL,
    external_identities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    auth_provider TEXT NOT NULL DEFAULT 'local',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    agent_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    owner_department TEXT NOT NULL DEFAULT 'engineering',
    assigned_role TEXT NOT NULL DEFAULT 'agent',
    permitted_tools_json JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    authorized_operators_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_tx_amount DOUBLE PRECISION,
    environment TEXT NOT NULL DEFAULT 'production',
    bound_token_id TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    expires_at TIMESTAMPTZ,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    roles_json JSONB NOT NULL,
    scopes_json JSONB NOT NULL,
    bound_agent_id TEXT,
    created_by TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS frozen_agents (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    agent_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    frozen_by TEXT NOT NULL,
    frozen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE IF NOT EXISTS break_glass_grants (
    grant_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    agent_id TEXT NOT NULL,
    tools_json JSONB NOT NULL,
    reason TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    idem_key TEXT NOT NULL,
    response_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, idem_key)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    decision_id TEXT,
    approval_id TEXT,
    agent_id TEXT,
    agent_role TEXT,
    session_id TEXT,
    tool TEXT,
    action TEXT,
    rule_id TEXT,
    severity TEXT,
    actor TEXT,
    reason TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_id ON audit_events(tenant_id, id DESC);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    decision_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_role TEXT NOT NULL,
    session_id TEXT NOT NULL,
    environment TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments_redacted_json JSONB NOT NULL,
    arguments_hash TEXT NOT NULL,
    rule_id TEXT,
    rule_name TEXT,
    rule_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    reason TEXT NOT NULL,
    required_roles_json JSONB NOT NULL,
    quorum INTEGER NOT NULL,
    votes_json JSONB NOT NULL,
    status TEXT NOT NULL,
    escalation_level INTEGER NOT NULL DEFAULT 0,
    escalated_at TIMESTAMPTZ,
    escalation_after_seconds INTEGER,
    escalation_roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS approval_votes (
    approval_id TEXT NOT NULL REFERENCES approvals(approval_id) ON DELETE CASCADE,
    reviewer_lower TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    role TEXT NOT NULL,
    decision TEXT NOT NULL,
    note TEXT NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (approval_id, reviewer_lower)
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals(tenant_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS action_ledger (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    timestamp TIMESTAMPTZ NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    resource_field TEXT,
    resource_value TEXT,
    amount DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS idx_ledger_sod ON action_ledger(tenant_id, agent_id, resource_field, resource_value, timestamp DESC);

CREATE TABLE IF NOT EXISTS policy_history (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    version_num INTEGER NOT NULL,
    name TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    yaml_content TEXT NOT NULL
);
"""


class PostgresStorage:
    """Full PostgreSQL implementation matching `storage.GateStorage` method-for-method."""

    def __init__(self, database_url: str, *, _conn: Any = None) -> None:
        self.database_url = database_url
        self._lock = threading.RLock()
        if _conn is not None:
            self._conn = _conn
        else:
            try:
                import psycopg  # type: ignore[import-not-found]
                from psycopg.rows import dict_row  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL storage requires 'psycopg[binary]'. "
                    "Install it with: pip install 'averoft-gate[postgres]'"
                ) from exc
            self._conn = psycopg.connect(database_url, row_factory=dict_row)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(POSTGRES_SCHEMA_DDL)
            # Explicit idempotent upgrade migrations for pre-v0.6.0 PostgreSQL databases
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS external_identities_json JSONB NOT NULL DEFAULT '[]'::jsonb")
            cur.execute("ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS bound_agent_id TEXT")
            cur.execute("ALTER TABLE agents ADD COLUMN IF NOT EXISTS authorized_operators_json JSONB NOT NULL DEFAULT '[]'::jsonb")
            cur.execute(
                """
                INSERT INTO tenants (tenant_id, name, active, created_at)
                VALUES (%s, %s, TRUE, %s)
                ON CONFLICT (tenant_id) DO NOTHING
                """,
                ("default", "Default Organization", _iso(_utc_now())),
            )
            cur.execute(
                """
                INSERT INTO schema_migrations (version, applied_at)
                VALUES (%s, %s)
                ON CONFLICT (version) DO NOTHING
                """,
                (SCHEMA_VERSION, _iso(_utc_now())),
            )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- Tenants ----------
    def create_tenant(self, tenant_id: str, name: str) -> dict[str, Any]:
        now = _iso(_utc_now())
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "INSERT INTO tenants (tenant_id, name, active, created_at) VALUES (%s, %s, TRUE, %s)",
                (tenant_id, name, now),
            )
        self._conn.commit()
        return {"tenant_id": tenant_id, "name": name, "active": True, "created_at": now}

    def list_tenants(self) -> list[dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM tenants ORDER BY created_at ASC")
            rows = cur.fetchall()
        return [
            {"tenant_id": r["tenant_id"], "name": r["name"], "active": bool(r["active"]), "created_at": _iso(_parse_dt(r["created_at"]))}
            for r in rows
        ]

    # ---------- Users ----------
    def create_user(
        self,
        *,
        email: str,
        display_name: str,
        password_hash: str | None,
        roles: list[str],
        tenant_id: str = "default",
        auth_provider: str = "local",
        external_identities: list[str] | None = None,
    ) -> dict[str, Any]:
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        now = _iso(_utc_now())
        norm_email = email.strip().lower()
        ext_ids = [e.strip().lower() for e in (external_identities or []) if e.strip()]
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO users (user_id, tenant_id, email, display_name, password_hash, roles_json, external_identities_json, auth_provider, active, created_at)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, TRUE, %s)
                """,
                (user_id, tenant_id, norm_email, display_name, password_hash, json.dumps(roles), json.dumps(ext_ids), auth_provider, now),
            )
        self._conn.commit()
        return {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "email": norm_email,
            "display_name": display_name,
            "roles": roles,
            "external_identities": ext_ids,
            "auth_provider": auth_provider,
            "active": True,
            "created_at": now,
        }

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE email = %s", (email.strip().lower(),))
            r = cur.fetchone()
        if not r:
            return None
        return {
            "user_id": r["user_id"],
            "tenant_id": r["tenant_id"],
            "email": r["email"],
            "display_name": r["display_name"],
            "password_hash": r["password_hash"],
            "roles": _loads_if_str(r["roles_json"], []),
            "external_identities": _loads_if_str(r.get("external_identities_json"), []),
            "auth_provider": r["auth_provider"],
            "active": bool(r["active"]),
            "created_at": _iso(_parse_dt(r["created_at"])),
        }

    def get_user_by_external_identity(self, tenant_id: str, external_id: str) -> dict[str, Any] | None:
        target = external_id.strip().lower()
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE tenant_id = %s AND active = TRUE", (tenant_id,))
            rows = cur.fetchall()
        for r in rows:
            ext_ids = [str(x).lower() for x in _loads_if_str(r.get("external_identities_json"), [])]
            if target in ext_ids:
                return {
                    "user_id": r["user_id"],
                    "tenant_id": r["tenant_id"],
                    "email": r["email"],
                    "display_name": r["display_name"],
                    "roles": _loads_if_str(r["roles_json"], []),
                    "external_identities": ext_ids,
                    "auth_provider": r["auth_provider"],
                    "active": bool(r["active"]),
                }
        return None

    def list_users(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            if tenant_id:
                cur.execute("SELECT * FROM users WHERE tenant_id = %s ORDER BY created_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM users ORDER BY created_at DESC")
            rows = cur.fetchall()
        return [
            {
                "user_id": r["user_id"],
                "tenant_id": r["tenant_id"],
                "email": r["email"],
                "display_name": r["display_name"],
                "roles": _loads_if_str(r["roles_json"], []),
                "external_identities": _loads_if_str(r.get("external_identities_json"), []),
                "auth_provider": r["auth_provider"],
                "active": bool(r["active"]),
                "created_at": _iso(_parse_dt(r["created_at"])),
            }
            for r in rows
        ]

    # ---------- Agent Identity Registry ----------
    def register_agent(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        display_name: str,
        owner_department: str,
        assigned_role: str,
        permitted_tools: list[str],
        max_tx_amount: float | None,
        environment: str,
        bound_token_id: str | None,
        expires_days: int | None,
        created_by: str,
        authorized_operators: list[str] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        exp = _iso(now + timedelta(days=expires_days)) if expires_days else None
        ops = [o.strip().lower() for o in (authorized_operators or []) if o.strip()]
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO agents (
                    tenant_id, agent_id, display_name, owner_department, assigned_role,
                    permitted_tools_json, authorized_operators_json, max_tx_amount, environment, bound_token_id,
                    status, expires_at, created_by, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, 'active', %s, %s, %s)
                ON CONFLICT(tenant_id, agent_id) DO UPDATE SET
                    display_name=EXCLUDED.display_name,
                    owner_department=EXCLUDED.owner_department,
                    assigned_role=EXCLUDED.assigned_role,
                    permitted_tools_json=EXCLUDED.permitted_tools_json,
                    authorized_operators_json=EXCLUDED.authorized_operators_json,
                    max_tx_amount=EXCLUDED.max_tx_amount,
                    environment=EXCLUDED.environment,
                    bound_token_id=EXCLUDED.bound_token_id,
                    expires_at=EXCLUDED.expires_at,
                    status='active'
                """,
                (
                    tenant_id,
                    agent_id,
                    display_name,
                    owner_department,
                    assigned_role,
                    json.dumps(permitted_tools),
                    json.dumps(ops),
                    max_tx_amount,
                    environment,
                    bound_token_id,
                    exp,
                    created_by,
                    _iso(now),
                ),
            )
        self._conn.commit()
        return self.get_agent(tenant_id, agent_id)  # type: ignore[return-value]

    def _row_to_agent(self, r: dict[str, Any]) -> dict[str, Any]:
        exp_raw = r.get("expires_at")
        expired = bool(exp_raw and _parse_dt(exp_raw) < _utc_now())
        return {
            "tenant_id": r["tenant_id"],
            "agent_id": r["agent_id"],
            "display_name": r["display_name"],
            "owner_department": r["owner_department"],
            "assigned_role": r["assigned_role"],
            "permitted_tools": _loads_if_str(r["permitted_tools_json"], ["*"]),
            "authorized_operators": _loads_if_str(r.get("authorized_operators_json"), []),
            "max_tx_amount": r["max_tx_amount"],
            "environment": r["environment"],
            "bound_token_id": r["bound_token_id"],
            "status": "expired" if expired else r["status"],
            "expires_at": _iso(_parse_dt(exp_raw)) if exp_raw else None,
            "created_by": r["created_by"],
            "created_at": _iso(_parse_dt(r["created_at"])),
        }

    def get_agent(self, tenant_id: str, agent_id: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM agents WHERE tenant_id = %s AND agent_id = %s", (tenant_id, agent_id))
            r = cur.fetchone()
        return self._row_to_agent(r) if r else None

    def get_agent_by_token(self, tenant_id: str, token_id: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM agents WHERE tenant_id = %s AND bound_token_id = %s", (tenant_id, token_id))
            r = cur.fetchone()
        return self._row_to_agent(r) if r else None

    def list_agents(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM agents WHERE tenant_id = %s ORDER BY created_at DESC", (tenant_id,))
            rows = cur.fetchall()
        return [self._row_to_agent(r) for r in rows]

    def set_agent_status(self, tenant_id: str, agent_id: str, status: str) -> bool:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("UPDATE agents SET status = %s WHERE tenant_id = %s AND agent_id = %s", (status, tenant_id, agent_id))
            updated = cur.rowcount > 0
        self._conn.commit()
        return updated

    # ---------- API Tokens ----------
    def create_api_token(
        self,
        *,
        tenant_id: str,
        name: str,
        token_prefix: str,
        token_hash: str,
        roles: list[str],
        scopes: list[str],
        created_by: str,
        ttl_days: int = 90,
        bound_agent_id: str | None = None,
    ) -> dict[str, Any]:
        token_id = f"tok_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        exp = now + timedelta(days=ttl_days)
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO api_tokens (token_id, tenant_id, name, token_prefix, token_hash, roles_json, scopes_json, bound_agent_id, created_by, expires_at, revoked, created_at)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, FALSE, %s)
                """,
                (token_id, tenant_id, name, token_prefix, token_hash, json.dumps(roles), json.dumps(scopes), bound_agent_id, created_by, _iso(exp), _iso(now)),
            )
        self._conn.commit()
        return {
            "token_id": token_id,
            "tenant_id": tenant_id,
            "name": name,
            "token_prefix": token_prefix,
            "roles": roles,
            "scopes": scopes,
            "bound_agent_id": bound_agent_id,
            "created_by": created_by,
            "expires_at": _iso(exp),
            "revoked": False,
            "created_at": _iso(now),
        }

    def lookup_api_token(self, token_hash: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM api_tokens WHERE token_hash = %s AND revoked = FALSE", (token_hash,))
            r = cur.fetchone()
        if not r:
            return None
        if _parse_dt(r["expires_at"]) < _utc_now():
            return None
        return {
            "token_id": r["token_id"],
            "tenant_id": r["tenant_id"],
            "name": r["name"],
            "token_prefix": r["token_prefix"],
            "roles": _loads_if_str(r["roles_json"], []),
            "scopes": _loads_if_str(r["scopes_json"], []),
            "bound_agent_id": r["bound_agent_id"],
            "created_by": r["created_by"],
            "expires_at": _iso(_parse_dt(r["expires_at"])),
        }

    def list_api_tokens(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            if tenant_id:
                cur.execute("SELECT * FROM api_tokens WHERE tenant_id = %s ORDER BY created_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM api_tokens ORDER BY created_at DESC")
            rows = cur.fetchall()
        return [
            {
                "token_id": r["token_id"],
                "tenant_id": r["tenant_id"],
                "name": r["name"],
                "token_prefix": r["token_prefix"],
                "roles": _loads_if_str(r["roles_json"], []),
                "scopes": _loads_if_str(r["scopes_json"], []),
                "bound_agent_id": r.get("bound_agent_id"),
                "created_by": r["created_by"],
                "expires_at": _iso(_parse_dt(r["expires_at"])),
                "revoked": bool(r["revoked"]),
                "created_at": _iso(_parse_dt(r["created_at"])),
            }
            for r in rows
        ]

    def revoke_api_token(self, token_id: str, tenant_id: str | None = None) -> bool:
        with self._lock, self._conn.cursor() as cur:
            if tenant_id:
                cur.execute("UPDATE api_tokens SET revoked = TRUE WHERE token_id = %s AND tenant_id = %s", (token_id, tenant_id))
            else:
                cur.execute("UPDATE api_tokens SET revoked = TRUE WHERE token_id = %s", (token_id,))
            updated = cur.rowcount > 0
        self._conn.commit()
        return updated

    # ---------- Kill Switch ----------
    def freeze_agent(self, tenant_id: str, agent_id: str, reason: str, frozen_by: str) -> dict[str, Any]:
        now = _iso(_utc_now())
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO frozen_agents (tenant_id, agent_id, reason, frozen_by, frozen_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT(tenant_id, agent_id) DO UPDATE SET reason=EXCLUDED.reason, frozen_by=EXCLUDED.frozen_by, frozen_at=EXCLUDED.frozen_at
                """,
                (tenant_id, agent_id, reason, frozen_by, now),
            )
        self._conn.commit()
        return {"tenant_id": tenant_id, "agent_id": agent_id, "reason": reason, "frozen_by": frozen_by, "frozen_at": now}

    def unfreeze_agent(self, tenant_id: str, agent_id: str) -> bool:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("DELETE FROM frozen_agents WHERE tenant_id = %s AND agent_id = %s", (tenant_id, agent_id))
            updated = cur.rowcount > 0
        self._conn.commit()
        return updated

    def get_frozen_agent(self, tenant_id: str, agent_id: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM frozen_agents WHERE tenant_id = %s AND agent_id IN (%s, '*')", (tenant_id, agent_id))
            r = cur.fetchone()
        if not r:
            return None
        return {
            "tenant_id": r["tenant_id"],
            "agent_id": r["agent_id"],
            "reason": r["reason"],
            "frozen_by": r["frozen_by"],
            "frozen_at": _iso(_parse_dt(r["frozen_at"])),
        }

    def list_frozen_agents(self, tenant_id: str = "default") -> list[dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM frozen_agents WHERE tenant_id = %s ORDER BY frozen_at DESC", (tenant_id,))
            rows = cur.fetchall()
        return [
            {
                "tenant_id": r["tenant_id"],
                "agent_id": r["agent_id"],
                "reason": r["reason"],
                "frozen_by": r["frozen_by"],
                "frozen_at": _iso(_parse_dt(r["frozen_at"])),
            }
            for r in rows
        ]

    # ---------- Break-Glass ----------
    def create_break_glass(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        tools: list[str],
        reason: str,
        granted_by: str,
        duration_seconds: int,
    ) -> dict[str, Any]:
        grant_id = f"bg_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        exp = now + timedelta(seconds=duration_seconds)
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO break_glass_grants (grant_id, tenant_id, agent_id, tools_json, reason, granted_by, created_at, expires_at, revoked)
                VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, FALSE)
                """,
                (grant_id, tenant_id, agent_id, json.dumps(tools), reason, granted_by, _iso(now), _iso(exp)),
            )
        self._conn.commit()
        return {
            "grant_id": grant_id,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "tools": tools,
            "reason": reason,
            "granted_by": granted_by,
            "created_at": _iso(now),
            "expires_at": _iso(exp),
            "revoked": False,
        }

    def find_active_break_glass(self, tenant_id: str, agent_id: str, tool: str) -> dict[str, Any] | None:
        now = _iso(_utc_now())
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM break_glass_grants WHERE tenant_id = %s AND agent_id = %s AND revoked = FALSE AND expires_at > %s ORDER BY created_at DESC",
                (tenant_id, agent_id, now),
            )
            rows = cur.fetchall()
        for r in rows:
            tools = _loads_if_str(r["tools_json"], [])
            if any(fnmatch.fnmatch(tool, p) for p in tools):
                return {
                    "grant_id": r["grant_id"],
                    "tenant_id": r["tenant_id"],
                    "agent_id": r["agent_id"],
                    "tools": tools,
                    "reason": r["reason"],
                    "granted_by": r["granted_by"],
                    "expires_at": _iso(_parse_dt(r["expires_at"])),
                }
        return None

    def list_break_glass(self, tenant_id: str = "default") -> list[dict[str, Any]]:
        now = _utc_now()
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM break_glass_grants WHERE tenant_id = %s ORDER BY created_at DESC LIMIT 100", (tenant_id,))
            rows = cur.fetchall()
        return [
            {
                "grant_id": r["grant_id"],
                "tenant_id": r["tenant_id"],
                "agent_id": r["agent_id"],
                "tools": _loads_if_str(r["tools_json"], []),
                "reason": r["reason"],
                "granted_by": r["granted_by"],
                "created_at": _iso(_parse_dt(r["created_at"])),
                "expires_at": _iso(_parse_dt(r["expires_at"])),
                "revoked": bool(r["revoked"]),
                "active": (not bool(r["revoked"])) and _parse_dt(r["expires_at"]) > now,
            }
            for r in rows
        ]

    def revoke_break_glass(self, tenant_id: str, grant_id: str) -> bool:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("UPDATE break_glass_grants SET revoked = TRUE WHERE tenant_id = %s AND grant_id = %s", (tenant_id, grant_id))
            updated = cur.rowcount > 0
        self._conn.commit()
        return updated

    # ---------- Idempotency ----------
    def get_idempotency(self, tenant_id: str, idem_key: str) -> dict[str, Any] | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT response_json FROM idempotency_keys WHERE tenant_id = %s AND idem_key = %s", (tenant_id, idem_key))
            r = cur.fetchone()
        return _loads_if_str(r["response_json"], None) if r else None

    def save_idempotency(self, tenant_id: str, idem_key: str, response: dict[str, Any]) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO idempotency_keys (tenant_id, idem_key, response_json, created_at)
                VALUES (%s, %s, %s::jsonb, %s)
                ON CONFLICT(tenant_id, idem_key) DO UPDATE SET response_json=EXCLUDED.response_json, created_at=EXCLUDED.created_at
                """,
                (tenant_id, idem_key, json.dumps(response, default=str), _iso(_utc_now())),
            )
        self._conn.commit()

    # ---------- Hash-Chained Audit Log (Serializable via Advisory Lock) ----------
    def append_audit(
        self,
        *,
        tenant_id: str = "default",
        event_type: str,
        reason: str,
        decision_id: str | None = None,
        approval_id: str | None = None,
        agent_id: str | None = None,
        agent_role: str | None = None,
        session_id: str | None = None,
        tool: str | None = None,
        action: str | None = None,
        rule_id: str | None = None,
        severity: str | None = None,
        actor: str | None = None,
        payload_redacted: dict[str, Any] | None = None,
    ) -> AuditEvent:
        ts = _iso(_utc_now())
        payload_json = json.dumps(payload_redacted or {}, sort_keys=True, separators=(",", ":"), default=str)
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (_tenant_lock_id(tenant_id),))
            cur.execute("SELECT event_hash FROM audit_events WHERE tenant_id = %s ORDER BY id DESC LIMIT 1", (tenant_id,))
            row = cur.fetchone()
            prev_hash = row["event_hash"] if row else GENESIS_HASH
            event_hash = compute_event_hash(
                tenant_id=tenant_id,
                prev_hash=prev_hash,
                timestamp=ts,
                event_type=event_type,
                decision_id=decision_id,
                approval_id=approval_id,
                agent_id=agent_id,
                agent_role=agent_role,
                session_id=session_id,
                tool=tool,
                action=action,
                rule_id=rule_id,
                severity=severity,
                actor=actor,
                reason=reason,
                payload_json=payload_json,
            )
            cur.execute(
                """
                INSERT INTO audit_events (
                    tenant_id, timestamp, event_type, decision_id, approval_id, agent_id, agent_role,
                    session_id, tool, action, rule_id, severity, actor, reason,
                    payload_json, prev_hash, event_hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (tenant_id, ts, event_type, decision_id, approval_id, agent_id, agent_role, session_id, tool, action, rule_id, severity, actor, reason, payload_json, prev_hash, event_hash),
            )
            event_id = int(cur.fetchone()["id"])
        self._conn.commit()
        return AuditEvent(
            id=event_id,
            tenant_id=tenant_id,
            timestamp=_parse_dt(ts),
            event_type=event_type,
            decision_id=decision_id,
            approval_id=approval_id,
            agent_id=agent_id,
            agent_role=agent_role,
            session_id=session_id,
            tool=tool,
            action=action,
            rule_id=rule_id,
            severity=severity,
            actor=actor,
            reason=reason,
            payload_redacted=payload_redacted or {},
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

    def list_audit_events(self, limit: int = 100, action: str | None = None, agent_id: str | None = None, tenant_id: str = "default") -> list[AuditEvent]:
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if action:
            clauses.append("action = %s")
            params.append(action)
        if agent_id:
            clauses.append("agent_id = %s")
            params.append(agent_id)
        params.append(max(1, min(limit, 1000)))
        with self._lock, self._conn.cursor() as cur:
            cur.execute(f"SELECT * FROM audit_events WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT %s", params)
            rows = cur.fetchall()
        return [
            AuditEvent(
                id=int(r["id"]),
                tenant_id=r["tenant_id"],
                timestamp=_parse_dt(r["timestamp"]),
                event_type=r["event_type"],
                decision_id=r["decision_id"],
                approval_id=r["approval_id"],
                agent_id=r["agent_id"],
                agent_role=r["agent_role"],
                session_id=r["session_id"],
                tool=r["tool"],
                action=r["action"],
                rule_id=r["rule_id"],
                severity=r["severity"],
                actor=r["actor"],
                reason=r["reason"],
                payload_redacted=json.loads(r["payload_json"]),
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
            )
            for r in rows
        ]

    def verify_audit_chain(self, tenant_id: str = "default") -> AuditVerifyResult:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_events WHERE tenant_id = %s ORDER BY id ASC", (tenant_id,))
            rows = cur.fetchall()
        if not rows:
            return AuditVerifyResult(valid=True, tenant_id=tenant_id, total_events=0, detail="Audit log is empty and valid.", head_hash=GENESIS_HASH)
        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return AuditVerifyResult(valid=False, tenant_id=tenant_id, total_events=len(rows), broken_at_id=int(r["id"]), detail=f"Broken hash link at event #{r['id']}: prev_hash mismatch.", head_hash=rows[-1]["event_hash"])
            recomputed = compute_event_hash(
                tenant_id=r["tenant_id"],
                prev_hash=r["prev_hash"],
                timestamp=r["timestamp"],
                event_type=r["event_type"],
                decision_id=r["decision_id"],
                approval_id=r["approval_id"],
                agent_id=r["agent_id"],
                agent_role=r["agent_role"],
                session_id=r["session_id"],
                tool=r["tool"],
                action=r["action"],
                rule_id=r["rule_id"],
                severity=r["severity"],
                actor=r["actor"],
                reason=r["reason"],
                payload_json=r["payload_json"],
            )
            if recomputed != r["event_hash"]:
                return AuditVerifyResult(valid=False, tenant_id=tenant_id, total_events=len(rows), broken_at_id=int(r["id"]), detail=f"Tampered payload or hash at event #{r['id']}.", head_hash=rows[-1]["event_hash"])
            expected_prev = r["event_hash"]
        return AuditVerifyResult(valid=True, tenant_id=tenant_id, total_events=len(rows), detail=f"All {len(rows)} audit events verified cryptographically intact.", head_hash=expected_prev)

    # ---------- Approvals ----------
    def create_approval(
        self,
        *,
        tenant_id: str = "default",
        decision_id: str,
        agent_id: str,
        agent_role: str,
        session_id: str,
        environment: str,
        tool: str,
        arguments_redacted: dict[str, Any],
        arguments_hash: str,
        rule_id: str | None,
        rule_name: str | None,
        rule_type: str,
        severity: str,
        reason: str,
        required_roles: list[str],
        quorum: int,
        ttl_seconds: int,
        escalate_after_seconds: int | None = None,
        escalate_to_roles: list[str] | None = None,
    ) -> ApprovalRecord:
        now = _utc_now()
        expires = now + timedelta(seconds=ttl_seconds)
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO approvals (
                    approval_id, tenant_id, decision_id, agent_id, agent_role, session_id, environment,
                    tool, arguments_redacted_json, arguments_hash, rule_id, rule_name,
                    rule_type, severity, reason, required_roles_json, quorum, votes_json,
                    status, escalation_level, escalated_at, escalation_after_seconds, escalation_roles_json,
                    created_at, expires_at, resolved_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, '[]'::jsonb, 'pending', 0, NULL, %s, %s::jsonb, %s, %s, NULL)
                """,
                (approval_id, tenant_id, decision_id, agent_id, agent_role, session_id, environment, tool, json.dumps(arguments_redacted, default=str), arguments_hash, rule_id, rule_name, rule_type, severity, reason, json.dumps(required_roles), quorum, escalate_after_seconds, json.dumps(escalate_to_roles or []), _iso(now), _iso(expires)),
            )
        self._conn.commit()
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def _row_to_approval(self, r: dict[str, Any]) -> ApprovalRecord:
        now = _utc_now()
        expires_at = _parse_dt(r["expires_at"])
        status = r["status"]
        if status == "pending" and expires_at < now:
            with self._lock, self._conn.cursor() as cur:
                cur.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = %s", (r["approval_id"],))
            self._conn.commit()
            status = "expired"
        votes = [ApprovalVote.model_validate(v) for v in _loads_if_str(r["votes_json"], [])]
        return ApprovalRecord(
            approval_id=r["approval_id"],
            tenant_id=r["tenant_id"],
            decision_id=r["decision_id"],
            agent_id=r["agent_id"],
            agent_role=r["agent_role"],
            session_id=r["session_id"],
            environment=r["environment"],
            tool=r["tool"],
            arguments_redacted=_loads_if_str(r["arguments_redacted_json"], {}),
            arguments_hash=r["arguments_hash"],
            rule_id=r["rule_id"],
            rule_name=r["rule_name"],
            rule_type=r["rule_type"],
            severity=r["severity"],
            reason=r["reason"],
            required_roles=_loads_if_str(r["required_roles_json"], []),
            quorum=int(r["quorum"]),
            votes=votes,
            status=status,
            escalation_level=int(r.get("escalation_level") or 0),
            escalated_at=_parse_dt(r["escalated_at"]) if r.get("escalated_at") else None,
            escalation_after_seconds=r.get("escalation_after_seconds"),
            escalation_roles=_loads_if_str(r.get("escalation_roles_json"), []),
            created_at=_parse_dt(r["created_at"]),
            expires_at=expires_at,
            resolved_at=_parse_dt(r["resolved_at"]) if r.get("resolved_at") else None,
        )

    def get_approval(self, approval_id: str, tenant_id: str | None = None) -> ApprovalRecord | None:
        with self._lock, self._conn.cursor() as cur:
            if tenant_id:
                cur.execute("SELECT * FROM approvals WHERE approval_id = %s AND tenant_id = %s", (approval_id, tenant_id))
            else:
                cur.execute("SELECT * FROM approvals WHERE approval_id = %s", (approval_id,))
            r = cur.fetchone()
        return self._row_to_approval(r) if r else None

    def list_approvals(self, status: str | None = None, limit: int = 100, tenant_id: str = "default") -> list[ApprovalRecord]:
        with self._lock, self._conn.cursor() as cur:
            if status:
                cur.execute("SELECT * FROM approvals WHERE tenant_id = %s AND status = %s ORDER BY created_at DESC LIMIT %s", (tenant_id, status, max(1, min(limit, 500))))
            else:
                cur.execute("SELECT * FROM approvals WHERE tenant_id = %s ORDER BY created_at DESC LIMIT %s", (tenant_id, max(1, min(limit, 500))))
            rows = cur.fetchall()
        records = [self._row_to_approval(r) for r in rows]
        return [r for r in records if r.status == "pending"] if status == "pending" else records

    def record_approval_vote(self, approval_id: str, reviewer: str, role: str, decision: str, note: str, tenant_id: str | None = None) -> ApprovalRecord:
        reviewer_clean = reviewer.strip()
        reviewer_lower = reviewer_clean.lower()
        now = _utc_now()
        now_iso = _iso(now)

        # Atomic PostgreSQL transaction using SELECT ... FOR UPDATE + UNIQUE (approval_id, reviewer_lower)
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    if tenant_id:
                        cur.execute(
                            "SELECT * FROM approvals WHERE approval_id = %s AND tenant_id = %s FOR UPDATE",
                            (approval_id, tenant_id),
                        )
                    else:
                        cur.execute(
                            "SELECT * FROM approvals WHERE approval_id = %s FOR UPDATE",
                            (approval_id,),
                        )
                    row = cur.fetchone()
                    if not row:
                        raise KeyError("Approval request not found.")
                    expires_at = _parse_dt(row["expires_at"])
                    if row["status"] == "pending" and expires_at < now:
                        cur.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = %s", (approval_id,))
                        self._conn.commit()
                        raise ValueError("Approval request is already 'expired'.")
                    if row["status"] != "pending":
                        raise ValueError(f"Approval request is already '{row['status']}'.")

                    cur.execute(
                        """
                        INSERT INTO approval_votes (approval_id, reviewer_lower, reviewer, role, decision, note, decided_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (approval_id, reviewer_lower) DO NOTHING
                        RETURNING reviewer_lower
                        """,
                        (approval_id, reviewer_lower, reviewer_clean, role, decision, note, now_iso),
                    )
                    if cur.fetchone() is None:
                        raise ValueError(f"Reviewer '{reviewer_clean}' has already voted on this approval.")

                    cur.execute(
                        "SELECT reviewer, role, decision, note, decided_at FROM approval_votes WHERE approval_id = %s ORDER BY decided_at ASC",
                        (approval_id,),
                    )
                    votes_list = [
                        {
                            "reviewer": vr["reviewer"],
                            "role": vr["role"],
                            "decision": vr["decision"],
                            "note": vr["note"],
                            "decided_at": _iso(_parse_dt(vr["decided_at"])),
                        }
                        for vr in cur.fetchall()
                    ]

                    if decision == "reject":
                        new_status, resolved_at = "rejected", now_iso
                    else:
                        approve_count = sum(1 for v in votes_list if v["decision"] == "approve")
                        new_status, resolved_at = ("approved", now_iso) if approve_count >= int(row["quorum"]) else ("pending", None)

                    cur.execute(
                        "UPDATE approvals SET votes_json = %s::jsonb, status = %s, resolved_at = %s WHERE approval_id = %s",
                        (json.dumps(votes_list), new_status, resolved_at, approval_id),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

        return self.get_approval(approval_id, tenant_id=tenant_id)  # type: ignore[return-value]

    def escalate_overdue_approvals(self, tenant_id: str | None = None) -> list[ApprovalRecord]:
        now = _utc_now()
        escalated: list[ApprovalRecord] = []
        with self._lock, self._conn.cursor() as cur:
            if tenant_id:
                cur.execute("SELECT * FROM approvals WHERE tenant_id = %s AND status = 'pending' AND escalation_level = 0 AND escalation_after_seconds IS NOT NULL", (tenant_id,))
            else:
                cur.execute("SELECT * FROM approvals WHERE status = 'pending' AND escalation_level = 0 AND escalation_after_seconds IS NOT NULL")
            rows = cur.fetchall()
        for r in rows:
            rec = self._row_to_approval(r)
            if rec.status != "pending" or not rec.escalation_after_seconds or not rec.escalation_roles:
                continue
            if (now - rec.created_at).total_seconds() >= rec.escalation_after_seconds:
                merged_roles = list(dict.fromkeys([*rec.required_roles, *rec.escalation_roles]))
                with self._lock, self._conn.cursor() as cur:
                    cur.execute("UPDATE approvals SET escalation_level = 1, escalated_at = %s, required_roles_json = %s::jsonb WHERE approval_id = %s", (_iso(now), json.dumps(merged_roles), rec.approval_id))
                self._conn.commit()
                updated = self.get_approval(rec.approval_id)
                if updated:
                    escalated.append(updated)
        return escalated

    # ---------- Action Ledger ----------
    def record_action_ledger(self, *, tenant_id: str = "default", agent_id: str, session_id: str, tool: str, resource_field: str | None = None, resource_value: str | None = None, amount: float | None = None) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("INSERT INTO action_ledger (tenant_id, timestamp, agent_id, session_id, tool, resource_field, resource_value, amount) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", (tenant_id, _iso(_utc_now()), agent_id, session_id, tool, resource_field, resource_value, amount))
        self._conn.commit()

    def check_prior_sod_action(self, *, tenant_id: str = "default", prior_tool_pattern: str, resource_field: str, resource_value: str, scope: str, agent_id: str, session_id: str, window_hours: int) -> str | None:
        since = _iso(_utc_now() - timedelta(hours=window_hours))
        with self._lock, self._conn.cursor() as cur:
            if scope == "session":
                cur.execute("SELECT tool FROM action_ledger WHERE tenant_id = %s AND session_id = %s AND resource_field = %s AND resource_value = %s AND timestamp >= %s", (tenant_id, session_id, resource_field, resource_value, since))
            else:
                cur.execute("SELECT tool FROM action_ledger WHERE tenant_id = %s AND agent_id = %s AND resource_field = %s AND resource_value = %s AND timestamp >= %s", (tenant_id, agent_id, resource_field, resource_value, since))
            rows = cur.fetchall()
        for row in rows:
            if fnmatch.fnmatch(row["tool"], prior_tool_pattern):
                return row["tool"]
        return None

    def sum_spend(self, *, tenant_id: str = "default", tool_patterns: list[str], scope: str, agent_id: str, session_id: str, window_hours: int) -> float:
        since = _iso(_utc_now() - timedelta(hours=window_hours))
        with self._lock, self._conn.cursor() as cur:
            if scope == "global":
                cur.execute("SELECT tool, amount FROM action_ledger WHERE tenant_id = %s AND amount IS NOT NULL AND timestamp >= %s", (tenant_id, since))
            elif scope == "session":
                cur.execute("SELECT tool, amount FROM action_ledger WHERE tenant_id = %s AND session_id = %s AND amount IS NOT NULL AND timestamp >= %s", (tenant_id, session_id, since))
            else:
                cur.execute("SELECT tool, amount FROM action_ledger WHERE tenant_id = %s AND agent_id = %s AND amount IS NOT NULL AND timestamp >= %s", (tenant_id, agent_id, since))
            rows = cur.fetchall()
        return round(sum(float(r["amount"] or 0.0) for r in rows if not tool_patterns or any(fnmatch.fnmatch(r["tool"], p) for p in tool_patterns)), 2)

    # ---------- Policy History ----------
    def save_policy_history(self, name: str, updated_by: str, yaml_content: str, tenant_id: str = "default") -> PolicyVersionRecord:
        sha = hashlib.sha256(yaml_content.encode("utf-8")).hexdigest()
        now = _iso(_utc_now())
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT MAX(version_num) AS m FROM policy_history WHERE tenant_id = %s", (tenant_id,))
            next_ver = int((cur.fetchone() or {}).get("m") or 0) + 1
            cur.execute("UPDATE policy_history SET is_active = FALSE WHERE tenant_id = %s", (tenant_id,))
            cur.execute("INSERT INTO policy_history (tenant_id, version_num, name, sha256_hash, updated_by, is_active, created_at, yaml_content) VALUES (%s, %s, %s, %s, %s, TRUE, %s, %s) RETURNING id", (tenant_id, next_ver, name, sha, updated_by, now, yaml_content))
            rec_id = int(cur.fetchone()["id"])
        self._conn.commit()
        return PolicyVersionRecord(id=rec_id, tenant_id=tenant_id, version_num=next_ver, name=name, sha256_hash=sha, updated_by=updated_by, is_active=True, created_at=_parse_dt(now), yaml_content=yaml_content)

    def list_policy_history(self, tenant_id: str = "default", limit: int = 30) -> list[PolicyVersionRecord]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM policy_history WHERE tenant_id = %s ORDER BY version_num DESC LIMIT %s", (tenant_id, limit))
            rows = cur.fetchall()
        return [PolicyVersionRecord(id=int(r["id"]), tenant_id=r["tenant_id"], version_num=int(r["version_num"]), name=r["name"], sha256_hash=r["sha256_hash"] or "", updated_by=r["updated_by"], is_active=bool(r["is_active"]), created_at=_parse_dt(r["created_at"]), yaml_content=r["yaml_content"]) for r in rows]

    def get_active_policy_version(self, tenant_id: str = "default") -> PolicyVersionRecord | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM policy_history WHERE tenant_id = %s AND is_active = TRUE ORDER BY version_num DESC LIMIT 1", (tenant_id,))
            r = cur.fetchone()
        if not r:
            return None
        return PolicyVersionRecord(id=int(r["id"]), tenant_id=r["tenant_id"], version_num=int(r["version_num"]), name=r["name"], sha256_hash=r["sha256_hash"] or "", updated_by=r["updated_by"], is_active=True, created_at=_parse_dt(r["created_at"]), yaml_content=r["yaml_content"])

    def get_policy_version(self, version_num: int, tenant_id: str = "default") -> PolicyVersionRecord | None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM policy_history WHERE tenant_id = %s AND version_num = %s", (tenant_id, version_num))
            r = cur.fetchone()
        if not r:
            return None
        return PolicyVersionRecord(id=int(r["id"]), tenant_id=r["tenant_id"], version_num=int(r["version_num"]), name=r["name"], sha256_hash=r["sha256_hash"] or "", updated_by=r["updated_by"], is_active=bool(r["is_active"]), created_at=_parse_dt(r["created_at"]), yaml_content=r["yaml_content"])

    # ---------- Stats ----------
    def get_stats(self, tenant_id: str = "default") -> dict[str, Any]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation')", (tenant_id,))
            total_evals = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'allow'", (tenant_id,))
            allowed = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'deny'", (tenant_id,))
            blocked = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'require_approval'", (tenant_id,))
            escalated = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM approvals WHERE tenant_id = %s AND status = 'approved'", (tenant_id,))
            approved_count = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM approvals WHERE tenant_id = %s AND status = 'rejected'", (tenant_id,))
            rejected_count = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s AND rule_id LIKE 'sod-%%'", (tenant_id,))
            sod_violations = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = %s", (tenant_id,))
            audit_total = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM frozen_agents WHERE tenant_id = %s", (tenant_id,))
            frozen_count = int(cur.fetchone()["c"])
            cur.execute("SELECT COUNT(*) AS c FROM break_glass_grants WHERE tenant_id = %s AND revoked = FALSE AND expires_at > %s", (tenant_id, _iso(_utc_now())))
            bg_active = int(cur.fetchone()["c"])
        pending_list = self.list_approvals(status="pending", limit=500, tenant_id=tenant_id)
        return {
            "tenant_id": tenant_id,
            "total_evaluations": total_evals,
            "allowed": allowed,
            "blocked": blocked,
            "escalated": escalated,
            "pending_approvals": len(pending_list),
            "approved_requests": approved_count,
            "rejected_requests": rejected_count,
            "sod_violations": sod_violations,
            "frozen_agents": frozen_count,
            "active_break_glass": bg_active,
            "audit_events": audit_total,
        }
