from __future__ import annotations

import fnmatch
import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import (
    ApprovalRecord,
    ApprovalVote,
    AuditEvent,
    AuditVerifyResult,
    PolicyVersionRecord,
)

GENESIS_HASH = "0" * 64
SCHEMA_VERSION = 3


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(raw)


def compute_event_hash(
    *,
    tenant_id: str,
    prev_hash: str,
    timestamp: str,
    event_type: str,
    decision_id: str | None,
    approval_id: str | None,
    agent_id: str | None,
    agent_role: str | None,
    session_id: str | None,
    tool: str | None,
    action: str | None,
    rule_id: str | None,
    severity: str | None,
    actor: str | None,
    reason: str,
    payload_json: str,
) -> str:
    blob = json.dumps(
        {
            "tenant_id": tenant_id,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "event_type": event_type,
            "decision_id": decision_id,
            "approval_id": approval_id,
            "agent_id": agent_id,
            "agent_role": agent_role,
            "session_id": session_id,
            "tool": tool,
            "action": action,
            "rule_id": rule_id,
            "severity": severity,
            "actor": actor,
            "reason": reason,
            "payload": payload_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class GateStorage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    password_hash TEXT,
                    roles_json TEXT NOT NULL,
                    external_identities_json TEXT NOT NULL DEFAULT '[]',
                    auth_provider TEXT NOT NULL DEFAULT 'local',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agents (
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    owner_department TEXT NOT NULL DEFAULT 'engineering',
                    assigned_role TEXT NOT NULL DEFAULT 'agent',
                    permitted_tools_json TEXT NOT NULL DEFAULT '["*"]',
                    authorized_operators_json TEXT NOT NULL DEFAULT '[]',
                    max_tx_amount REAL,
                    environment TEXT NOT NULL DEFAULT 'production',
                    bound_token_id TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    expires_at TEXT,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, agent_id)
                );

                CREATE TABLE IF NOT EXISTS api_tokens (
                    token_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    roles_json TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    bound_agent_id TEXT,
                    created_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS frozen_agents (
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    frozen_by TEXT NOT NULL,
                    frozen_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, agent_id)
                );

                CREATE TABLE IF NOT EXISTS break_glass_grants (
                    grant_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tools_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    granted_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    tenant_id TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idem_key)
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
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

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    decision_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    agent_role TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    arguments_redacted_json TEXT NOT NULL,
                    arguments_hash TEXT NOT NULL,
                    rule_id TEXT,
                    rule_name TEXT,
                    rule_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    required_roles_json TEXT NOT NULL,
                    quorum INTEGER NOT NULL,
                    votes_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    escalation_level INTEGER NOT NULL DEFAULT 0,
                    escalated_at TEXT,
                    escalation_after_seconds INTEGER,
                    escalation_roles_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS approval_votes (
                    approval_id TEXT NOT NULL,
                    reviewer_lower TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    role TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    note TEXT NOT NULL,
                    decided_at TEXT NOT NULL,
                    PRIMARY KEY (approval_id, reviewer_lower),
                    FOREIGN KEY (approval_id) REFERENCES approvals(approval_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS action_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    resource_field TEXT,
                    resource_value TEXT,
                    amount REAL
                );

                CREATE TABLE IF NOT EXISTS policy_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    version_num INTEGER NOT NULL DEFAULT 1,
                    name TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    yaml_content TEXT NOT NULL
                );
                """
            )
            # Upgrade legacy v0.1 databases seamlessly if columns are missing
            self._ensure_column("audit_events", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column("approvals", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column("approvals", "escalation_level", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("approvals", "escalated_at", "TEXT")
            self._ensure_column("approvals", "escalation_after_seconds", "INTEGER")
            self._ensure_column("approvals", "escalation_roles_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column("action_ledger", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column("policy_history", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column("policy_history", "version_num", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column("policy_history", "sha256_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column("policy_history", "is_active", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("users", "external_identities_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column("api_tokens", "bound_agent_id", "TEXT")
            self._ensure_column("agents", "authorized_operators_json", "TEXT NOT NULL DEFAULT '[]'")

            # Seed default tenant
            self._conn.execute(
                "INSERT OR IGNORE INTO tenants (tenant_id, name, active, created_at) VALUES (?, ?, 1, ?)",
                ("default", "Default Organization", _iso(_utc_now())),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (SCHEMA_VERSION, _iso(_utc_now())),
            )
            self._conn.commit()

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        cols = {row["name"] for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- Tenants ----------
    def create_tenant(self, tenant_id: str, name: str) -> dict[str, Any]:
        now = _iso(_utc_now())
        with self._lock:
            self._conn.execute(
                "INSERT INTO tenants (tenant_id, name, active, created_at) VALUES (?, ?, 1, ?)",
                (tenant_id, name, now),
            )
            self._conn.commit()
        return {"tenant_id": tenant_id, "name": name, "active": True, "created_at": now}

    def list_tenants(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tenants ORDER BY created_at ASC").fetchall()
        return [
            {"tenant_id": r["tenant_id"], "name": r["name"], "active": bool(r["active"]), "created_at": r["created_at"]}
            for r in rows
        ]

    # ---------- Users & API Tokens ----------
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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (user_id, tenant_id, email, display_name, password_hash, roles_json, external_identities_json, auth_provider, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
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

    def get_user_by_external_identity(self, tenant_id: str, external_id: str) -> dict[str, Any] | None:
        target = external_id.strip().lower()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM users WHERE tenant_id = ? AND active = 1",
                (tenant_id,),
            ).fetchall()
        for r in rows:
            ext_ids = [str(x).lower() for x in json.loads(r["external_identities_json"] or "[]")]
            if target in ext_ids:
                return {
                    "user_id": r["user_id"],
                    "tenant_id": r["tenant_id"],
                    "email": r["email"],
                    "display_name": r["display_name"],
                    "roles": json.loads(r["roles_json"]),
                    "external_identities": ext_ids,
                    "auth_provider": r["auth_provider"],
                    "active": bool(r["active"]),
                }
        return None

    # ---------- Agent Identity & Authority Registry ----------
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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (
                    tenant_id, agent_id, display_name, owner_department, assigned_role,
                    permitted_tools_json, authorized_operators_json, max_tx_amount, environment, bound_token_id,
                    status, expires_at, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                ON CONFLICT(tenant_id, agent_id) DO UPDATE SET
                    display_name=excluded.display_name,
                    owner_department=excluded.owner_department,
                    assigned_role=excluded.assigned_role,
                    permitted_tools_json=excluded.permitted_tools_json,
                    authorized_operators_json=excluded.authorized_operators_json,
                    max_tx_amount=excluded.max_tx_amount,
                    environment=excluded.environment,
                    bound_token_id=excluded.bound_token_id,
                    expires_at=excluded.expires_at,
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

    def _row_to_agent(self, r: sqlite3.Row) -> dict[str, Any]:
        exp_raw = r["expires_at"]
        expired = bool(exp_raw and (_parse_iso(exp_raw) or _utc_now()) < _utc_now())
        return {
            "tenant_id": r["tenant_id"],
            "agent_id": r["agent_id"],
            "display_name": r["display_name"],
            "owner_department": r["owner_department"],
            "assigned_role": r["assigned_role"],
            "permitted_tools": json.loads(r["permitted_tools_json"]),
            "authorized_operators": json.loads(r["authorized_operators_json"] or "[]"),
            "max_tx_amount": r["max_tx_amount"],
            "environment": r["environment"],
            "bound_token_id": r["bound_token_id"],
            "status": "expired" if expired else r["status"],
            "expires_at": exp_raw,
            "created_by": r["created_by"],
            "created_at": r["created_at"],
        }

    def get_agent(self, tenant_id: str, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM agents WHERE tenant_id = ? AND agent_id = ?",
                (tenant_id, agent_id),
            ).fetchone()
        return self._row_to_agent(r) if r else None

    def get_agent_by_token(self, tenant_id: str, token_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM agents WHERE tenant_id = ? AND bound_token_id = ?",
                (tenant_id, token_id),
            ).fetchone()
        return self._row_to_agent(r) if r else None

    def list_agents(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agents WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_agent(r) for r in rows]

    def set_agent_status(self, tenant_id: str, agent_id: str, status: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET status = ? WHERE tenant_id = ? AND agent_id = ?",
                (status, tenant_id, agent_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
        if not r:
            return None
        return {
            "user_id": r["user_id"],
            "tenant_id": r["tenant_id"],
            "email": r["email"],
            "display_name": r["display_name"],
            "password_hash": r["password_hash"],
            "roles": json.loads(r["roles_json"]),
            "auth_provider": r["auth_provider"],
            "active": bool(r["active"]),
            "created_at": r["created_at"],
        }

    def list_users(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id:
                rows = self._conn.execute("SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,)).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
        return [
            {
                "user_id": r["user_id"],
                "tenant_id": r["tenant_id"],
                "email": r["email"],
                "display_name": r["display_name"],
                "roles": json.loads(r["roles_json"]),
                "auth_provider": r["auth_provider"],
                "active": bool(r["active"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO api_tokens (token_id, tenant_id, name, token_prefix, token_hash, roles_json, scopes_json, bound_agent_id, created_by, expires_at, revoked, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    token_id,
                    tenant_id,
                    name,
                    token_prefix,
                    token_hash,
                    json.dumps(roles),
                    json.dumps(scopes),
                    bound_agent_id,
                    created_by,
                    _iso(exp),
                    _iso(now),
                ),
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
        with self._lock:
            r = self._conn.execute("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked = 0", (token_hash,)).fetchone()
        if not r:
            return None
        exp = _parse_iso(r["expires_at"])
        if exp and exp < _utc_now():
            return None
        return {
            "token_id": r["token_id"],
            "tenant_id": r["tenant_id"],
            "name": r["name"],
            "token_prefix": r["token_prefix"],
            "roles": json.loads(r["roles_json"]),
            "scopes": json.loads(r["scopes_json"]),
            "bound_agent_id": r["bound_agent_id"],
            "created_by": r["created_by"],
            "expires_at": r["expires_at"],
        }

    def list_api_tokens(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id:
                rows = self._conn.execute("SELECT * FROM api_tokens WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,)).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM api_tokens ORDER BY created_at DESC").fetchall()
        return [
            {
                "token_id": r["token_id"],
                "tenant_id": r["tenant_id"],
                "name": r["name"],
                "token_prefix": r["token_prefix"],
                "roles": json.loads(r["roles_json"]),
                "scopes": json.loads(r["scopes_json"]),
                "created_by": r["created_by"],
                "expires_at": r["expires_at"],
                "revoked": bool(r["revoked"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def revoke_api_token(self, token_id: str, tenant_id: str | None = None) -> bool:
        with self._lock:
            if tenant_id:
                cur = self._conn.execute("UPDATE api_tokens SET revoked = 1 WHERE token_id = ? AND tenant_id = ?", (token_id, tenant_id))
            else:
                cur = self._conn.execute("UPDATE api_tokens SET revoked = 1 WHERE token_id = ?", (token_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------- Kill Switch (Frozen Agents) ----------
    def freeze_agent(self, tenant_id: str, agent_id: str, reason: str, frozen_by: str) -> dict[str, Any]:
        now = _iso(_utc_now())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO frozen_agents (tenant_id, agent_id, reason, frozen_by, frozen_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, agent_id) DO UPDATE SET reason=excluded.reason, frozen_by=excluded.frozen_by, frozen_at=excluded.frozen_at
                """,
                (tenant_id, agent_id, reason, frozen_by, now),
            )
            self._conn.commit()
        return {"tenant_id": tenant_id, "agent_id": agent_id, "reason": reason, "frozen_by": frozen_by, "frozen_at": now}

    def unfreeze_agent(self, tenant_id: str, agent_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM frozen_agents WHERE tenant_id = ? AND agent_id = ?",
                (tenant_id, agent_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_frozen_agent(self, tenant_id: str, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM frozen_agents WHERE tenant_id = ? AND agent_id IN (?, '*')",
                (tenant_id, agent_id),
            ).fetchone()
        if not r:
            return None
        return {
            "tenant_id": r["tenant_id"],
            "agent_id": r["agent_id"],
            "reason": r["reason"],
            "frozen_by": r["frozen_by"],
            "frozen_at": r["frozen_at"],
        }

    def list_frozen_agents(self, tenant_id: str = "default") -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM frozen_agents WHERE tenant_id = ? ORDER BY frozen_at DESC",
                (tenant_id,),
            ).fetchall()
        return [
            {
                "tenant_id": r["tenant_id"],
                "agent_id": r["agent_id"],
                "reason": r["reason"],
                "frozen_by": r["frozen_by"],
                "frozen_at": r["frozen_at"],
            }
            for r in rows
        ]

    # ---------- Break-Glass Temporary Grants ----------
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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO break_glass_grants (grant_id, tenant_id, agent_id, tools_json, reason, granted_by, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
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
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM break_glass_grants
                WHERE tenant_id = ? AND agent_id = ? AND revoked = 0 AND expires_at > ?
                ORDER BY created_at DESC
                """,
                (tenant_id, agent_id, now),
            ).fetchall()
        for r in rows:
            tools = json.loads(r["tools_json"])
            if any(fnmatch.fnmatch(tool, p) for p in tools):
                return {
                    "grant_id": r["grant_id"],
                    "tenant_id": r["tenant_id"],
                    "agent_id": r["agent_id"],
                    "tools": tools,
                    "reason": r["reason"],
                    "granted_by": r["granted_by"],
                    "expires_at": r["expires_at"],
                }
        return None

    def list_break_glass(self, tenant_id: str = "default") -> list[dict[str, Any]]:
        now = _iso(_utc_now())
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM break_glass_grants WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100",
                (tenant_id,),
            ).fetchall()
        return [
            {
                "grant_id": r["grant_id"],
                "tenant_id": r["tenant_id"],
                "agent_id": r["agent_id"],
                "tools": json.loads(r["tools_json"]),
                "reason": r["reason"],
                "granted_by": r["granted_by"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "revoked": bool(r["revoked"]),
                "active": (not bool(r["revoked"])) and r["expires_at"] > now,
            }
            for r in rows
        ]

    def revoke_break_glass(self, tenant_id: str, grant_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE break_glass_grants SET revoked = 1 WHERE tenant_id = ? AND grant_id = ?",
                (tenant_id, grant_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ---------- Idempotency ----------
    def get_idempotency(self, tenant_id: str, idem_key: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT response_json FROM idempotency_keys WHERE tenant_id = ? AND idem_key = ?",
                (tenant_id, idem_key),
            ).fetchone()
        return json.loads(r["response_json"]) if r else None

    def save_idempotency(self, tenant_id: str, idem_key: str, response: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_keys (tenant_id, idem_key, response_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (tenant_id, idem_key, json.dumps(response, default=str), _iso(_utc_now())),
            )
            self._conn.commit()

    # ---------- Hash-Chained Audit Log (Per Tenant) ----------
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
        with self._lock:
            row = self._conn.execute(
                "SELECT event_hash FROM audit_events WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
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
            cur = self._conn.execute(
                """
                INSERT INTO audit_events (
                    tenant_id, timestamp, event_type, decision_id, approval_id, agent_id, agent_role,
                    session_id, tool, action, rule_id, severity, actor, reason,
                    payload_json, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    ts,
                    event_type,
                    decision_id,
                    approval_id,
                    agent_id,
                    agent_role,
                    session_id,
                    tool,
                    action,
                    rule_id,
                    severity,
                    actor,
                    reason,
                    payload_json,
                    prev_hash,
                    event_hash,
                ),
            )
            self._conn.commit()
            event_id = int(cur.lastrowid)
        return AuditEvent(
            id=event_id,
            tenant_id=tenant_id,
            timestamp=_parse_iso(ts) or _utc_now(),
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

    def list_audit_events(
        self,
        limit: int = 100,
        action: str | None = None,
        agent_id: str | None = None,
        tenant_id: str = "default",
    ) -> list[AuditEvent]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if action:
            clauses.append("action = ?")
            params.append(action)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        where = f"WHERE {' AND '.join(clauses)}"
        params.append(max(1, min(limit, 1000)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            AuditEvent(
                id=r["id"],
                tenant_id=r["tenant_id"],
                timestamp=_parse_iso(r["timestamp"]) or _utc_now(),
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
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY id ASC",
                (tenant_id,),
            ).fetchall()
        if not rows:
            return AuditVerifyResult(
                valid=True,
                tenant_id=tenant_id,
                total_events=0,
                detail="Audit log is empty and valid.",
                head_hash=GENESIS_HASH,
            )
        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return AuditVerifyResult(
                    valid=False,
                    tenant_id=tenant_id,
                    total_events=len(rows),
                    broken_at_id=r["id"],
                    detail=f"Broken hash link at event #{r['id']}: prev_hash mismatch.",
                    head_hash=rows[-1]["event_hash"],
                )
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
                return AuditVerifyResult(
                    valid=False,
                    tenant_id=tenant_id,
                    total_events=len(rows),
                    broken_at_id=r["id"],
                    detail=f"Tampered payload or hash at event #{r['id']}.",
                    head_hash=rows[-1]["event_hash"],
                )
            expected_prev = r["event_hash"]
        return AuditVerifyResult(
            valid=True,
            tenant_id=tenant_id,
            total_events=len(rows),
            detail=f"All {len(rows)} audit events verified cryptographically intact.",
            head_hash=expected_prev,
        )

    # ---------- Approvals & Auto-Escalation ----------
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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, tenant_id, decision_id, agent_id, agent_role, session_id, environment,
                    tool, arguments_redacted_json, arguments_hash, rule_id, rule_name,
                    rule_type, severity, reason, required_roles_json, quorum, votes_json,
                    status, escalation_level, escalated_at, escalation_after_seconds, escalation_roles_json,
                    created_at, expires_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, NULL)
                """,
                (
                    approval_id,
                    tenant_id,
                    decision_id,
                    agent_id,
                    agent_role,
                    session_id,
                    environment,
                    tool,
                    json.dumps(arguments_redacted, default=str),
                    arguments_hash,
                    rule_id,
                    rule_name,
                    rule_type,
                    severity,
                    reason,
                    json.dumps(required_roles),
                    quorum,
                    json.dumps([]),
                    "pending",
                    escalate_after_seconds,
                    json.dumps(escalate_to_roles or []),
                    _iso(now),
                    _iso(expires),
                ),
            )
            self._conn.commit()
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def _row_to_approval(self, r: sqlite3.Row) -> ApprovalRecord:
        now = _utc_now()
        expires_at = _parse_iso(r["expires_at"]) or now
        status = r["status"]
        if status == "pending" and expires_at < now:
            with self._lock:
                self._conn.execute(
                    "UPDATE approvals SET status = 'expired' WHERE approval_id = ?",
                    (r["approval_id"],),
                )
                self._conn.commit()
            status = "expired"
        votes = [ApprovalVote.model_validate(v) for v in json.loads(r["votes_json"])]
        return ApprovalRecord(
            approval_id=r["approval_id"],
            tenant_id=r["tenant_id"],
            decision_id=r["decision_id"],
            agent_id=r["agent_id"],
            agent_role=r["agent_role"],
            session_id=r["session_id"],
            environment=r["environment"],
            tool=r["tool"],
            arguments_redacted=json.loads(r["arguments_redacted_json"]),
            arguments_hash=r["arguments_hash"],
            rule_id=r["rule_id"],
            rule_name=r["rule_name"],
            rule_type=r["rule_type"],
            severity=r["severity"],
            reason=r["reason"],
            required_roles=json.loads(r["required_roles_json"]),
            quorum=r["quorum"],
            votes=votes,
            status=status,
            escalation_level=int(r["escalation_level"] or 0),
            escalated_at=_parse_iso(r["escalated_at"]),
            escalation_after_seconds=r["escalation_after_seconds"],
            escalation_roles=json.loads(r["escalation_roles_json"] or "[]"),
            created_at=_parse_iso(r["created_at"]) or now,
            expires_at=expires_at,
            resolved_at=_parse_iso(r["resolved_at"]),
        )

    def get_approval(self, approval_id: str, tenant_id: str | None = None) -> ApprovalRecord | None:
        with self._lock:
            if tenant_id:
                row = self._conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ? AND tenant_id = ?",
                    (approval_id, tenant_id),
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        return self._row_to_approval(row) if row else None

    def list_approvals(
        self,
        status: str | None = None,
        limit: int = 100,
        tenant_id: str = "default",
    ) -> list[ApprovalRecord]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, status, max(1, min(limit, 500))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, max(1, min(limit, 500))),
                ).fetchall()
        records = [self._row_to_approval(r) for r in rows]
        if status == "pending":
            records = [r for r in records if r.status == "pending"]
        return records

    def record_approval_vote(
        self,
        approval_id: str,
        reviewer: str,
        role: str,
        decision: str,
        note: str,
        tenant_id: str | None = None,
    ) -> ApprovalRecord:
        reviewer_clean = reviewer.strip()
        reviewer_lower = reviewer_clean.lower()
        now = _utc_now()
        now_iso = _iso(now)

        # Entire read-check-insert-quorum-update executes inside ONE locked BEGIN IMMEDIATE transaction.
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if tenant_id:
                    row = self._conn.execute(
                        "SELECT * FROM approvals WHERE approval_id = ? AND tenant_id = ?",
                        (approval_id, tenant_id),
                    ).fetchone()
                else:
                    row = self._conn.execute(
                        "SELECT * FROM approvals WHERE approval_id = ?",
                        (approval_id,),
                    ).fetchone()
                if not row:
                    raise KeyError("Approval request not found.")

                expires_at = _parse_iso(row["expires_at"]) or now
                status = row["status"]
                if status == "pending" and expires_at < now:
                    self._conn.execute(
                        "UPDATE approvals SET status = 'expired' WHERE approval_id = ?",
                        (approval_id,),
                    )
                    self._conn.commit()
                    raise ValueError("Approval request is already 'expired'.")
                if status != "pending":
                    raise ValueError(f"Approval request is already '{status}'.")

                # Database-level uniqueness guard (PRIMARY KEY (approval_id, reviewer_lower))
                try:
                    self._conn.execute(
                        """
                        INSERT INTO approval_votes (approval_id, reviewer_lower, reviewer, role, decision, note, decided_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (approval_id, reviewer_lower, reviewer_clean, role, decision, note, now_iso),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ValueError(f"Reviewer '{reviewer_clean}' has already voted on this approval.") from exc

                vote_rows = self._conn.execute(
                    "SELECT reviewer, role, decision, note, decided_at FROM approval_votes WHERE approval_id = ? ORDER BY decided_at ASC",
                    (approval_id,),
                ).fetchall()
                votes_list = [
                    {
                        "reviewer": vr["reviewer"],
                        "role": vr["role"],
                        "decision": vr["decision"],
                        "note": vr["note"],
                        "decided_at": vr["decided_at"],
                    }
                    for vr in vote_rows
                ]

                if decision == "reject":
                    new_status = "rejected"
                    resolved_at: str | None = now_iso
                else:
                    approve_count = sum(1 for v in votes_list if v["decision"] == "approve")
                    if approve_count >= int(row["quorum"]):
                        new_status = "approved"
                        resolved_at = now_iso
                    else:
                        new_status = "pending"
                        resolved_at = None

                self._conn.execute(
                    "UPDATE approvals SET votes_json = ?, status = ?, resolved_at = ? WHERE approval_id = ?",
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
        with self._lock:
            if tenant_id:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND status = 'pending' AND escalation_level = 0 AND escalation_after_seconds IS NOT NULL",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE status = 'pending' AND escalation_level = 0 AND escalation_after_seconds IS NOT NULL"
                ).fetchall()
        for r in rows:
            rec = self._row_to_approval(r)
            if rec.status != "pending" or not rec.escalation_after_seconds or not rec.escalation_roles:
                continue
            if (now - rec.created_at).total_seconds() >= rec.escalation_after_seconds:
                merged_roles = list(dict.fromkeys([*rec.required_roles, *rec.escalation_roles]))
                with self._lock:
                    self._conn.execute(
                        """
                        UPDATE approvals
                        SET escalation_level = 1, escalated_at = ?, required_roles_json = ?
                        WHERE approval_id = ?
                        """,
                        (_iso(now), json.dumps(merged_roles), rec.approval_id),
                    )
                    self._conn.commit()
                updated = self.get_approval(rec.approval_id)
                if updated:
                    escalated.append(updated)
        return escalated

    # ---------- Action Ledger (SoD & Spend Caps) ----------
    def record_action_ledger(
        self,
        *,
        tenant_id: str = "default",
        agent_id: str,
        session_id: str,
        tool: str,
        resource_field: str | None = None,
        resource_value: str | None = None,
        amount: float | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO action_ledger (tenant_id, timestamp, agent_id, session_id, tool, resource_field, resource_value, amount)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, _iso(_utc_now()), agent_id, session_id, tool, resource_field, resource_value, amount),
            )
            self._conn.commit()

    def check_prior_sod_action(
        self,
        *,
        tenant_id: str = "default",
        prior_tool_pattern: str,
        resource_field: str,
        resource_value: str,
        scope: str,
        agent_id: str,
        session_id: str,
        window_hours: int,
    ) -> str | None:
        since = _iso(_utc_now() - timedelta(hours=window_hours))
        with self._lock:
            if scope == "session":
                rows = self._conn.execute(
                    """
                    SELECT tool FROM action_ledger
                    WHERE tenant_id = ? AND session_id = ? AND resource_field = ? AND resource_value = ? AND timestamp >= ?
                    """,
                    (tenant_id, session_id, resource_field, resource_value, since),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT tool FROM action_ledger
                    WHERE tenant_id = ? AND agent_id = ? AND resource_field = ? AND resource_value = ? AND timestamp >= ?
                    """,
                    (tenant_id, agent_id, resource_field, resource_value, since),
                ).fetchall()
        for row in rows:
            if fnmatch.fnmatch(row["tool"], prior_tool_pattern):
                return row["tool"]
        return None

    def sum_spend(
        self,
        *,
        tenant_id: str = "default",
        tool_patterns: list[str],
        scope: str,
        agent_id: str,
        session_id: str,
        window_hours: int,
    ) -> float:
        since = _iso(_utc_now() - timedelta(hours=window_hours))
        with self._lock:
            if scope == "global":
                rows = self._conn.execute(
                    "SELECT tool, amount FROM action_ledger WHERE tenant_id = ? AND amount IS NOT NULL AND timestamp >= ?",
                    (tenant_id, since),
                ).fetchall()
            elif scope == "session":
                rows = self._conn.execute(
                    "SELECT tool, amount FROM action_ledger WHERE tenant_id = ? AND session_id = ? AND amount IS NOT NULL AND timestamp >= ?",
                    (tenant_id, session_id, since),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT tool, amount FROM action_ledger WHERE tenant_id = ? AND agent_id = ? AND amount IS NOT NULL AND timestamp >= ?",
                    (tenant_id, agent_id, since),
                ).fetchall()
        total = 0.0
        for row in rows:
            if not tool_patterns or any(fnmatch.fnmatch(row["tool"], p) for p in tool_patterns):
                total += float(row["amount"] or 0.0)
        return round(total, 2)

    # ---------- Policy Versioning & Rollback ----------
    def save_policy_history(self, name: str, updated_by: str, yaml_content: str, tenant_id: str = "default") -> PolicyVersionRecord:
        sha = hashlib.sha256(yaml_content.encode("utf-8")).hexdigest()
        now = _iso(_utc_now())
        with self._lock:
            last = self._conn.execute(
                "SELECT MAX(version_num) AS m FROM policy_history WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            next_ver = int(last["m"] or 0) + 1
            self._conn.execute("UPDATE policy_history SET is_active = 0 WHERE tenant_id = ?", (tenant_id,))
            cur = self._conn.execute(
                """
                INSERT INTO policy_history (tenant_id, version_num, name, sha256_hash, updated_by, is_active, created_at, yaml_content)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (tenant_id, next_ver, name, sha, updated_by, now, yaml_content),
            )
            self._conn.commit()
            rec_id = int(cur.lastrowid)
        return PolicyVersionRecord(
            id=rec_id,
            tenant_id=tenant_id,
            version_num=next_ver,
            name=name,
            sha256_hash=sha,
            updated_by=updated_by,
            is_active=True,
            created_at=_parse_iso(now) or _utc_now(),
            yaml_content=yaml_content,
        )

    def list_policy_history(self, tenant_id: str = "default", limit: int = 30) -> list[PolicyVersionRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM policy_history WHERE tenant_id = ? ORDER BY version_num DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [
            PolicyVersionRecord(
                id=r["id"],
                tenant_id=r["tenant_id"],
                version_num=int(r["version_num"] or 1),
                name=r["name"],
                sha256_hash=r["sha256_hash"] or "",
                updated_by=r["updated_by"],
                is_active=bool(r["is_active"]),
                created_at=_parse_iso(r["created_at"]) or _utc_now(),
                yaml_content=r["yaml_content"],
            )
            for r in rows
        ]

    def get_active_policy_version(self, tenant_id: str = "default") -> PolicyVersionRecord | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM policy_history WHERE tenant_id = ? AND is_active = 1 ORDER BY version_num DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
        if not r:
            return None
        return PolicyVersionRecord(
            id=r["id"],
            tenant_id=r["tenant_id"],
            version_num=int(r["version_num"] or 1),
            name=r["name"],
            sha256_hash=r["sha256_hash"] or "",
            updated_by=r["updated_by"],
            is_active=True,
            created_at=_parse_iso(r["created_at"]) or _utc_now(),
            yaml_content=r["yaml_content"],
        )

    def get_policy_version(self, version_num: int, tenant_id: str = "default") -> PolicyVersionRecord | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM policy_history WHERE tenant_id = ? AND version_num = ?",
                (tenant_id, version_num),
            ).fetchone()
        if not r:
            return None
        return PolicyVersionRecord(
            id=r["id"],
            tenant_id=r["tenant_id"],
            version_num=int(r["version_num"] or 1),
            name=r["name"],
            sha256_hash=r["sha256_hash"] or "",
            updated_by=r["updated_by"],
            is_active=bool(r["is_active"]),
            created_at=_parse_iso(r["created_at"]) or _utc_now(),
            yaml_content=r["yaml_content"],
        )

    # ---------- Stats ----------
    def get_stats(self, tenant_id: str = "default") -> dict[str, Any]:
        with self._lock:
            total_evals = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ? AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation')",
                (tenant_id,),
            ).fetchone()["c"]
            allowed = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ? AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'allow'",
                (tenant_id,),
            ).fetchone()["c"]
            blocked = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ? AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'deny'",
                (tenant_id,),
            ).fetchone()["c"]
            escalated = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ? AND event_type IN ('evaluation', 'mcp_evaluation', 'stdio_mcp_evaluation') AND action = 'require_approval'",
                (tenant_id,),
            ).fetchone()["c"]
            approved_count = self._conn.execute(
                "SELECT COUNT(*) AS c FROM approvals WHERE tenant_id = ? AND status = 'approved'",
                (tenant_id,),
            ).fetchone()["c"]
            rejected_count = self._conn.execute(
                "SELECT COUNT(*) AS c FROM approvals WHERE tenant_id = ? AND status = 'rejected'",
                (tenant_id,),
            ).fetchone()["c"]
            sod_violations = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ? AND rule_id LIKE 'sod-%'",
                (tenant_id,),
            ).fetchone()["c"]
            audit_total = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()["c"]
            frozen_count = self._conn.execute(
                "SELECT COUNT(*) AS c FROM frozen_agents WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()["c"]
            bg_active = self._conn.execute(
                "SELECT COUNT(*) AS c FROM break_glass_grants WHERE tenant_id = ? AND revoked = 0 AND expires_at > ?",
                (tenant_id, _iso(_utc_now())),
            ).fetchone()["c"]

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
