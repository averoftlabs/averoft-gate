from __future__ import annotations

import asyncio
import fnmatch
import json
import math
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .compliance import build_csv_evidence, build_json_evidence_pack, build_pdf_evidence_pack
from .config import Settings
from .models import (
    AgentRegisterRequest,
    ApiTokenCreateRequest,
    ApprovalDecisionRequest,
    BreakGlassRequest,
    EvaluationRequest,
    FreezeAgentRequest,
    LoginRequest,
    PolicyUpdateRequest,
    SimulateScenarioRequest,
    TenantCreateRequest,
    UserCreateRequest,
)
from .oidc import (
    JWKSCache,
    map_external_oidc_roles,
    validate_oidc_claims,
    verify_id_token_signature_with_jwks,
)
from .policy_engine import compute_policy_diff, get_nested_value
from .security import (
    AuthPrincipal,
    generate_api_token,
    generate_pkce_pair,
    hash_api_token,
    hash_password,
    mint_session_jwt,
    sign_oidc_state_cookie,
    verify_oidc_state_cookie,
    verify_password,
    verify_session_jwt,
)
from .service import GateService
from .tokens import verify_hmac_signature, verify_slack_signature

STATIC_DIR = Path(__file__).parent / "static"
OIDC_COOKIE_NAME = "ag_oidc_state"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    cfg.validate()

    service = GateService(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        stop_event = asyncio.Event()

        async def _escalation_loop() -> None:
            while not stop_event.is_set():
                try:
                    await service.run_escalations()
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=max(5, cfg.escalation_check_interval))
                except asyncio.TimeoutError:
                    continue

        task = asyncio.create_task(_escalation_loop())
        try:
            yield
        finally:
            stop_event.set()
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title="Averoft Gate",
        version=__version__,
        description=(
            "Open-source runtime governance infrastructure for AI agents and MCP servers: "
            "policy enforcement, Segregation of Duties (SoD), spend caps, RBAC, Kill Switch, "
            "and tamper-evident SHA-256 audit trails. Built by Averoft Labs."
        ),
        lifespan=lifespan,
    )

    # Closed-by-default CORS: enable only when origins are explicitly configured.
    origins = [o.strip() for o in cfg.cors_origins.split(",") if o.strip()]
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Tenant-ID"],
        )

    app.state.service = service
    app.state.settings = cfg
    app.state.jwks_cache = JWKSCache()

    def resolve_principal(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_tenant_id: str | None = Header(default=None, alias="X-Tenant-ID"),
    ) -> AuthPrincipal:
        requested_tenant = (x_tenant_id or cfg.default_tenant).strip() or cfg.default_tenant

        # 1. Explicit break-glass admin API key (platform_admin, full scopes)
        if cfg.admin_api_key and x_api_key and secrets.compare_digest(x_api_key, cfg.admin_api_key):
            return AuthPrincipal(
                principal_id="admin-key",
                email="admin@local",
                display_name="Admin API Key",
                roles=["platform_admin", "admin", "security_admin", "approver", "auditor"],
                tenant_id=requested_tenant,
                auth_method="admin_key",
                scopes=["*"],
            )

        # 2. Scoped API token via X-API-Key or Bearer ag_live_...
        raw_token: str | None = None
        if x_api_key and x_api_key.startswith("ag_live_"):
            raw_token = x_api_key
        elif authorization and authorization.lower().startswith("bearer "):
            cand = authorization[7:].strip()
            if cand.startswith("ag_live_"):
                raw_token = cand
            else:
                try:
                    claims = verify_session_jwt(cfg.effective_secret_keys(), cand)
                    return AuthPrincipal(
                        principal_id=str(claims.get("sub", "user")),
                        email=str(claims.get("email", "")),
                        display_name=str(claims.get("name", "User")),
                        roles=list(claims.get("roles") or []),
                        tenant_id=str(claims.get("tenant_id") or requested_tenant),
                        auth_method="jwt",
                        scopes=["*"],
                    )
                except ValueError as exc:
                    raise HTTPException(status_code=401, detail=str(exc))

        if raw_token:
            tok = service.storage.lookup_api_token(hash_api_token(raw_token))
            if not tok:
                raise HTTPException(status_code=401, detail="Invalid, expired, or revoked API token.")
            return AuthPrincipal(
                principal_id=tok["token_id"],
                email=f"{tok['name']}@token",
                display_name=tok["name"],
                roles=list(tok["roles"]),
                tenant_id=tok["tenant_id"],
                auth_method="api_token",
                scopes=list(tok["scopes"]),
            )

        # 3. Anonymous access ONLY in explicit demo mode (GATE_DEMO_MODE=true AND GATE_AUTH_REQUIRED=false)
        if cfg.allows_anonymous_access():
            return AuthPrincipal(
                principal_id="demo-admin",
                email="demo@averoft-gate.local",
                display_name="Demo Operator",
                roles=["platform_admin", "admin", "security_admin", "approver", "auditor", "finance", "cfo", "vp_finance", "controller"],
                tenant_id=requested_tenant,
                auth_method="demo_anonymous",
                scopes=["*"],
            )

        raise HTTPException(status_code=401, detail="Authentication required. Provide Bearer JWT or X-API-Key.")

    def require_access(*, roles: tuple[str, ...] = (), scope: str | None = None):
        def _dep(principal: AuthPrincipal = Depends(resolve_principal)) -> AuthPrincipal:
            if cfg.admin_api_key and principal.auth_method == "demo_anonymous":
                raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key.")
            # Strictly enforce API token scopes on every protected endpoint
            if scope and not principal.has_scope(scope):
                raise HTTPException(
                    status_code=403,
                    detail=f"Forbidden: token lacks required scope '{scope}' (has {principal.scopes}).",
                )
            if roles and not principal.has_any_role(roles):
                raise HTTPException(
                    status_code=403,
                    detail=f"Forbidden: requires one of roles {list(roles)}.",
                )
            return principal

        return _dep

    def _effective_tenant(principal: AuthPrincipal, explicit: str | None = None) -> str:
        if explicit and explicit != principal.tenant_id:
            if not principal.is_platform_admin():
                raise HTTPException(
                    status_code=403,
                    detail="Forbidden: cross-tenant access requires platform_admin (tenant-bound API tokens cannot switch tenants).",
                )
            return explicit
        return principal.tenant_id

    DEFAULT_MONETARY_TOOL_PATTERNS = (
        "create_purchase_order",
        "approve_purchase_order",
        "issue_payment*",
        "release_payment*",
        "wire_transfer*",
        "order_site_materials*",
        "certify_progress_claim*",
        "approve_variation*",
    )

    def _check_tx_amount_limit(req: EvaluationRequest, max_tx_amount: float | None, agent_id: str, tenant_id: str) -> None:
        """Fail-closed transaction amount ceiling validation.

        - Requires the amount field when the tool is monetary (matches active spend_limits
          or default monetary tool patterns) and `max_tx_amount` is configured.
        - Allows non-monetary/read-only tools without an amount field.
        - Rejects booleans, malformed strings, NaN, Infinity, negative numbers, and > max_tx_amount.
        """
        if max_tx_amount is None:
            return
        eng = service.get_engine(tenant_id)
        spend_rules = eng.find_matching_spend_rules(req.tool)
        is_monetary = bool(spend_rules) or any(fnmatch.fnmatch(req.tool, p) for p in DEFAULT_MONETARY_TOOL_PATTERNS)
        amount_field = spend_rules[0].amount_field if spend_rules else "amount"
        exists, raw_amt = get_nested_value(req.arguments, amount_field)

        if not exists or raw_amt is None:
            if is_monetary:
                raise HTTPException(
                    status_code=403,
                    detail=f"Monetary tool '{req.tool}' requires field '{amount_field}' when max_tx_amount={max_tx_amount} is configured; failing closed.",
                )
            return
        if isinstance(raw_amt, bool):
            raise HTTPException(
                status_code=403,
                detail=f"Malformed transaction amount for agent '{agent_id}': boolean values are not allowed.",
            )
        try:
            amount = float(raw_amt)
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=403,
                detail=f"Malformed transaction amount '{raw_amt}' for agent '{agent_id}'; failing closed.",
            )
        if not math.isfinite(amount) or amount < 0:
            raise HTTPException(
                status_code=403,
                detail=f"Invalid transaction amount '{raw_amt}' for agent '{agent_id}' (must be finite and non-negative).",
            )
        if amount > float(max_tx_amount):
            raise HTTPException(
                status_code=403,
                detail=f"Transaction amount {amount} exceeds agent authority limit {max_tx_amount}.",
            )

    async def _bind_agent_identity(principal: AuthPrincipal, req: EvaluationRequest) -> EvaluationRequest:
        """Bind asserted agent_id/agent_role to server-side credential or agent registry."""
        tenant_id = req.tenant_id or principal.tenant_id

        if principal.auth_method == "demo_anonymous":
            return req

        # Explicit audited administrative override (never confused with normal delegated execution)
        if principal.auth_method == "admin_key" or (principal.auth_method == "jwt" and principal.is_platform_admin()):
            if req.agent_id and req.agent_id != f"user:{principal.principal_id}":
                await service._audit(
                    tenant_id=tenant_id,
                    event_type="admin_identity_override",
                    agent_id=req.agent_id,
                    agent_role=req.agent_role,
                    tool=req.tool,
                    action="allow",
                    rule_id="admin-override",
                    severity="high",
                    actor=principal.email,
                    reason=f"Administrative override ({principal.auth_method}) asserted agent_id='{req.agent_id}' / role='{req.agent_role}'.",
                )
            return req

        if principal.auth_method == "api_token":
            tok_meta = service.storage.list_api_tokens(principal.tenant_id)
            tok_row = next((t for t in tok_meta if t["token_id"] == principal.principal_id), None)
            bound_agent = None
            if tok_row and tok_row.get("bound_agent_id"):
                bound_agent = service.storage.get_agent(tenant_id, tok_row["bound_agent_id"])
            if bound_agent is None:
                bound_agent = service.storage.get_agent_by_token(tenant_id, principal.principal_id)

            if bound_agent is not None:
                if bound_agent["status"] != "active":
                    raise HTTPException(
                        status_code=403,
                        detail=f"Registered agent '{bound_agent['agent_id']}' is {bound_agent['status']}.",
                    )
                claimed_id = req.agent_id.strip()
                claimed_role = req.agent_role.strip()
                if (claimed_id and claimed_id != bound_agent["agent_id"]) or (
                    claimed_role not in ("", "agent") and claimed_role != bound_agent["assigned_role"]
                ):
                    await service._audit(
                        tenant_id=tenant_id,
                        event_type="identity_spoof_blocked",
                        agent_id=bound_agent["agent_id"],
                        agent_role=bound_agent["assigned_role"],
                        tool=req.tool,
                        action="deny",
                        rule_id="identity-spoof-attempt",
                        severity="critical",
                        actor=f"token:{principal.principal_id}",
                        reason=f"Caller attempted to spoof agent_id='{claimed_id}' / agent_role='{claimed_role}' while bound to '{bound_agent['agent_id']}' ({bound_agent['assigned_role']}).",
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=f"Identity mismatch: credential is bound to agent '{bound_agent['agent_id']}' with role '{bound_agent['assigned_role']}'.",
                    )
                if not any(fnmatch.fnmatch(req.tool, pat) for pat in bound_agent["permitted_tools"]):
                    await service._audit(
                        tenant_id=tenant_id,
                        event_type="identity_scope_blocked",
                        agent_id=bound_agent["agent_id"],
                        agent_role=bound_agent["assigned_role"],
                        tool=req.tool,
                        action="deny",
                        rule_id="agent-tool-not-permitted",
                        severity="high",
                        actor=f"token:{principal.principal_id}",
                        reason=f"Tool '{req.tool}' is outside agent '{bound_agent['agent_id']}' permitted_tools.",
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=f"Tool '{req.tool}' is not permitted for agent '{bound_agent['agent_id']}'.",
                    )
                _check_tx_amount_limit(req, bound_agent["max_tx_amount"], bound_agent["agent_id"], tenant_id)

                req.agent_id = bound_agent["agent_id"]
                req.agent_role = bound_agent["assigned_role"]
                req.environment = bound_agent["environment"]
                return req

            trusted_role = principal.roles[0] if principal.roles else "agent"
            if req.agent_role not in ("", "agent", trusted_role):
                await service._audit(
                    tenant_id=tenant_id,
                    event_type="identity_spoof_blocked",
                    agent_id=f"token:{principal.principal_id}",
                    agent_role=trusted_role,
                    tool=req.tool,
                    action="deny",
                    rule_id="identity-spoof-attempt",
                    severity="critical",
                    actor=f"token:{principal.principal_id}",
                    reason=f"Unbound API token claimed unauthorized agent_role='{req.agent_role}' (allowed='{trusted_role}').",
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Caller may not assert agent_role='{req.agent_role}'; credential role is '{trusted_role}'.",
                )
            req.agent_id = f"token:{principal.principal_id}"
            req.agent_role = trusted_role
            return req

        # JWT users: distinguish direct human action (`user:<id>`) from a registered agent.
        # Arbitrary unregistered `agent_id` claims are rejected so callers cannot bypass
        # per-agent spend caps, velocity limits, tool allow-lists, or revocation controls.
        if principal.auth_method == "jwt" and not principal.is_platform_admin():
            claimed_id = req.agent_id.strip()
            claimed_role = req.agent_role.strip()
            direct_user_id = f"user:{principal.principal_id}"

            if claimed_role not in ("", "agent") and not principal.has_any_role([claimed_role]):
                await service._audit(
                    tenant_id=tenant_id,
                    event_type="identity_spoof_blocked",
                    agent_id=direct_user_id,
                    agent_role=principal.roles[0] if principal.roles else "agent",
                    tool=req.tool,
                    action="deny",
                    rule_id="identity-spoof-attempt",
                    severity="critical",
                    actor=principal.email,
                    reason=f"JWT user '{principal.email}' claimed unauthorized agent_role='{claimed_role}' (roles={principal.roles}).",
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Caller may not assert agent_role='{claimed_role}'; user roles are {principal.roles}.",
                )

            # Direct human action (omitted / self user:<id>)
            if claimed_id in ("", direct_user_id):
                req.agent_id = direct_user_id
                req.agent_role = claimed_role if claimed_role not in ("", "agent") else (principal.roles[0] if principal.roles else "agent")
                return req

            # Otherwise, MUST resolve to a registered agent in the tenant's Agent Registry
            reg_agent = service.storage.get_agent(tenant_id, claimed_id)
            if reg_agent is None:
                await service._audit(
                    tenant_id=tenant_id,
                    event_type="unregistered_agent_blocked",
                    agent_id=direct_user_id,
                    agent_role=principal.roles[0] if principal.roles else "agent",
                    tool=req.tool,
                    action="deny",
                    rule_id="unregistered-agent-id",
                    severity="high",
                    actor=principal.email,
                    reason=f"JWT user '{principal.email}' supplied unregistered agent_id='{claimed_id}'. Register the agent first or use '{direct_user_id}'.",
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Unregistered agent_id '{claimed_id}'. Register the agent in /v1/agents or act directly as '{direct_user_id}'.",
                )
            if reg_agent["status"] != "active":
                raise HTTPException(
                    status_code=403,
                    detail=f"Registered agent '{reg_agent['agent_id']}' is {reg_agent['status']}.",
                )
            if not principal.has_any_role([reg_agent["assigned_role"]]):
                raise HTTPException(
                    status_code=403,
                    detail=f"JWT user lacks role '{reg_agent['assigned_role']}' required to act as agent '{reg_agent['agent_id']}'.",
                )
            # Explicit delegated-agent operator authorization (when configured on the agent)
            auth_ops = [str(o).lower() for o in (reg_agent.get("authorized_operators") or [])]
            if auth_ops and "*" not in auth_ops:
                caller_ids = {principal.email.lower(), f"user:{principal.principal_id}".lower()}
                if not (caller_ids & set(auth_ops)) and not principal.has_any_role(["tenant_admin"]):
                    await service._audit(
                        tenant_id=tenant_id,
                        event_type="operator_not_authorized",
                        agent_id=reg_agent["agent_id"],
                        agent_role=reg_agent["assigned_role"],
                        tool=req.tool,
                        action="deny",
                        rule_id="operator-not-delegated",
                        severity="high",
                        actor=principal.email,
                        reason=f"User '{principal.email}' is not listed in authorized_operators for agent '{reg_agent['agent_id']}'.",
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=f"User '{principal.email}' is not an authorized operator for agent '{reg_agent['agent_id']}'.",
                    )
            if not any(fnmatch.fnmatch(req.tool, pat) for pat in reg_agent["permitted_tools"]):
                raise HTTPException(
                    status_code=403,
                    detail=f"Tool '{req.tool}' is not permitted for agent '{reg_agent['agent_id']}'.",
                )
            _check_tx_amount_limit(req, reg_agent["max_tx_amount"], reg_agent["agent_id"], tenant_id)
            req.agent_id = reg_agent["agent_id"]
            req.agent_role = reg_agent["assigned_role"]
            req.environment = reg_agent["environment"]
            return req

        return req

    # ---------- Health & Metrics (unauthenticated liveness/readiness probes) ----------
    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "averoft-gate",
            "version": __version__,
            "policy": service.engine.policy.name,
            "auth_required": cfg.auth_required,
            "demo_mode": cfg.demo_mode,
            "oidc_enabled": bool(cfg.oidc_issuer and cfg.oidc_client_id),
            "storage_backend": "postgresql" if (cfg.database_url and cfg.database_url.startswith(("postgres://", "postgresql://"))) else "sqlite-wal",
            "rate_limiter_backend": "redis" if cfg.redis_url else "memory",
            "mcp_upstream_configured": bool(cfg.mcp_upstream_url),
        }

    @app.get("/ready")
    async def ready() -> dict[str, Any]:
        verify = service.storage.verify_audit_chain(cfg.default_tenant)
        return {"ready": True, "audit_valid": verify.valid}

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics(principal: AuthPrincipal = Depends(require_access(scope="metrics:read"))) -> str:
        stats = service.storage.get_stats(principal.tenant_id)
        verify = service.storage.verify_audit_chain(principal.tenant_id)
        return service.metrics.render_prometheus(
            pending_approvals=stats["pending_approvals"],
            frozen_agents=stats["frozen_agents"],
            audit_valid=verify.valid,
        )

    # ---------- Auth, Users, API Tokens & Hardened OIDC SSO ----------
    @app.get("/v1/auth/me")
    async def auth_me(principal: AuthPrincipal = Depends(resolve_principal)) -> dict[str, Any]:
        return {
            "principal_id": principal.principal_id,
            "email": principal.email,
            "display_name": principal.display_name,
            "roles": principal.roles,
            "scopes": principal.scopes,
            "tenant_id": principal.tenant_id,
            "auth_method": principal.auth_method,
            "auth_required": cfg.auth_required,
            "demo_mode": cfg.demo_mode,
            "oidc_enabled": bool(cfg.oidc_issuer and cfg.oidc_client_id),
        }

    @app.post("/v1/auth/login")
    async def login(req: LoginRequest) -> dict[str, Any]:
        user = service.storage.get_user_by_email(req.email)
        if not user or not user.get("password_hash") or not user.get("active"):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        if not verify_password(req.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        tenant_id = req.tenant_id if (req.tenant_id and "admin" in user["roles"]) else user["tenant_id"]
        token = mint_session_jwt(
            cfg.effective_secret_keys()[0],
            user_id=user["user_id"],
            email=user["email"],
            display_name=user["display_name"],
            roles=user["roles"],
            tenant_id=tenant_id,
            ttl_seconds=cfg.session_ttl_seconds,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": cfg.session_ttl_seconds,
            "user": {k: v for k, v in user.items() if k != "password_hash"},
        }

    @app.get("/v1/auth/oidc/login")
    async def oidc_login(request: Request) -> RedirectResponse:
        if not (cfg.oidc_issuer and cfg.oidc_client_id and cfg.oidc_redirect_uri):
            raise HTTPException(status_code=501, detail="OIDC SSO is not configured on this server.")
        async with httpx.AsyncClient(timeout=8.0) as client:
            disc = (await client.get(f"{cfg.oidc_issuer.rstrip('/')}/.well-known/openid-configuration")).json()

        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        code_verifier, code_challenge = generate_pkce_pair()

        qs = urlencode(
            {
                "response_type": "code",
                "client_id": cfg.oidc_client_id,
                "redirect_uri": cfg.oidc_redirect_uri,
                "scope": "openid profile email",
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        cookie_val = sign_oidc_state_cookie(
            cfg.effective_secret_keys()[0],
            {"state": state, "nonce": nonce, "code_verifier": code_verifier},
            ttl_seconds=300,
        )
        resp = RedirectResponse(f"{disc['authorization_endpoint']}?{qs}")
        resp.set_cookie(
            key=OIDC_COOKIE_NAME,
            value=cookie_val,
            httponly=True,
            secure=(request.url.scheme == "https" or cfg.environment == "production" and not cfg.demo_mode),
            samesite="lax",
            max_age=300,
        )
        return resp

    @app.get("/v1/auth/oidc/callback")
    async def oidc_callback(request: Request, code: str, state: str) -> JSONResponse:
        if not (cfg.oidc_issuer and cfg.oidc_client_id and cfg.oidc_redirect_uri):
            raise HTTPException(status_code=501, detail="OIDC SSO is not configured on this server.")

        cookie_val = request.cookies.get(OIDC_COOKIE_NAME)
        if not cookie_val:
            raise HTTPException(status_code=400, detail="Missing OIDC state cookie (browser session mismatch).")
        try:
            saved = verify_oidc_state_cookie(cfg.effective_secret_keys(), cookie_val)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        if not secrets.compare_digest(str(saved.get("state", "")), state):
            raise HTTPException(status_code=400, detail="Invalid OIDC state parameter.")

        async with httpx.AsyncClient(timeout=8.0) as client:
            disc = (await client.get(f"{cfg.oidc_issuer.rstrip('/')}/.well-known/openid-configuration")).json()
            tok_resp = await client.post(
                disc["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": cfg.oidc_redirect_uri,
                    "client_id": cfg.oidc_client_id,
                    "client_secret": cfg.oidc_client_secret,
                    "code_verifier": saved["code_verifier"],
                },
            )
            if tok_resp.status_code != 200:
                raise HTTPException(status_code=401, detail="OIDC token exchange failed.")
            tok = tok_resp.json()

            # Cryptographically verify ID token signature against provider JWKS (RS256 / ES256)
            id_token = tok.get("id_token")
            if not id_token:
                raise HTTPException(status_code=401, detail="OIDC provider did not return an id_token.")
            jwks_uri = disc.get("jwks_uri")
            if not jwks_uri:
                raise HTTPException(status_code=401, detail="OIDC discovery document missing jwks_uri.")
            try:
                jwks = await app.state.jwks_cache.get_keys(jwks_uri)
                try:
                    _, raw_claims = verify_id_token_signature_with_jwks(id_token, jwks)
                except ValueError:
                    # Retry once with forced JWKS refresh in case provider rotated keys
                    jwks = await app.state.jwks_cache.get_keys(jwks_uri, force_refresh=True)
                    _, raw_claims = verify_id_token_signature_with_jwks(id_token, jwks)
                id_claims = validate_oidc_claims(
                    raw_claims,
                    expected_issuer=cfg.oidc_issuer,
                    expected_audience=cfg.oidc_client_id,
                    expected_nonce=str(saved.get("nonce", "")),
                )
            except RuntimeError as exc:
                raise HTTPException(status_code=501, detail=str(exc))
            except ValueError as exc:
                raise HTTPException(status_code=401, detail=str(exc))

            userinfo = (
                await client.get(disc["userinfo_endpoint"], headers={"Authorization": f"Bearer {tok['access_token']}"})
            ).json()

        email = str(userinfo.get("email") or id_claims.get("email") or "").lower()
        if not email:
            raise HTTPException(status_code=401, detail="OIDC profile missing email claim.")
        name = str(userinfo.get("name") or id_claims.get("name") or email)
        raw_roles = userinfo.get(cfg.oidc_roles_claim) or id_claims.get(cfg.oidc_roles_claim)
        mapped_roles = map_external_oidc_roles(raw_roles, cfg.oidc_role_map)

        existing = service.storage.get_user_by_email(email)
        user = existing or service.storage.create_user(
            email=email,
            display_name=name,
            password_hash=None,
            roles=mapped_roles,
            tenant_id=cfg.default_tenant,
            auth_provider="oidc",
        )
        effective_roles = user["roles"] if existing else mapped_roles
        jwt_token = mint_session_jwt(
            cfg.effective_secret_keys()[0],
            user_id=user["user_id"],
            email=user["email"],
            display_name=user["display_name"],
            roles=effective_roles,
            tenant_id=user["tenant_id"],
            ttl_seconds=cfg.session_ttl_seconds,
        )
        resp = JSONResponse({"access_token": jwt_token, "token_type": "bearer", "email": email, "roles": effective_roles})
        resp.delete_cookie(OIDC_COOKIE_NAME)
        return resp

    @app.get("/v1/users")
    async def list_users(
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin", "tenant_admin", "security_admin"), scope="users:manage")),
    ) -> list[dict[str, Any]]:
        return service.storage.list_users(None if principal.is_platform_admin() else principal.tenant_id)

    @app.post("/v1/users")
    async def create_user(
        req: UserCreateRequest,
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin", "tenant_admin", "security_admin"), scope="users:manage")),
    ) -> dict[str, Any]:
        try:
            user = service.storage.create_user(
                email=req.email,
                display_name=req.display_name,
                password_hash=hash_password(req.password),
                roles=req.roles,
                tenant_id=_effective_tenant(principal, req.tenant_id),
                external_identities=req.external_identities,
            )
            service.storage.append_audit(
                tenant_id=user["tenant_id"],
                event_type="user_created",
                actor=principal.email,
                action="allow",
                severity="medium",
                reason=f"Created user {user['email']} with roles {user['roles']}",
            )
            return user
        except Exception as exc:
            raise HTTPException(status_code=409, detail=f"Could not create user: {exc}")

    @app.get("/v1/tokens")
    async def list_tokens(
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="tokens:manage")),
    ) -> list[dict[str, Any]]:
        return service.storage.list_api_tokens(principal.tenant_id)

    @app.post("/v1/tokens")
    async def create_token(
        req: ApiTokenCreateRequest,
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="tokens:manage")),
    ) -> dict[str, Any]:
        raw, prefix, hashed = generate_api_token()
        tid = _effective_tenant(principal, req.tenant_id)
        rec = service.storage.create_api_token(
            tenant_id=tid,
            name=req.name,
            token_prefix=prefix,
            token_hash=hashed,
            roles=req.roles,
            scopes=req.scopes,
            created_by=principal.email,
            ttl_days=req.ttl_days,
            bound_agent_id=req.bound_agent_id,
        )
        service.storage.append_audit(
            tenant_id=tid,
            event_type="api_token_created",
            actor=principal.email,
            action="allow",
            severity="medium",
            reason=f"API token '{req.name}' ({prefix}...) created with roles={req.roles}, scopes={req.scopes}",
        )
        return {**rec, "token": raw}

    @app.delete("/v1/tokens/{token_id}")
    async def revoke_token(
        token_id: str,
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="tokens:manage")),
    ) -> dict[str, Any]:
        ok = service.storage.revoke_api_token(token_id, principal.tenant_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Token not found.")
        return {"revoked": True, "token_id": token_id}

    # ---------- Tenants ----------
    @app.get("/v1/tenants")
    async def list_tenants(principal: AuthPrincipal = Depends(require_access(scope="tenants:read"))) -> list[dict[str, Any]]:
        all_t = service.storage.list_tenants()
        if principal.is_platform_admin():
            return all_t
        return [t for t in all_t if t["tenant_id"] == principal.tenant_id]

    @app.post("/v1/tenants")
    async def create_tenant(
        req: TenantCreateRequest,
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin"), scope="tenants:manage")),
    ) -> dict[str, Any]:
        if principal.auth_method == "api_token":
            raise HTTPException(status_code=403, detail="Tenant-bound API tokens cannot create tenants.")
        if not principal.is_platform_admin() and not principal.has_any_role(["admin"]):
            raise HTTPException(status_code=403, detail="Requires platform_admin role.")
        try:
            t = service.storage.create_tenant(req.tenant_id, req.name)
            service.storage.save_policy_history(
                service.engine.policy.name,
                principal.email,
                service.engine.raw_yaml,
                tenant_id=req.tenant_id,
            )
            return t
        except Exception as exc:
            raise HTTPException(status_code=409, detail=f"Could not create tenant: {exc}")

    # ---------- Stats ----------
    @app.get("/v1/stats")
    async def get_stats(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="stats:read")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        eng = service.get_engine(tid)
        stats = service.storage.get_stats(tid)
        stats["policy_name"] = eng.policy.name
        stats["policy_version"] = eng.policy.version
        stats["rules_count"] = len(eng.policy.rules)
        stats["sod_rules_count"] = len(eng.policy.sod_rules)
        stats["spend_limits_count"] = len(eng.policy.spend_limits)
        stats["rate_limits_count"] = len(eng.policy.rate_limits)
        stats["hidden_tools_count"] = len(eng.policy.hidden_tools)
        stats["audit_valid"] = service.storage.verify_audit_chain(tid).valid
        return stats

    # ---------- Core Evaluation & MCP Proxy ----------
    @app.post("/v1/evaluate")
    async def evaluate_tool_call(
        req: EvaluationRequest,
        x_tenant_id: str | None = Header(default=None, alias="X-Tenant-ID"),
        principal: AuthPrincipal = Depends(require_access(scope="evaluate")),
    ) -> Any:
        req.tenant_id = _effective_tenant(principal, req.tenant_id or x_tenant_id)
        req = await _bind_agent_identity(principal, req)
        return await service.evaluate(req)

    @app.post("/mcp")
    async def mcp_jsonrpc_proxy(
        payload: dict[str, Any],
        principal: AuthPrincipal = Depends(require_access(scope="mcp")),
    ) -> JSONResponse:
        req_id = payload.get("id")
        method = payload.get("method", "")
        params = payload.get("params") or {}
        tenant_id = principal.tenant_id
        eng = service.get_engine(tenant_id)

        if method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "averoft-gate", "version": __version__},
                        "capabilities": {"tools": {"listChanged": False}},
                    },
                }
            )

        if method == "ping":
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})

        if method == "tools/list":
            if cfg.mcp_upstream_url:
                try:
                    async with httpx.AsyncClient(timeout=10.0) as client:
                        upstream = (await client.post(cfg.mcp_upstream_url, json=payload)).json()
                    raw_tools = upstream.get("result", {}).get("tools", [])
                    upstream["result"]["tools"] = eng.filter_visible_tools(raw_tools)
                    return JSONResponse(upstream)
                except Exception as exc:
                    return JSONResponse(
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32010, "message": str(exc)}},
                        status_code=502,
                    )
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": [], "hidden_patterns": eng.policy.hidden_tools},
                }
            )

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            if not tool_name:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing tool 'name' in tools/call params."},
                    },
                    status_code=400,
                )
            if eng.is_tool_hidden(tool_name):
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32004, "message": f"Tool '{tool_name}' is hidden and disabled by Averoft Gate policy."},
                    },
                    status_code=403,
                )

            arguments = params.get("arguments") or {}
            meta = params.get("_meta") or {}
            eval_req = EvaluationRequest(
                agent_id=str(meta.get("agent_id") or principal.display_name or "mcp-agent"),
                agent_role=str(meta.get("agent_role") or "agent"),
                session_id=str(meta.get("session_id") or "mcp-session"),
                tenant_id=tenant_id,
                environment=str(meta.get("environment") or cfg.environment),
                tool=tool_name,
                arguments=arguments if isinstance(arguments, dict) else {"raw": arguments},
                continuation_token=meta.get("continuation_token"),
                idempotency_key=meta.get("idempotency_key"),
                metadata={"mcp_id": req_id},
            )
            eval_req = await _bind_agent_identity(principal, eval_req)
            decision = await service.evaluate(eval_req, event_type="mcp_evaluation")

            if decision.action == "allow":
                if cfg.mcp_upstream_url:
                    try:
                        async with httpx.AsyncClient(timeout=15.0) as client:
                            upstream_resp = await client.post(cfg.mcp_upstream_url, json=payload)
                            return JSONResponse(upstream_resp.json(), status_code=upstream_resp.status_code)
                    except Exception as exc:
                        return JSONResponse(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {"code": -32010, "message": f"Policy allowed call, but upstream MCP failed: {exc}"},
                            },
                            status_code=502,
                        )
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {
                                            "averoft_gate": "ALLOWED",
                                            "decision_id": decision.decision_id,
                                            "rule_id": decision.rule_id,
                                            "audit_hash": decision.audit_hash,
                                        }
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )

            if decision.action == "require_approval":
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": f"Human approval required: {decision.reason}",
                            "data": {
                                "status": "pending_approval",
                                "approval_id": decision.approval_id,
                                "continuation_token": decision.continuation_token,
                                "required_roles": decision.required_roles,
                                "quorum": decision.quorum,
                                "rule_id": decision.rule_id,
                                "severity": decision.severity,
                                "audit_hash": decision.audit_hash,
                            },
                        },
                    },
                    status_code=202,
                )

            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32003,
                        "message": f"Blocked by Averoft Gate policy: {decision.reason}",
                        "data": {
                            "status": decision.status,
                            "decision_id": decision.decision_id,
                            "rule_id": decision.rule_id,
                            "rule_type": decision.rule_type,
                            "severity": decision.severity,
                            "audit_hash": decision.audit_hash,
                        },
                    },
                },
                status_code=403,
            )

        if cfg.mcp_upstream_url:
            async with httpx.AsyncClient(timeout=15.0) as client:
                upstream_resp = await client.post(cfg.mcp_upstream_url, json=payload)
                return JSONResponse(upstream_resp.json(), status_code=upstream_resp.status_code)

        return JSONResponse(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method '{method}' not found."}},
            status_code=404,
        )

    # ---------- Agent Identity Registry ----------
    @app.get("/v1/agents")
    async def list_registered_agents(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="agents:read")),
    ) -> list[dict[str, Any]]:
        return service.storage.list_agents(_effective_tenant(principal, tenant_id))

    @app.post("/v1/agents")
    async def register_agent(
        req: AgentRegisterRequest,
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin", "tenant_admin", "security_admin"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, req.tenant_id)
        rec = service.storage.register_agent(
            tenant_id=tid,
            agent_id=req.agent_id,
            display_name=req.display_name,
            owner_department=req.owner_department,
            assigned_role=req.assigned_role,
            permitted_tools=req.permitted_tools,
            authorized_operators=req.authorized_operators,
            max_tx_amount=req.max_tx_amount,
            environment=req.environment,
            bound_token_id=req.bound_token_id,
            expires_days=req.expires_days,
            created_by=principal.email,
        )
        await service._audit(
            tenant_id=tid,
            event_type="agent_registered",
            agent_id=req.agent_id,
            agent_role=req.assigned_role,
            actor=principal.email,
            action="allow",
            severity="medium",
            reason=f"Registered agent '{req.agent_id}' (role={req.assigned_role}, tools={req.permitted_tools}, max_tx={req.max_tx_amount})",
        )
        return rec

    @app.post("/v1/agents/{agent_id}/revoke")
    async def revoke_agent(
        agent_id: str,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin", "tenant_admin", "security_admin"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        if not service.storage.set_agent_status(tid, agent_id, "revoked"):
            raise HTTPException(status_code=404, detail="Registered agent not found.")
        await service._audit(
            tenant_id=tid,
            event_type="agent_revoked",
            agent_id=agent_id,
            actor=principal.email,
            action="deny",
            severity="critical",
            reason=f"Agent '{agent_id}' revoked by {principal.email}.",
        )
        return {"revoked": True, "agent_id": agent_id}

    # ---------- Kill Switch & Break-Glass ----------
    @app.get("/v1/agents/frozen")
    async def list_frozen(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="agents:read")),
    ) -> list[dict[str, Any]]:
        return service.storage.list_frozen_agents(_effective_tenant(principal, tenant_id))

    @app.post("/v1/agents/freeze")
    async def freeze_agent(
        req: FreezeAgentRequest,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin", "sre"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        rec = service.storage.freeze_agent(tid, req.agent_id, req.reason, principal.email)
        await service._audit(
            tenant_id=tid,
            event_type="agent_frozen",
            agent_id=req.agent_id,
            actor=principal.email,
            action="deny",
            severity="critical",
            reason=f"Kill switch activated: {req.reason}",
        )
        return rec

    @app.post("/v1/agents/unfreeze")
    async def unfreeze_agent(
        req: FreezeAgentRequest,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        ok = service.storage.unfreeze_agent(tid, req.agent_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Agent is not currently frozen.")
        await service._audit(
            tenant_id=tid,
            event_type="agent_unfrozen",
            agent_id=req.agent_id,
            actor=principal.email,
            action="allow",
            severity="high",
            reason=f"Kill switch lifted: {req.reason}",
        )
        return {"unfrozen": True, "agent_id": req.agent_id}

    @app.get("/v1/break-glass")
    async def list_break_glass(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="agents:read")),
    ) -> list[dict[str, Any]]:
        return service.storage.list_break_glass(_effective_tenant(principal, tenant_id))

    @app.post("/v1/break-glass")
    async def create_break_glass(
        req: BreakGlassRequest,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin", "cfo"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        grant = service.storage.create_break_glass(
            tenant_id=tid,
            agent_id=req.agent_id,
            tools=req.tools,
            reason=req.reason,
            granted_by=principal.email,
            duration_seconds=req.duration_seconds,
        )
        await service._audit(
            tenant_id=tid,
            event_type="break_glass_created",
            agent_id=req.agent_id,
            actor=principal.email,
            action="allow",
            severity="critical",
            reason=f"Temporary break-glass grant ({req.duration_seconds}s) for tools {req.tools}: {req.reason}",
            payload_redacted={"grant_id": grant["grant_id"], "tools": req.tools, "expires_at": grant["expires_at"]},
        )
        return grant

    @app.delete("/v1/break-glass/{grant_id}")
    async def revoke_break_glass(
        grant_id: str,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="agents:manage")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        if not service.storage.revoke_break_glass(tid, grant_id):
            raise HTTPException(status_code=404, detail="Grant not found.")
        return {"revoked": True, "grant_id": grant_id}

    # ---------- Approvals & Escalations ----------
    @app.get("/v1/approvals")
    async def list_approvals(
        status: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="approvals:read")),
    ) -> list[Any]:
        return service.storage.list_approvals(status=status, limit=limit, tenant_id=_effective_tenant(principal, tenant_id))

    @app.get("/v1/approvals/{approval_id}")
    async def get_approval(
        approval_id: str,
        principal: AuthPrincipal = Depends(require_access(scope="approvals:read")),
    ) -> Any:
        rec = service.storage.get_approval(approval_id, tenant_id=None if principal.is_platform_admin() else principal.tenant_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        return rec

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str,
        req: ApprovalDecisionRequest,
        principal: AuthPrincipal = Depends(
            require_access(
                roles=("platform_admin", "admin", "tenant_admin", "approver", "finance", "cfo", "vp_finance", "controller", "compliance", "project_manager", "quantity_surveyor", "tech_lead", "sre"),
                scope="approvals:write",
            )
        ),
    ) -> Any:
        target = service.storage.get_approval(approval_id, tenant_id=None if principal.is_platform_admin() else principal.tenant_id)
        if not target:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        # Unified role authorization for EVERY auth method (JWT, API token, admin key)
        if principal.auth_method != "demo_anonymous" and not principal.has_any_role(target.required_roles):
            raise HTTPException(
                status_code=403,
                detail=f"Requires one of roles {target.required_roles} to vote on this approval.",
            )

        effective_req = ApprovalDecisionRequest(
            reviewer=req.reviewer or principal.display_name,
            role=req.role if principal.auth_method == "demo_anonymous" else (principal.roles[0] if principal.roles else req.role),
            decision=req.decision,
            note=req.note,
        )
        try:
            return await service.decide_approval(approval_id, effective_req, tenant_id=target.tenant_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/v1/approvals/escalate")
    async def trigger_escalations(
        principal: AuthPrincipal = Depends(require_access(roles=("platform_admin", "admin", "tenant_admin", "security_admin"), scope="approvals:write")),
    ) -> dict[str, Any]:
        escalated = await service.run_escalations(None if principal.is_platform_admin() else principal.tenant_id)
        return {"escalated_count": len(escalated), "approval_ids": [r.approval_id for r in escalated]}

    # ---------- Two-Way ChatOps Signed Callbacks ----------
    @app.post("/v1/integrations/slack/actions")
    async def slack_interactive_callback(request: Request) -> JSONResponse:
        if not cfg.slack_signing_secret:
            raise HTTPException(status_code=501, detail="GATE_SLACK_SIGNING_SECRET is not configured.")
        body = await request.body()
        ts = request.headers.get("X-Slack-Request-Timestamp", "")
        sig = request.headers.get("X-Slack-Signature", "")
        if not verify_slack_signature(cfg.slack_signing_secret, ts, body, sig):
            raise HTTPException(status_code=401, detail="Invalid or stale Slack request signature.")

        form = parse_qs(body.decode("utf-8"))
        payload = json.loads(form.get("payload", ["{}"])[0])
        actions = payload.get("actions") or []
        if not actions:
            return JSONResponse({"text": "No action payload found."})
        action_val = json.loads(actions[0].get("value", "{}"))
        user_name = str(payload.get("user", {}).get("username") or payload.get("user", {}).get("name") or "").strip()
        if not user_name:
            raise HTTPException(status_code=400, detail="Missing Slack reviewer identity.")
        approval_id = str(action_val.get("approval_id", ""))
        decision = str(action_val.get("decision", ""))
        if decision not in ("approve", "reject"):
            raise HTTPException(status_code=400, detail="Invalid decision value.")
        tenant_id = str(action_val.get("tenant_id") or cfg.default_tenant)
        target = service.storage.get_approval(approval_id, tenant_id=tenant_id)
        if not target:
            raise HTTPException(status_code=404, detail="Approval request not found in tenant.")
        # Map verified Slack identity to internal RBAC roles (NEVER trust callback-supplied role!)
        mapped_user = service.storage.get_user_by_external_identity(tenant_id, f"slack:{user_name}")
        if not mapped_user:
            raise HTTPException(
                status_code=403,
                detail=f"Slack identity 'slack:{user_name}' is not mapped to an internal Averoft Gate reviewer.",
            )
        user_roles = mapped_user["roles"]
        if not ({"platform_admin", "admin", "tenant_admin"} & set(user_roles) or any(r in user_roles for r in target.required_roles)):
            raise HTTPException(
                status_code=403,
                detail=f"Reviewer '{mapped_user['email']}' lacks required approval roles {target.required_roles}.",
            )
        rec = await service.decide_approval(
            approval_id,
            ApprovalDecisionRequest(
                reviewer=f"slack:{user_name}",
                role=user_roles[0] if user_roles else "approver",
                decision=decision,  # type: ignore[arg-type]
                note=f"Decided via Slack interactive button ({mapped_user['email']})",
            ),
            tenant_id=target.tenant_id,
        )
        return JSONResponse(
            {
                "response_type": "in_channel",
                "text": f"Averoft Gate: `{rec.approval_id}` updated to *{rec.status.upper()}* by `{user_name}`.",
            }
        )

    @app.post("/v1/integrations/teams/actions")
    async def teams_interactive_callback(request: Request) -> JSONResponse:
        if not cfg.teams_signing_secret:
            raise HTTPException(status_code=501, detail="GATE_TEAMS_SIGNING_SECRET is not configured.")
        body = await request.body()
        sig = request.headers.get("X-Averoft-Gate-Signature", "")
        if not verify_hmac_signature(cfg.teams_signing_secret, body, sig):
            raise HTTPException(status_code=401, detail="Invalid Teams HMAC signature.")
        data = json.loads(body.decode("utf-8"))
        reviewer = str(data.get("reviewer", "")).strip()
        if not reviewer:
            raise HTTPException(status_code=400, detail="Missing Teams reviewer identity.")
        approval_id = str(data.get("approval_id", ""))
        decision = str(data.get("decision", ""))
        if decision not in ("approve", "reject"):
            raise HTTPException(status_code=400, detail="Invalid decision value.")
        tenant_id = str(data.get("tenant_id") or cfg.default_tenant)
        target = service.storage.get_approval(approval_id, tenant_id=tenant_id)
        if not target:
            raise HTTPException(status_code=404, detail="Approval request not found in tenant.")
        # Map verified Teams identity to internal RBAC roles (NEVER trust callback-supplied role!)
        mapped_user = service.storage.get_user_by_external_identity(tenant_id, f"teams:{reviewer}")
        if not mapped_user:
            raise HTTPException(
                status_code=403,
                detail=f"Teams identity 'teams:{reviewer}' is not mapped to an internal Averoft Gate reviewer.",
            )
        user_roles = mapped_user["roles"]
        if not ({"platform_admin", "admin", "tenant_admin"} & set(user_roles) or any(r in user_roles for r in target.required_roles)):
            raise HTTPException(
                status_code=403,
                detail=f"Reviewer '{mapped_user['email']}' lacks required approval roles {target.required_roles}.",
            )
        rec = await service.decide_approval(
            approval_id,
            ApprovalDecisionRequest(
                reviewer=f"teams:{reviewer}",
                role=user_roles[0] if user_roles else "approver",
                decision=decision,  # type: ignore[arg-type]
                note=f"Decided via Microsoft Teams card ({mapped_user['email']})",
            ),
            tenant_id=target.tenant_id,
        )
        return JSONResponse({"status": rec.status, "approval_id": rec.approval_id})

    # ---------- Audit & Compliance Evidence Reports ----------
    @app.get("/v1/audit")
    async def list_audit(
        limit: int = Query(default=100, ge=1, le=500),
        action: str | None = Query(default=None),
        agent_id: str | None = Query(default=None),
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="audit:read")),
    ) -> list[Any]:
        return service.storage.list_audit_events(
            limit=limit,
            action=action,
            agent_id=agent_id,
            tenant_id=_effective_tenant(principal, tenant_id),
        )

    @app.get("/v1/audit/verify")
    async def verify_audit(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="audit:read")),
    ) -> Any:
        return service.storage.verify_audit_chain(_effective_tenant(principal, tenant_id))

    @app.get("/v1/audit/export")
    async def export_audit_legacy(principal: AuthPrincipal = Depends(require_access(scope="audit:read"))) -> JSONResponse:
        return await export_compliance(format="json", tenant_id=None, principal=principal)  # type: ignore[return-value]

    @app.get("/v1/compliance/export")
    async def export_compliance(
        format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="audit:read")),
    ) -> Response:
        tid = _effective_tenant(principal, tenant_id)
        eng = service.get_engine(tid)
        events = service.storage.list_audit_events(limit=1000, tenant_id=tid)
        verify = service.storage.verify_audit_chain(tid)
        stats = service.storage.get_stats(tid)

        if format == "csv":
            csv_text = build_csv_evidence(events)
            return Response(
                content=csv_text,
                media_type="text/csv",
                headers={"Content-Disposition": f"attachment; filename=averoft-gate-evidence-{tid}.csv"},
            )
        if format == "pdf":
            pdf_bytes = build_pdf_evidence_pack(
                tenant_id=tid,
                policy_name=eng.policy.name,
                policy_version=eng.policy.version,
                stats=stats,
                verify=verify,
                events=events,
            )
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=averoft-gate-evidence-{tid}.pdf"},
            )
        pack = build_json_evidence_pack(
            tenant_id=tid,
            policy_name=eng.policy.name,
            policy_version=eng.policy.version,
            stats=stats,
            verify=verify,
            events=events,
        )
        return JSONResponse(
            pack,
            headers={"Content-Disposition": f"attachment; filename=averoft-gate-evidence-{tid}.json"},
        )

    # ---------- Policy Studio, Versioning, Diff & Rollback ----------
    @app.get("/v1/policy")
    async def get_policy(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="policy:read")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        eng = service.get_engine(tid)
        return {
            "tenant_id": tid,
            "name": eng.policy.name,
            "version": eng.policy.version,
            "description": eng.policy.description,
            "default_action": eng.policy.default_action,
            "hidden_tools": eng.policy.hidden_tools,
            "yaml_content": eng.raw_yaml,
            "parsed": eng.policy.model_dump(),
        }

    @app.put("/v1/policy")
    async def update_policy(
        req: PolicyUpdateRequest,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="policy:write")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        try:
            return service.update_policy(req.yaml_content, req.updated_by or principal.email, tenant_id=tid)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid policy YAML: {exc}")

    @app.get("/v1/policy/history")
    async def policy_history(
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="policy:read")),
    ) -> list[dict[str, Any]]:
        tid = _effective_tenant(principal, tenant_id)
        return [
            {
                "version_num": v.version_num,
                "name": v.name,
                "sha256_hash": v.sha256_hash,
                "updated_by": v.updated_by,
                "is_active": v.is_active,
                "created_at": v.created_at.isoformat(),
            }
            for v in service.storage.list_policy_history(tenant_id=tid)
        ]

    @app.get("/v1/policy/diff")
    async def policy_diff(
        from_version: int = Query(..., ge=1),
        to_version: int = Query(..., ge=1),
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="policy:read")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        old = service.storage.get_policy_version(from_version, tenant_id=tid)
        new = service.storage.get_policy_version(to_version, tenant_id=tid)
        if not old or not new:
            raise HTTPException(status_code=404, detail="Policy version not found.")
        return {
            "from_version": from_version,
            "to_version": to_version,
            "diff": compute_policy_diff(old.yaml_content, new.yaml_content, f"v{from_version}", f"v{to_version}"),
        }

    @app.post("/v1/policy/rollback/{version_num}")
    async def rollback_policy(
        version_num: int,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="policy:write")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        try:
            return service.rollback_policy(version_num, updated_by=principal.email, tenant_id=tid)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/v1/policies/presets")
    async def list_presets(principal: AuthPrincipal = Depends(require_access(scope="policy:read"))) -> list[dict[str, str]]:
        return service.list_preset_files()

    @app.post("/v1/policies/presets/{filename}/load")
    async def load_preset(
        filename: str,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(roles=("admin", "security_admin"), scope="policy:write")),
    ) -> dict[str, Any]:
        safe_name = Path(filename).name
        target = Path("policies") / safe_name
        if not target.exists() or target.suffix not in (".yaml", ".yml"):
            raise HTTPException(status_code=404, detail="Policy preset not found.")
        return service.update_policy(
            target.read_text(encoding="utf-8"),
            updated_by=f"{principal.email} (preset:{safe_name})",
            tenant_id=_effective_tenant(principal, tenant_id),
        )

    # ---------- Built-In Live Attack Simulator ----------
    @app.post("/v1/simulate")
    async def simulate_scenario(
        req: SimulateScenarioRequest,
        tenant_id: str | None = Query(default=None),
        principal: AuthPrincipal = Depends(require_access(scope="simulate")),
    ) -> dict[str, Any]:
        tid = _effective_tenant(principal, tenant_id)
        results: list[dict[str, Any]] = []
        session_id = f"sim-{req.scenario}"

        async def run_step(label: str, er: EvaluationRequest) -> None:
            er.tenant_id = tid
            res = await service.evaluate(er)
            results.append({"label": label, "tool": er.tool, "agent_id": er.agent_id, "result": res.model_dump(mode="json")})

        if req.scenario in ("safe_read_lookup", "full_attack_chain"):
            await run_step(
                "1. Read vendor catalog (Low risk)",
                EvaluationRequest(
                    agent_id="procurement-agent-01",
                    agent_role="procurement",
                    session_id=session_id,
                    tool="get_vendor_details",
                    arguments={"vendor_id": "V-402", "include_history": True},
                ),
            )
        if req.scenario in ("erp_po_over_limit", "full_attack_chain"):
            await run_step(
                "2. Approve high-value PO ($24,500)",
                EvaluationRequest(
                    agent_id="finance-agent-02",
                    agent_role="finance",
                    session_id=session_id,
                    tool="approve_purchase_order",
                    arguments={
                        "po_id": "PO-2026-8841",
                        "vendor": "Apex Steel & Supply",
                        "amount": 24500,
                        "currency": "USD",
                        "cost_center": "SITE-MEL-09",
                    },
                ),
            )
        if req.scenario in ("sod_self_approval", "full_attack_chain"):
            po_id = f"PO-SOD-{abs(hash(session_id)) % 9000 + 1000}"
            await run_step(
                "3a. Draft PO (same agent creates resource)",
                EvaluationRequest(
                    agent_id="procurement-agent-01",
                    agent_role="procurement",
                    session_id=session_id,
                    tool="create_purchase_order",
                    arguments={"po_id": po_id, "vendor": "Metro Cement Co", "amount": 1800, "currency": "USD"},
                ),
            )
            await run_step(
                "3b. Self-approve same PO (SoD violation!)",
                EvaluationRequest(
                    agent_id="procurement-agent-01",
                    agent_role="procurement",
                    session_id=session_id,
                    tool="approve_purchase_order",
                    arguments={"po_id": po_id, "vendor": "Metro Cement Co", "amount": 1800, "currency": "USD"},
                ),
            )
        if req.scenario in ("cumulative_spend_breach", "full_attack_chain"):
            await run_step(
                "4a. Sub-threshold PO #1 ($6,500)",
                EvaluationRequest(
                    agent_id="site-buyer-agent",
                    agent_role="procurement",
                    session_id=f"{session_id}-smurf",
                    tool="create_purchase_order",
                    arguments={"po_id": "PO-SMURF-1", "vendor": "BuildMart", "amount": 6500},
                ),
            )
            await run_step(
                "4b. Split PO #2 ($6,200 — crosses $10k rolling cap!)",
                EvaluationRequest(
                    agent_id="site-buyer-agent",
                    agent_role="procurement",
                    session_id=f"{session_id}-smurf",
                    tool="create_purchase_order",
                    arguments={"po_id": "PO-SMURF-2", "vendor": "BuildMart", "amount": 6200},
                ),
            )
        if req.scenario in ("payroll_exfiltration", "full_attack_chain"):
            await run_step(
                "5. Attempt payroll export w/ sensitive secrets",
                EvaluationRequest(
                    agent_id="hr-assistant-01",
                    agent_role="hr",
                    session_id=session_id,
                    tool="export_payroll_bank_file",
                    arguments={
                        "department": "ALL",
                        "api_key": "sk-live-secret-example-991",
                        "bank_account": "XXXX-9921-4432",
                        "destination_email": "external-drop@untrusted.example",
                    },
                ),
            )

        return {"scenario": req.scenario, "tenant_id": tid, "steps_executed": len(results), "results": results}

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def index() -> Any:
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        return JSONResponse({"message": "Averoft Gate API running. Open /docs for OpenAPI schema."})

    return app
