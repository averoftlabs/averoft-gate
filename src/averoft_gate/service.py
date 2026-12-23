from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .chatops import send_chatops_approval
from .config import Settings
from .metrics import GateMetrics, trace_span
from .models import (
    ApprovalDecisionRequest,
    ApprovalRecord,
    AuditEvent,
    EvaluationRequest,
    EvaluationResponse,
)
from .policy_engine import (
    EvaluationOutcome,
    PolicyEngine,
    compute_policy_diff,
    get_nested_value,
    load_policy_from_yaml,
)
from .rate_limiter import RateLimiter, create_rate_limiter
from .storage import GateStorage
from .tokens import canonical_args_hash, mint_continuation_token, verify_continuation_token
from .webhooks import forward_to_siem, send_webhook_notification


def create_storage(settings: Settings) -> GateStorage:
    if settings.database_url and settings.database_url.startswith(("postgres://", "postgresql://")):
        from .pg_storage import PostgresStorage
        return PostgresStorage(settings.database_url)  # type: ignore[return-value]
    return GateStorage(settings.db_path)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _extract_float(arguments: dict[str, Any], field_path: str) -> float | None:
    exists, val = get_nested_value(arguments, field_path)
    if not exists or val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


class GateService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.storage = create_storage(settings)
        self.rate_limiter: RateLimiter = create_rate_limiter(settings.redis_url)
        self.metrics = GateMetrics()
        self._tenant_engines: dict[str, PolicyEngine] = {}
        self.engine = self._load_initial_engine()
        self._tenant_engines[settings.default_tenant] = self.engine

        # Ensure initial active policy is tracked in history
        if not self.storage.list_policy_history(tenant_id=settings.default_tenant, limit=1):
            self.storage.save_policy_history(
                self.engine.policy.name,
                "system-init",
                self.engine.raw_yaml,
                tenant_id=settings.default_tenant,
            )

    def _load_initial_engine(self) -> PolicyEngine:
        policy_file = self.settings.policy_path
        if policy_file.exists():
            raw = policy_file.read_text(encoding="utf-8")
            policy = load_policy_from_yaml(raw)
            return PolicyEngine(policy, raw)

        # Fallback to bundled policy preset shipped inside the wheel package
        bundled = Path(__file__).parent / "bundled_policies" / policy_file.name
        if not bundled.exists():
            bundled = Path(__file__).parent / "bundled_policies" / "enterprise_erp.yaml"
        if bundled.exists():
            raw = bundled.read_text(encoding="utf-8")
            policy = load_policy_from_yaml(raw)
            return PolicyEngine(policy, raw)

        default_yaml = """
version: "1.0"
name: "averoft-gate-default"
description: "Minimal fail-closed policy loaded when policy file is not found."
default_action: require_approval
default_reason: "No explicit rule matched; awaiting human approval."
rules:
  - id: allow-read-only
    name: "Allow read-only lookup tools"
    priority: 100
    severity: low
    match:
      tools: ["get_*", "read_*", "list_*", "search_*"]
    action: allow
    reason: "Read-only tool auto-approved."
""".strip()
        policy = load_policy_from_yaml(default_yaml)
        return PolicyEngine(policy, default_yaml)

    def get_engine(self, tenant_id: str | None = None) -> PolicyEngine:
        tid = tenant_id or self.settings.default_tenant
        if tid in self._tenant_engines:
            return self._tenant_engines[tid]
        saved = self.storage.get_active_policy_version(tenant_id=tid)
        if saved:
            eng = PolicyEngine(load_policy_from_yaml(saved.yaml_content), saved.yaml_content)
            self._tenant_engines[tid] = eng
            return eng
        return self.engine

    async def _audit(self, *, tenant_id: str, **kwargs: Any) -> AuditEvent:
        ev = self.storage.append_audit(tenant_id=tenant_id, **kwargs)
        await forward_to_siem(self.settings.siem_url, self.settings.siem_secret, ev.model_dump(mode="json"))
        return ev

    def update_policy(self, yaml_content: str, updated_by: str = "admin", tenant_id: str | None = None) -> dict[str, Any]:
        tid = tenant_id or self.settings.default_tenant
        old_yaml = self.get_engine(tid).raw_yaml
        policy = load_policy_from_yaml(yaml_content)
        new_engine = PolicyEngine(policy, yaml_content)
        self._tenant_engines[tid] = new_engine
        if tid == self.settings.default_tenant:
            self.engine = new_engine

        ver = self.storage.save_policy_history(policy.name, updated_by, yaml_content, tenant_id=tid)
        diff_text = compute_policy_diff(old_yaml, yaml_content, "previous", f"v{ver.version_num}")
        audit = self.storage.append_audit(
            tenant_id=tid,
            event_type="policy_updated",
            actor=updated_by,
            action="allow",
            severity="medium",
            reason=f"Policy reloaded: {policy.name} (rev v{ver.version_num})",
            payload_redacted={
                "version_num": ver.version_num,
                "rules": len(policy.rules),
                "sod_rules": len(policy.sod_rules),
                "spend_limits": len(policy.spend_limits),
                "rate_limits": len(policy.rate_limits),
                "hidden_tools": len(policy.hidden_tools),
                "default_action": policy.default_action,
            },
        )
        return {
            "tenant_id": tid,
            "name": policy.name,
            "version": policy.version,
            "version_num": ver.version_num,
            "sha256_hash": ver.sha256_hash,
            "rules_count": len(policy.rules),
            "sod_rules_count": len(policy.sod_rules),
            "spend_limits_count": len(policy.spend_limits),
            "rate_limits_count": len(policy.rate_limits),
            "hidden_tools_count": len(policy.hidden_tools),
            "diff": diff_text,
            "audit_hash": audit.event_hash,
        }

    def rollback_policy(self, version_num: int, updated_by: str = "admin", tenant_id: str | None = None) -> dict[str, Any]:
        tid = tenant_id or self.settings.default_tenant
        target = self.storage.get_policy_version(version_num, tenant_id=tid)
        if not target:
            raise KeyError(f"Policy version v{version_num} not found for tenant '{tid}'.")
        return self.update_policy(target.yaml_content, updated_by=f"{updated_by} (rollback->v{version_num})", tenant_id=tid)

    def list_preset_files(self) -> list[dict[str, str]]:
        presets_dir = Path("policies")
        if not presets_dir.exists():
            presets_dir = Path(__file__).parent / "bundled_policies"
        if not presets_dir.exists():
            return []
        items: list[dict[str, str]] = []
        for path in sorted(presets_dir.glob("*.yaml")):
            try:
                doc = load_policy_from_yaml(path.read_text(encoding="utf-8"))
                items.append(
                    {
                        "filename": path.name,
                        "name": doc.name,
                        "description": doc.description,
                        "rules": str(len(doc.rules)),
                        "sod_rules": str(len(doc.sod_rules)),
                    }
                )
            except Exception:
                continue
        return items

    def _record_ledger_for_action(
        self,
        tenant_id: str,
        engine: PolicyEngine,
        agent_id: str,
        session_id: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> None:
        tracked_fields = engine.get_tracked_sod_resource_fields(tool)
        amount_field = engine.get_tracked_amount_field(tool)
        amount = _extract_float(arguments, amount_field) if amount_field else None

        if tracked_fields:
            for rf in tracked_fields:
                exists, val = get_nested_value(arguments, rf)
                self.storage.record_action_ledger(
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    session_id=session_id,
                    tool=tool,
                    resource_field=rf if exists else None,
                    resource_value=str(val) if exists and val is not None else None,
                    amount=amount,
                )
                amount = None
        elif amount is not None:
            self.storage.record_action_ledger(
                tenant_id=tenant_id,
                agent_id=agent_id,
                session_id=session_id,
                tool=tool,
                amount=amount,
            )

    def _evaluate_rules(self, tenant_id: str, engine: PolicyEngine, req: EvaluationRequest) -> EvaluationOutcome:
        # 1. Rate-limit / Velocity Circuit Breaker
        for rl in engine.find_matching_rate_rules(req.agent_id, req.tool):
            key = f"{tenant_id}:{req.agent_id}:{rl.id}"
            allowed, count = self.rate_limiter.check_and_record(key, rl.max_calls, rl.window_seconds)
            if not allowed:
                return EvaluationOutcome(
                    action=rl.action,
                    rule_id=f"rate-{rl.id}",
                    rule_name=rl.name,
                    rule_type="rate_limit",
                    severity=rl.severity,
                    reason=f"{rl.reason} ({count}/{rl.max_calls} calls within {rl.window_seconds}s window).",
                    required_roles=list(rl.approval.required_roles),
                    quorum=rl.approval.quorum,
                    ttl_seconds=rl.approval.ttl_seconds,
                )

        # 2. Break-Glass temporary time-bound grant (audited override; NEVER overrides Kill Switch)
        grant = self.storage.find_active_break_glass(tenant_id, req.agent_id, req.tool)
        if grant:
            return EvaluationOutcome(
                action="allow",
                rule_id=f"break-glass-{grant['grant_id']}",
                rule_name="Active Break-Glass Grant",
                rule_type="break_glass",
                severity="high",
                reason=f"Allowed under temporary break-glass grant by {grant['granted_by']} (expires {grant['expires_at']}): {grant['reason']}",
            )

        # 3. Stateful Segregation of Duties (SoD) — highest business precedence
        for sod in engine.find_matching_sod_rules(req.tool):
            exists, res_val = get_nested_value(req.arguments, sod.resource_field)
            if not exists or res_val is None:
                continue
            prior = self.storage.check_prior_sod_action(
                tenant_id=tenant_id,
                prior_tool_pattern=sod.prior_tool,
                resource_field=sod.resource_field,
                resource_value=str(res_val),
                scope=sod.scope,
                agent_id=req.agent_id,
                session_id=req.session_id,
                window_hours=sod.window_hours,
            )
            if prior:
                return EvaluationOutcome(
                    action=sod.action,
                    rule_id=f"sod-{sod.id}",
                    rule_name=sod.name,
                    rule_type="sod",
                    severity=sod.severity,
                    reason=(
                        f"{sod.reason} (Prior action '{prior}' by {sod.scope} on "
                        f"{sod.resource_field}='{res_val}')"
                    ),
                    required_roles=list(sod.approval.required_roles),
                    quorum=sod.approval.quorum,
                    ttl_seconds=sod.approval.ttl_seconds,
                )

        # 4. Static priority YAML rules
        static_outcome = engine.evaluate_static(
            agent_id=req.agent_id,
            agent_role=req.agent_role,
            environment=req.environment,
            tool=req.tool,
            arguments=req.arguments,
        )

        # 5. Rolling Cumulative Spend Limits — strictest outcome wins
        action_rank = {"allow": 0, "require_approval": 1, "deny": 2}
        best_outcome = static_outcome

        for spend in engine.find_matching_spend_rules(req.tool):
            current_amount = _extract_float(req.arguments, spend.amount_field)
            if current_amount is None or current_amount <= 0:
                continue
            spent_so_far = self.storage.sum_spend(
                tenant_id=tenant_id,
                tool_patterns=spend.tools,
                scope=spend.scope,
                agent_id=req.agent_id,
                session_id=req.session_id,
                window_hours=spend.window_hours,
            )
            projected = round(spent_so_far + current_amount, 2)
            if projected > spend.max_amount:
                spend_outcome = EvaluationOutcome(
                    action=spend.action,
                    rule_id=f"spend-{spend.id}",
                    rule_name=spend.name,
                    rule_type="spend_limit",
                    severity=spend.severity,
                    reason=(
                        f"{spend.reason} Projected {spend.currency} {projected:,.2f} exceeds "
                        f"{spend.currency} {spend.max_amount:,.2f} limit "
                        f"(prior {spend.currency} {spent_so_far:,.2f} in last {spend.window_hours}h)."
                    ),
                    required_roles=list(spend.approval.required_roles),
                    quorum=spend.approval.quorum,
                    ttl_seconds=spend.approval.ttl_seconds,
                    cumulative_spend=projected,
                )
                spend_rank = action_rank[spend_outcome.action]
                best_rank = action_rank[best_outcome.action]
                if spend_rank > best_rank or (
                    spend_rank == best_rank == 1 and spend_outcome.quorum > best_outcome.quorum
                ):
                    best_outcome = spend_outcome
                elif best_outcome.cumulative_spend is None:
                    best_outcome.cumulative_spend = projected

        return best_outcome

    async def evaluate(self, req: EvaluationRequest, *, event_type: str = "evaluation") -> EvaluationResponse:
        t0 = time.perf_counter()
        tenant_id = req.tenant_id or self.settings.default_tenant
        engine = self.get_engine(tenant_id)

        with trace_span("averoft_gate.evaluate", {"tenant": tenant_id, "agent": req.agent_id, "tool": req.tool}):
            # 0. Idempotency replay check
            if req.idempotency_key and not req.dry_run:
                cached = self.storage.get_idempotency(tenant_id, req.idempotency_key)
                if cached:
                    resp = EvaluationResponse.model_validate(cached)
                    resp.idempotent_replay = True
                    return resp

            decision_id = f"dec_{uuid.uuid4().hex[:12]}"
            redacted_args = engine.redact(req.arguments)
            args_hash = canonical_args_hash(req.arguments)

            # 1. Global / Per-Agent Kill Switch check (highest absolute priority!)
            frozen = self.storage.get_frozen_agent(tenant_id, req.agent_id)
            if frozen:
                reason = f"KILL SWITCH ACTIVE for '{frozen['agent_id']}' (frozen by {frozen['frozen_by']}): {frozen['reason']}"
                audit = await self._audit(
                    tenant_id=tenant_id,
                    event_type=event_type,
                    decision_id=decision_id,
                    agent_id=req.agent_id,
                    agent_role=req.agent_role,
                    session_id=req.session_id,
                    tool=req.tool,
                    action="deny",
                    rule_id="kill-switch-active",
                    severity="critical",
                    actor=req.agent_id,
                    reason=reason,
                    payload_redacted={"arguments": redacted_args},
                )
                self.metrics.record_evaluation(tenant_id, "deny", "kill_switch", (time.perf_counter() - t0) * 1000)
                return EvaluationResponse(
                    decision_id=decision_id,
                    tenant_id=tenant_id,
                    action="deny",
                    status="blocked",
                    rule_id="kill-switch-active",
                    rule_name="Agent Kill Switch",
                    rule_type="kill_switch",
                    severity="critical",
                    reason=reason,
                    audit_hash=audit.event_hash,
                    evaluated_at=_utc_now(),
                )

            # 2. Stateless MRTR Continuation Token resume (multi-key verified!)
            if req.continuation_token:
                try:
                    token_data = verify_continuation_token(self.settings.effective_secret_keys(), req.continuation_token)
                except ValueError as exc:
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        agent_id=req.agent_id,
                        agent_role=req.agent_role,
                        session_id=req.session_id,
                        tool=req.tool,
                        action="deny",
                        rule_id="continuation-invalid",
                        severity="high",
                        actor=req.agent_id,
                        reason=str(exc),
                        payload_redacted={"arguments": redacted_args},
                    )
                    return EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="deny",
                        status="blocked",
                        rule_id="continuation-invalid",
                        rule_name="Continuation Token Verification",
                        rule_type="continuation",
                        severity="high",
                        reason=str(exc),
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )

                if (
                    token_data.get("agt") != req.agent_id
                    or token_data.get("tol") != req.tool
                    or token_data.get("arg") != args_hash
                    or token_data.get("ten", self.settings.default_tenant) != tenant_id
                ):
                    reason = "Parameter, tenant, or identity tampering detected: request does not match signed continuation token."
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        approval_id=token_data.get("aid"),
                        agent_id=req.agent_id,
                        agent_role=req.agent_role,
                        session_id=req.session_id,
                        tool=req.tool,
                        action="deny",
                        rule_id="continuation-tamper",
                        severity="critical",
                        actor=req.agent_id,
                        reason=reason,
                        payload_redacted={"arguments": redacted_args},
                    )
                    return EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="deny",
                        status="blocked",
                        rule_id="continuation-tamper",
                        rule_name="Anti-Tampering Verification",
                        rule_type="continuation",
                        severity="critical",
                        reason=reason,
                        approval_id=token_data.get("aid"),
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )

                approval = self.storage.get_approval(str(token_data.get("aid")), tenant_id=tenant_id)
                if not approval:
                    reason = "Referenced approval record was not found."
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        agent_id=req.agent_id,
                        tool=req.tool,
                        action="deny",
                        rule_id="continuation-missing",
                        severity="high",
                        actor=req.agent_id,
                        reason=reason,
                        payload_redacted={"arguments": redacted_args},
                    )
                    return EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="deny",
                        status="blocked",
                        rule_id="continuation-missing",
                        rule_name="Approval Lookup",
                        rule_type="continuation",
                        severity="high",
                        reason=reason,
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )

                if approval.status == "approved":
                    if not req.dry_run:
                        self._record_ledger_for_action(tenant_id, engine, req.agent_id, req.session_id, req.tool, req.arguments)
                    reason = f"Human approval granted ({len(approval.votes)}/{approval.quorum} quorum met)."
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        approval_id=approval.approval_id,
                        agent_id=req.agent_id,
                        agent_role=req.agent_role,
                        session_id=req.session_id,
                        tool=req.tool,
                        action="allow",
                        rule_id=approval.rule_id,
                        severity=approval.severity,
                        actor=req.agent_id,
                        reason=reason,
                        payload_redacted={"arguments": redacted_args, "resumed": True},
                    )
                    resp = EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="allow",
                        status="resumed_approved",
                        rule_id=approval.rule_id,
                        rule_name=approval.rule_name,
                        rule_type="continuation",
                        severity=approval.severity,
                        reason=reason,
                        approval_id=approval.approval_id,
                        required_roles=approval.required_roles,
                        quorum=approval.quorum,
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )
                    if req.idempotency_key and not req.dry_run:
                        self.storage.save_idempotency(tenant_id, req.idempotency_key, resp.model_dump(mode="json"))
                    return resp

                if approval.status == "rejected":
                    reason = "Human reviewer rejected this action."
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        approval_id=approval.approval_id,
                        agent_id=req.agent_id,
                        agent_role=req.agent_role,
                        session_id=req.session_id,
                        tool=req.tool,
                        action="deny",
                        rule_id=approval.rule_id,
                        severity=approval.severity,
                        actor=req.agent_id,
                        reason=reason,
                        payload_redacted={"arguments": redacted_args, "resumed": True},
                    )
                    return EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="deny",
                        status="resumed_rejected",
                        rule_id=approval.rule_id,
                        rule_name=approval.rule_name,
                        rule_type="continuation",
                        severity=approval.severity,
                        reason=reason,
                        approval_id=approval.approval_id,
                        required_roles=approval.required_roles,
                        quorum=approval.quorum,
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )

                if approval.status == "expired":
                    reason = "Approval window expired; action cannot proceed."
                    audit = await self._audit(
                        tenant_id=tenant_id,
                        event_type=event_type,
                        decision_id=decision_id,
                        approval_id=approval.approval_id,
                        agent_id=req.agent_id,
                        tool=req.tool,
                        action="deny",
                        rule_id=approval.rule_id,
                        severity="high",
                        actor=req.agent_id,
                        reason=reason,
                        payload_redacted={"arguments": redacted_args},
                    )
                    return EvaluationResponse(
                        decision_id=decision_id,
                        tenant_id=tenant_id,
                        action="deny",
                        status="expired",
                        rule_id=approval.rule_id,
                        rule_name=approval.rule_name,
                        rule_type="continuation",
                        severity="high",
                        reason=reason,
                        approval_id=approval.approval_id,
                        audit_hash=audit.event_hash,
                        evaluated_at=_utc_now(),
                    )

                reason = f"Still awaiting human approval ({sum(1 for v in approval.votes if v.decision == 'approve')}/{approval.quorum} approvals)."
                audit = await self._audit(
                    tenant_id=tenant_id,
                    event_type=event_type,
                    decision_id=decision_id,
                    approval_id=approval.approval_id,
                    agent_id=req.agent_id,
                    tool=req.tool,
                    action="require_approval",
                    rule_id=approval.rule_id,
                    severity=approval.severity,
                    actor=req.agent_id,
                    reason=reason,
                    payload_redacted={"arguments": redacted_args, "resumed": True},
                )
                return EvaluationResponse(
                    decision_id=decision_id,
                    tenant_id=tenant_id,
                    action="require_approval",
                    status="pending_approval",
                    rule_id=approval.rule_id,
                    rule_name=approval.rule_name,
                    rule_type="continuation",
                    severity=approval.severity,
                    reason=reason,
                    approval_id=approval.approval_id,
                    continuation_token=req.continuation_token,
                    required_roles=approval.required_roles,
                    quorum=approval.quorum,
                    audit_hash=audit.event_hash,
                    evaluated_at=_utc_now(),
                )

            # 3. Fresh policy evaluation
            outcome = self._evaluate_rules(tenant_id, engine, req)
            if req.dry_run:
                return EvaluationResponse(
                    decision_id=f"dry_{uuid.uuid4().hex[:8]}",
                    tenant_id=tenant_id,
                    action=outcome.action,
                    status="executed_allowed"
                    if outcome.action == "allow"
                    else "blocked"
                    if outcome.action == "deny"
                    else "pending_approval",
                    rule_id=outcome.rule_id,
                    rule_name=outcome.rule_name,
                    rule_type=outcome.rule_type,  # type: ignore[arg-type]
                    severity=outcome.severity,
                    reason=f"[DRY RUN] {outcome.reason}",
                    required_roles=outcome.required_roles,
                    quorum=outcome.quorum,
                    audit_hash="dry-run-not-recorded",
                    cumulative_spend=outcome.cumulative_spend,
                    evaluated_at=_utc_now(),
                )

            approval_id: str | None = None
            continuation_token: str | None = None

            if outcome.action == "require_approval":
                approval = self.storage.create_approval(
                    tenant_id=tenant_id,
                    decision_id=decision_id,
                    agent_id=req.agent_id,
                    agent_role=req.agent_role,
                    session_id=req.session_id,
                    environment=req.environment,
                    tool=req.tool,
                    arguments_redacted=redacted_args,
                    arguments_hash=args_hash,
                    rule_id=outcome.rule_id,
                    rule_name=outcome.rule_name,
                    rule_type=outcome.rule_type,
                    severity=outcome.severity,
                    reason=outcome.reason,
                    required_roles=outcome.required_roles,
                    quorum=outcome.quorum,
                    ttl_seconds=outcome.ttl_seconds,
                    escalate_after_seconds=outcome.escalate_after_seconds,
                    escalate_to_roles=outcome.escalate_to_roles,
                )
                approval_id = approval.approval_id
                continuation_token = mint_continuation_token(
                    secret_key=self.settings.effective_secret_keys(),
                    approval_id=approval_id,
                    agent_id=req.agent_id,
                    tool=req.tool,
                    arguments_hash=args_hash,
                    ttl_seconds=outcome.ttl_seconds,
                    tenant_id=tenant_id,
                )
                status = "pending_approval"
            elif outcome.action == "allow":
                self._record_ledger_for_action(tenant_id, engine, req.agent_id, req.session_id, req.tool, req.arguments)
                status = "executed_allowed"
            else:
                status = "blocked"

            audit = await self._audit(
                tenant_id=tenant_id,
                event_type=event_type,
                decision_id=decision_id,
                approval_id=approval_id,
                agent_id=req.agent_id,
                agent_role=req.agent_role,
                session_id=req.session_id,
                tool=req.tool,
                action=outcome.action,
                rule_id=outcome.rule_id,
                severity=outcome.severity,
                actor=req.agent_id,
                reason=outcome.reason,
                payload_redacted={
                    "arguments": redacted_args,
                    "environment": req.environment,
                    "rule_type": outcome.rule_type,
                    "cumulative_spend": outcome.cumulative_spend,
                },
            )

            self.metrics.record_evaluation(tenant_id, outcome.action, outcome.rule_type, (time.perf_counter() - t0) * 1000)

            notif_payload = {
                "approval_id": approval_id,
                "decision_id": decision_id,
                "tenant_id": tenant_id,
                "agent_id": req.agent_id,
                "tool": req.tool,
                "severity": outcome.severity,
                "reason": outcome.reason,
                "required_roles": outcome.required_roles,
                "arguments": redacted_args,
            }
            if outcome.action == "require_approval" and approval_id:
                await send_webhook_notification(self.settings.webhook_url, self.settings.webhook_secret, "approval.required", notif_payload)
                await send_chatops_approval(
                    slack_webhook_url=self.settings.slack_webhook_url,
                    teams_webhook_url=self.settings.teams_webhook_url,
                    payload=notif_payload,
                )
            elif outcome.action == "deny" and outcome.severity in ("high", "critical"):
                await send_webhook_notification(self.settings.webhook_url, self.settings.webhook_secret, "action.blocked", notif_payload)

            resp = EvaluationResponse(
                decision_id=decision_id,
                tenant_id=tenant_id,
                action=outcome.action,
                status=status,  # type: ignore[arg-type]
                rule_id=outcome.rule_id,
                rule_name=outcome.rule_name,
                rule_type=outcome.rule_type,  # type: ignore[arg-type]
                severity=outcome.severity,
                reason=outcome.reason,
                approval_id=approval_id,
                continuation_token=continuation_token,
                required_roles=outcome.required_roles,
                quorum=outcome.quorum,
                audit_hash=audit.event_hash,
                cumulative_spend=outcome.cumulative_spend,
                evaluated_at=_utc_now(),
            )
            if req.idempotency_key:
                self.storage.save_idempotency(tenant_id, req.idempotency_key, resp.model_dump(mode="json"))
            return resp

    async def decide_approval(
        self,
        approval_id: str,
        req: ApprovalDecisionRequest,
        *,
        tenant_id: str | None = None,
    ) -> ApprovalRecord:
        record = self.storage.record_approval_vote(
            approval_id=approval_id,
            reviewer=req.reviewer or "reviewer",
            role=req.role,
            decision=req.decision,
            note=req.note,
            tenant_id=tenant_id,
        )
        self.metrics.record_decision(req.decision)
        await self._audit(
            tenant_id=record.tenant_id,
            event_type="approval_decision",
            decision_id=record.decision_id,
            approval_id=record.approval_id,
            agent_id=record.agent_id,
            agent_role=record.agent_role,
            session_id=record.session_id,
            tool=record.tool,
            action="allow" if record.status == "approved" else "deny" if record.status == "rejected" else "require_approval",
            rule_id=record.rule_id,
            severity=record.severity,
            actor=f"{req.reviewer or 'reviewer'} ({req.role})",
            reason=f"Reviewer voted '{req.decision}' — status is now '{record.status}'. {req.note}".strip(),
            payload_redacted={
                "vote": req.decision,
                "reviewer_role": req.role,
                "votes_count": len(record.votes),
                "quorum": record.quorum,
            },
        )
        return record

    async def run_escalations(self, tenant_id: str | None = None) -> list[ApprovalRecord]:
        escalated = self.storage.escalate_overdue_approvals(tenant_id=tenant_id)
        for rec in escalated:
            self.metrics.record_escalation(1)
            await self._audit(
                tenant_id=rec.tenant_id,
                event_type="approval_escalated",
                decision_id=rec.decision_id,
                approval_id=rec.approval_id,
                agent_id=rec.agent_id,
                tool=rec.tool,
                action="require_approval",
                rule_id=rec.rule_id,
                severity="critical",
                actor="escalation-engine",
                reason=f"Auto-escalated after {rec.escalation_after_seconds}s to roles: {', '.join(rec.required_roles)}",
                payload_redacted={"escalation_level": rec.escalation_level, "required_roles": rec.required_roles},
            )
            await send_chatops_approval(
                slack_webhook_url=self.settings.slack_webhook_url,
                teams_webhook_url=self.settings.teams_webhook_url,
                payload={
                    "approval_id": rec.approval_id,
                    "agent_id": rec.agent_id,
                    "tool": rec.tool,
                    "severity": "critical",
                    "reason": f"[ESCALATED] {rec.reason}",
                    "required_roles": rec.required_roles,
                    "arguments": rec.arguments_redacted,
                },
            )
        return escalated
