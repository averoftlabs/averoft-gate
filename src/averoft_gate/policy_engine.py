from __future__ import annotations

import difflib
import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from .models import (
    ConditionClause,
    DecisionAction,
    PolicyDocument,
    RateLimitRule,
    Severity,
    SoDRule,
    SpendLimitRule,
)

REDACTED_PLACEHOLDER = "[REDACTED]"


def _match_any_pattern(value: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    for pat in patterns:
        if fnmatch.fnmatch(value, pat):
            return True
    return False


def get_nested_value(data: dict[str, Any], path: str) -> tuple[bool, Any]:
    parts = path.split(".")
    cur: Any = data
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def redact_value(value: Any, redact_keys: set[str], custom_patterns: list[re.Pattern[str]] | None = None) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            norm = k.lower().strip()
            if norm in redact_keys or any(rk in norm for rk in redact_keys):
                result[k] = REDACTED_PLACEHOLDER
            else:
                result[k] = redact_value(v, redact_keys, custom_patterns)
        return result
    if isinstance(value, list):
        return [redact_value(item, redact_keys, custom_patterns) for item in value]
    if isinstance(value, str) and custom_patterns:
        masked = value
        for pat in custom_patterns:
            masked = pat.sub(REDACTED_PLACEHOLDER, masked)
        return masked
    return value


def _eval_clause(clause: ConditionClause, arguments: dict[str, Any]) -> bool:
    exists, actual = get_nested_value(arguments, clause.field)
    op = clause.op
    expected = clause.value

    if op == "exists":
        want = True if expected is None else bool(expected)
        return exists is want
    if not exists:
        return False

    try:
        if op == "eq":
            return actual == expected
        if op == "neq":
            return actual != expected
        if op == "gt":
            return float(actual) > float(expected)
        if op == "gte":
            return float(actual) >= float(expected)
        if op == "lt":
            return float(actual) < float(expected)
        if op == "lte":
            return float(actual) <= float(expected)
        if op == "in":
            return isinstance(expected, (list, tuple, set)) and actual in expected
        if op == "not_in":
            return isinstance(expected, (list, tuple, set)) and actual not in expected
        if op == "contains":
            return str(expected) in str(actual)
        if op == "icontains":
            return str(expected).lower() in str(actual).lower()
        if op == "matches":
            return re.search(str(expected), str(actual)) is not None
    except (TypeError, ValueError, re.error):
        return False
    return False


@dataclass
class EvaluationOutcome:
    action: DecisionAction
    rule_id: str | None
    rule_name: str | None
    rule_type: str
    severity: Severity
    reason: str
    required_roles: list[str] = field(default_factory=list)
    quorum: int = 1
    ttl_seconds: int = 3600
    escalate_after_seconds: int | None = None
    escalate_to_roles: list[str] = field(default_factory=list)
    cumulative_spend: float | None = None


def load_policy_from_yaml(yaml_content: str) -> PolicyDocument:
    parsed = yaml.safe_load(yaml_content)
    if not isinstance(parsed, dict):
        raise ValueError("Policy YAML must define a top-level mapping/object.")
    return PolicyDocument.model_validate(parsed)


def compute_policy_diff(old_yaml: str, new_yaml: str, from_label: str = "previous", to_label: str = "current") -> str:
    diff_lines = difflib.unified_diff(
        old_yaml.splitlines(keepends=True),
        new_yaml.splitlines(keepends=True),
        fromfile=from_label,
        tofile=to_label,
        lineterm="",
    )
    return "\n".join(line.rstrip("\n") for line in diff_lines) or "(No differences)"


class PolicyEngine:
    def __init__(self, policy: PolicyDocument, raw_yaml: str = "") -> None:
        self.policy = policy
        self.raw_yaml = raw_yaml or yaml.safe_dump(policy.model_dump(), sort_keys=False)
        self._redact_keys = {k.lower() for k in policy.redact_fields}
        self._custom_redact_patterns: list[re.Pattern[str]] = []
        for raw_pat in policy.custom_redact_patterns:
            self._custom_redact_patterns.append(re.compile(raw_pat))

    def redact(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return redact_value(arguments, self._redact_keys, self._custom_redact_patterns)

    def is_tool_hidden(self, tool_name: str) -> bool:
        return any(fnmatch.fnmatch(tool_name, pat) for pat in self.policy.hidden_tools)

    def filter_visible_tools(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.policy.hidden_tools:
            return tools
        return [t for t in tools if not self.is_tool_hidden(str(t.get("name", "")))]

    def find_matching_sod_rules(self, tool: str) -> list[SoDRule]:
        return [r for r in self.policy.sod_rules if r.enabled and fnmatch.fnmatch(tool, r.blocked_tool)]

    def find_matching_spend_rules(self, tool: str) -> list[SpendLimitRule]:
        return [
            r
            for r in self.policy.spend_limits
            if r.enabled and (not r.tools or _match_any_pattern(tool, r.tools))
        ]

    def find_matching_rate_rules(self, agent_id: str, tool: str) -> list[RateLimitRule]:
        return [
            r
            for r in self.policy.rate_limits
            if r.enabled and _match_any_pattern(tool, r.tools) and _match_any_pattern(agent_id, r.agents)
        ]

    def get_tracked_sod_resource_fields(self, tool: str) -> list[str]:
        fields: list[str] = []
        for rule in self.policy.sod_rules:
            if rule.enabled and fnmatch.fnmatch(tool, rule.prior_tool):
                if rule.resource_field not in fields:
                    fields.append(rule.resource_field)
        return fields

    def get_tracked_amount_field(self, tool: str) -> str | None:
        for rule in self.policy.spend_limits:
            if rule.enabled and (not rule.tools or _match_any_pattern(tool, rule.tools)):
                return rule.amount_field
        return None

    def evaluate_static(
        self,
        agent_id: str,
        agent_role: str,
        environment: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> EvaluationOutcome:
        sorted_rules = sorted(
            (r for r in self.policy.rules if r.enabled),
            key=lambda r: r.priority,
            reverse=True,
        )
        for rule in sorted_rules:
            m = rule.match
            if not _match_any_pattern(tool, m.tools):
                continue
            if not _match_any_pattern(agent_id, m.agents):
                continue
            if not _match_any_pattern(agent_role, m.roles):
                continue
            if not _match_any_pattern(environment, m.environments):
                continue
            if m.all and not all(_eval_clause(c, arguments) for c in m.all):
                continue
            if m.any and not any(_eval_clause(c, arguments) for c in m.any):
                continue

            return EvaluationOutcome(
                action=rule.action,
                rule_id=rule.id,
                rule_name=rule.name,
                rule_type="policy",
                severity=rule.severity,
                reason=rule.reason,
                required_roles=list(rule.approval.required_roles),
                quorum=rule.approval.quorum,
                ttl_seconds=rule.approval.ttl_seconds,
                escalate_after_seconds=rule.approval.escalate_after_seconds,
                escalate_to_roles=list(rule.approval.escalate_to_roles),
            )

        return EvaluationOutcome(
            action=self.policy.default_action,
            rule_id="default-fallback",
            rule_name="Default Fallback Policy",
            rule_type="default",
            severity="medium" if self.policy.default_action != "allow" else "low",
            reason=self.policy.default_reason,
            required_roles=["approver"],
            quorum=1,
            ttl_seconds=3600,
        )
