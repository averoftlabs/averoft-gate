"""YAML Policy Regression Test Runner for CI/CD pipelines.

Usage:
    averoft-gate test-policy policies/enterprise_erp.yaml policies/tests/enterprise_erp.test.yaml
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .config import Settings
from .models import EvaluationRequest
from .service import GateService


@dataclass
class PolicyTestResult:
    name: str
    passed: bool
    expected_action: str
    actual_action: str
    expected_rule_id: str | None
    actual_rule_id: str | None
    reason: str


async def run_policy_test_suite(policy_path: Path, suite_path: Path) -> list[PolicyTestResult]:
    suite = yaml.safe_load(suite_path.read_text(encoding="utf-8"))
    if not isinstance(suite, dict) or not isinstance(suite.get("tests"), list):
        raise ValueError("Test suite YAML must contain a top-level 'tests' list.")

    results: list[PolicyTestResult] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for case in suite["tests"]:
            name = str(case.get("name", "unnamed-test"))
            isolate = bool(case.get("isolate", True))
            db_file = Path(tmpdir) / (f"{abs(hash(name))}.db" if isolate else "shared.db")
            service = GateService(
                Settings(
                    db_path=db_file,
                    policy_path=policy_path,
                    secret_key="policy-test-runner-key",
                )
            )
            try:
                steps: list[dict[str, Any]] = case.get("steps") or [case]
                last_res = None
                for step in steps:
                    req = EvaluationRequest(
                        agent_id=str(step.get("agent_id", "test-agent")),
                        agent_role=str(step.get("agent_role", "agent")),
                        session_id=str(step.get("session_id", "test-session")),
                        environment=str(step.get("environment", "production")),
                        tool=str(step["tool"]),
                        arguments=step.get("arguments") or {},
                    )
                    last_res = await service.evaluate(req)
                assert last_res is not None
                expected_action = str(case["expected_action"])
                expected_rule = case.get("expected_rule_id")
                action_ok = last_res.action == expected_action
                rule_ok = (expected_rule is None) or (last_res.rule_id == expected_rule)
                results.append(
                    PolicyTestResult(
                        name=name,
                        passed=action_ok and rule_ok,
                        expected_action=expected_action,
                        actual_action=last_res.action,
                        expected_rule_id=expected_rule,
                        actual_rule_id=last_res.rule_id,
                        reason=last_res.reason,
                    )
                )
            finally:
                service.storage.close()
    return results
