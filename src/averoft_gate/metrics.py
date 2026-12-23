from __future__ import annotations

import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from typing import Iterator

try:
    from opentelemetry import trace as _otel_trace  # type: ignore[import-not-found]
    _tracer = _otel_trace.get_tracer("averoft-gate")
except Exception:
    _tracer = None


@contextmanager
def trace_span(name: str, attributes: dict[str, str | int | float | bool] | None = None) -> Iterator[None]:
    if _tracer is None:
        yield
        return
    with _tracer.start_as_current_span(name) as span:
        if attributes:
            for k, v in attributes.items():
                span.set_attribute(k, v)
        yield


class GateMetrics:
    """Zero-dependency Prometheus text-format metrics collector."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.started_at = time.time()
        self.eval_total: dict[tuple[str, str, str], int] = defaultdict(int)  # (tenant, action, rule_type)
        self.latency_sum_ms: float = 0.0
        self.latency_count: int = 0
        self.escalations_total: int = 0
        self.approvals_decided: dict[str, int] = defaultdict(int)

    def record_evaluation(self, tenant_id: str, action: str, rule_type: str, duration_ms: float) -> None:
        with self._lock:
            self.eval_total[(tenant_id, action, rule_type)] += 1
            self.latency_sum_ms += duration_ms
            self.latency_count += 1

    def record_decision(self, decision: str) -> None:
        with self._lock:
            self.approvals_decided[decision] += 1

    def record_escalation(self, count: int = 1) -> None:
        with self._lock:
            self.escalations_total += count

    def render_prometheus(self, *, pending_approvals: int, frozen_agents: int, audit_valid: bool) -> str:
        lines = [
            "# HELP averoft_gate_evaluations_total Total tool-call evaluations processed by Averoft Gate.",
            "# TYPE averoft_gate_evaluations_total counter",
        ]
        with self._lock:
            for (tenant, action, rule_type), count in sorted(self.eval_total.items()):
                lines.append(
                    f'averoft_gate_evaluations_total{{tenant="{tenant}",action="{action}",rule_type="{rule_type}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP averoft_gate_evaluation_latency_ms_sum Sum of evaluation latencies in milliseconds.",
                    "# TYPE averoft_gate_evaluation_latency_ms_sum counter",
                    f"averoft_gate_evaluation_latency_ms_sum {self.latency_sum_ms:.3f}",
                    "# HELP averoft_gate_evaluation_latency_ms_count Number of timed evaluations.",
                    "# TYPE averoft_gate_evaluation_latency_ms_count counter",
                    f"averoft_gate_evaluation_latency_ms_count {self.latency_count}",
                    "# HELP averoft_gate_escalations_total Total overdue approvals auto-escalated.",
                    "# TYPE averoft_gate_escalations_total counter",
                    f"averoft_gate_escalations_total {self.escalations_total}",
                    "# HELP averoft_gate_approval_decisions_total Total human approval votes recorded.",
                    "# TYPE averoft_gate_approval_decisions_total counter",
                ]
            )
            for dec, cnt in sorted(self.approvals_decided.items()):
                lines.append(f'averoft_gate_approval_decisions_total{{decision="{dec}"}} {cnt}')

        lines.extend(
            [
                "# HELP averoft_gate_pending_approvals Current pending HITL approvals.",
                "# TYPE averoft_gate_pending_approvals gauge",
                f"averoft_gate_pending_approvals {pending_approvals}",
                "# HELP averoft_gate_frozen_agents Currently frozen agents (kill switch active).",
                "# TYPE averoft_gate_frozen_agents gauge",
                f"averoft_gate_frozen_agents {frozen_agents}",
                "# HELP averoft_gate_audit_chain_valid 1 if SHA-256 hash chain verifies intact, 0 otherwise.",
                "# TYPE averoft_gate_audit_chain_valid gauge",
                f"averoft_gate_audit_chain_valid {1 if audit_valid else 0}",
                "# HELP averoft_gate_uptime_seconds Process uptime in seconds.",
                "# TYPE averoft_gate_uptime_seconds gauge",
                f"averoft_gate_uptime_seconds {time.time() - self.started_at:.1f}",
            ]
        )
        return "\n".join(lines) + "\n"
