"""Drop-in Python SDK for Averoft Gate.

Example:
    from averoft_gate.sdk import AveroftGateClient, ApprovalRequiredError

    gate = AveroftGateClient("http://127.0.0.1:8080", api_key="ag_live_...")

    @gate.protect(tool="approve_purchase_order", agent_id="finance-bot", agent_role="finance")
    def approve_po(po_id: str, amount: float):
        return f"Approved {po_id} for ${amount}"
"""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, TypeVar

import httpx

F = TypeVar("F", bound=Callable[..., Any])


class PolicyDeniedError(PermissionError):
    def __init__(self, decision: dict[str, Any]) -> None:
        self.decision = decision
        super().__init__(decision.get("reason", "Action denied by Averoft Gate policy."))


class ApprovalRequiredError(RuntimeError):
    def __init__(self, decision: dict[str, Any]) -> None:
        self.decision = decision
        self.approval_id = decision.get("approval_id")
        self.continuation_token = decision.get("continuation_token")
        super().__init__(decision.get("reason", "Human approval required by Averoft Gate."))


class AveroftGateClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        api_key: str | None = None,
        tenant_id: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            self._headers["X-API-Key"] = api_key
        if tenant_id:
            self._headers["X-Tenant-ID"] = tenant_id

    def evaluate(
        self,
        *,
        agent_id: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
        agent_role: str = "agent",
        session_id: str = "default",
        environment: str = "production",
        continuation_token: str | None = None,
        idempotency_key: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "agent_id": agent_id,
            "agent_role": agent_role,
            "session_id": session_id,
            "environment": environment,
            "tool": tool,
            "arguments": arguments or {},
            "continuation_token": continuation_token,
            "idempotency_key": idempotency_key,
            "dry_run": dry_run,
        }
        resp = httpx.post(f"{self.base_url}/v1/evaluate", json=payload, headers=self._headers, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def _enforce(self, decision: dict[str, Any]) -> None:
        action = decision.get("action")
        if action == "allow":
            return
        if action == "require_approval":
            raise ApprovalRequiredError(decision)
        raise PolicyDeniedError(decision)

    def protect(
        self,
        *,
        tool: str | None = None,
        agent_id: str = "python-agent",
        agent_role: str = "agent",
        session_id: str = "default",
        environment: str = "production",
    ) -> Callable[[F], F]:
        """Decorator protecting sync or async Python tool functions via Averoft Gate."""

        def decorator(func: F) -> F:
            tool_name = tool or func.__name__
            sig = inspect.signature(func)

            def _bind_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                return dict(bound.arguments)

            if inspect.iscoroutinefunction(func):
                @functools.wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    token = kwargs.pop("_gate_continuation_token", None)
                    call_args = _bind_args(args, kwargs)
                    decision = self.evaluate(
                        agent_id=agent_id,
                        agent_role=agent_role,
                        session_id=session_id,
                        environment=environment,
                        tool=tool_name,
                        arguments=call_args,
                        continuation_token=token,
                    )
                    self._enforce(decision)
                    return await func(*args, **kwargs)
                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                token = kwargs.pop("_gate_continuation_token", None)
                call_args = _bind_args(args, kwargs)
                decision = self.evaluate(
                    agent_id=agent_id,
                    agent_role=agent_role,
                    session_id=session_id,
                    environment=environment,
                    tool=tool_name,
                    arguments=call_args,
                    continuation_token=token,
                )
                self._enforce(decision)
                return func(*args, **kwargs)

            return sync_wrapper  # type: ignore[return-value]

        return decorator
