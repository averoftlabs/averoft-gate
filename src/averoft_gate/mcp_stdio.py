"""Local stdio MCP Proxy Wrapper for Claude Desktop, Cursor, and CLI MCP agents.

Usage:
    averoft-gate stdio-proxy --policy policies/enterprise_erp.yaml -- python my_mcp_server.py
"""

from __future__ import annotations

import asyncio
import json
import secrets
import subprocess
import sys
import threading
from pathlib import Path

from .config import Settings
from .models import EvaluationRequest
from .service import GateService


def handle_stdio_message(
    msg: dict,
    service: GateService,
    *,
    agent_id: str = "stdio-mcp-agent",
    agent_role: str = "agent",
    session_id: str = "stdio-session",
) -> tuple[bool, dict | None]:
    """Evaluate an inbound MCP JSON-RPC message.

    Returns (forward_to_child, optional_immediate_response_dict).
    """
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method != "tools/call":
        return True, None

    tool_name = str(params.get("name", ""))
    if service.engine.is_tool_hidden(tool_name):
        return False, {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32004, "message": f"Tool '{tool_name}' is hidden by Averoft Gate policy."},
        }

    meta = params.get("_meta") or {}
    # Do NOT trust caller-supplied _meta.agent_id / _meta.agent_role to escalate privileges.
    claimed_id = str(meta.get("agent_id") or "").strip()
    claimed_role = str(meta.get("agent_role") or "").strip()
    if (claimed_id and claimed_id != agent_id) or (claimed_role not in ("", "agent", agent_role)):
        return False, {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32003,
                "message": (
                    f"Identity mismatch: stdio proxy is pinned to agent_id='{agent_id}' "
                    f"and agent_role='{agent_role}' (untrusted _meta override rejected)."
                ),
                "data": {"rule_id": "identity-spoof-attempt", "severity": "critical"},
            },
        }

    eval_req = EvaluationRequest(
        agent_id=agent_id,
        agent_role=agent_role,
        session_id=str(meta.get("session_id") or session_id),
        tool=tool_name,
        arguments=params.get("arguments") or {},
        continuation_token=meta.get("continuation_token"),
    )
    decision = asyncio.run(service.evaluate(eval_req, event_type="stdio_mcp_evaluation"))
    if decision.action == "allow":
        return True, None
    if decision.action == "require_approval":
        return False, {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001,
                "message": f"Human approval required: {decision.reason}",
                "data": {
                    "approval_id": decision.approval_id,
                    "continuation_token": decision.continuation_token,
                    "required_roles": decision.required_roles,
                    "quorum": decision.quorum,
                },
            },
        }
    return False, {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32003,
            "message": f"Blocked by Averoft Gate: {decision.reason}",
            "data": {"rule_id": decision.rule_id, "severity": decision.severity},
        },
    }


def filter_stdio_tools_list_response(resp: dict, service: GateService) -> dict:
    tools = resp.get("result", {}).get("tools")
    if isinstance(tools, list):
        resp["result"]["tools"] = service.engine.filter_visible_tools(tools)
    return resp


def run_stdio_proxy(
    child_cmd: list[str],
    policy_path: Path,
    db_path: Path,
    agent_id: str = "stdio-mcp-agent",
    agent_role: str = "agent",
) -> int:
    if not child_cmd:
        print("Error: provide an upstream MCP server command after '--'.", file=sys.stderr)
        return 2

    base = Settings()
    keys = base.effective_secret_keys()
    if keys:
        cfg = Settings(
            policy_path=policy_path,
            db_path=db_path,
            secret_keys=keys,
            secret_key=keys[0],
            auth_required=False,
            demo_mode=True,
        )
    else:
        ephemeral = secrets.token_hex(32)
        print(
            "Warning: GATE_SECRET_KEYS not set; generated an ephemeral signing key for this stdio-proxy session. "
            "Set GATE_SECRET_KEYS for persistent continuation tokens across restarts.",
            file=sys.stderr,
        )
        cfg = Settings(
            policy_path=policy_path,
            db_path=db_path,
            secret_keys=(ephemeral,),
            secret_key=ephemeral,
            auth_required=False,
            demo_mode=True,
        )
    cfg.validate()
    service = GateService(cfg)
    proc = subprocess.Popen(
        child_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_stdout() -> None:
        for line in proc.stdout:  # type: ignore[union-attr]
            raw = line.strip()
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("result", {}).get("tools"), list):
                    parsed = filter_stdio_tools_list_response(parsed, service)
                sys.stdout.write(json.dumps(parsed) + "\n")
            except json.JSONDecodeError:
                sys.stdout.write(line)
            sys.stdout.flush()

    reader = threading.Thread(target=_pump_stdout, daemon=True)
    reader.start()

    try:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            forward, immediate = handle_stdio_message(msg, service, agent_id=agent_id, agent_role=agent_role)
            if forward:
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
            elif immediate is not None:
                sys.stdout.write(json.dumps(immediate) + "\n")
                sys.stdout.flush()
    finally:
        if proc.poll() is None:
            proc.terminate()
        service.storage.close()
    return proc.wait()
