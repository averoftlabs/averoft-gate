"""Minimal MCP JSON-RPC 2.0 client demo against Averoft Gate's /mcp endpoint.

Start the server first:
    averoft-gate

Then run:
    python examples/mcp_client_demo.py
"""

import httpx

MCP_URL = "http://127.0.0.1:8080/mcp"


def mcp_call(tool: str, arguments: dict, meta: dict, continuation_token: str | None = None) -> dict:
    if continuation_token:
        meta = {**meta, "continuation_token": continuation_token}
    resp = httpx.post(
        MCP_URL,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments, "_meta": meta},
        },
        timeout=10.0,
    )
    print(f"\nMCP {tool} -> HTTP {resp.status_code}")
    body = resp.json()
    print(body)
    return body


def main() -> None:
    meta = {"agent_id": "mcp-finance-01", "agent_role": "finance", "session_id": "mcp-run-1"}

    # Allowed read tool
    mcp_call("get_vendor_details", {"vendor_id": "V-402"}, meta)

    # High-value action paused with HMAC continuation token (HTTP 202, JSON-RPC -32001)
    res = mcp_call("approve_purchase_order", {"po_id": "PO-MCP-77", "amount": 14200}, meta)
    token = res.get("error", {}).get("data", {}).get("continuation_token")
    if token:
        print(f"\nReceived stateless continuation_token: {token[:28]}...")


if __name__ == "__main__":
    main()
