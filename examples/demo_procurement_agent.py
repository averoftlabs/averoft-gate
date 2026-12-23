"""End-to-end demo: AI procurement agent guarded by Averoft Gate.

Start the server first:
    averoft-gate

Then run:
    python examples/demo_procurement_agent.py
"""

import httpx

BASE_URL = "http://127.0.0.1:8080"


def evaluate(label: str, payload: dict) -> dict:
    resp = httpx.post(f"{BASE_URL}/v1/evaluate", json=payload, timeout=10.0)
    resp.raise_for_status()
    data = resp.json()
    print(f"\n[{label}]")
    print(f"  action: {data['action']} ({data['status']}) | rule: {data['rule_id']} [{data['rule_type']}]")
    print(f"  reason: {data['reason']}")
    return data


def main() -> None:
    print("Averoft Gate — Procurement Agent Guard Demo")

    # 1. Safe read
    evaluate(
        "1. Read vendor catalog",
        {
            "agent_id": "proc-demo",
            "agent_role": "procurement",
            "session_id": "demo-001",
            "tool": "get_vendor_details",
            "arguments": {"vendor_id": "V-109"},
        },
    )

    # 2. Agent creates PO
    evaluate(
        "2. Create draft PO-550 ($3,200)",
        {
            "agent_id": "proc-demo",
            "agent_role": "procurement",
            "session_id": "demo-001",
            "tool": "create_purchase_order",
            "arguments": {"po_id": "PO-550", "vendor": "Apex Steel", "amount": 3200},
        },
    )

    # 3. Same agent tries to approve its own PO -> SoD BLOCK!
    evaluate(
        "3. Same agent tries to self-approve PO-550 (SoD!)",
        {
            "agent_id": "proc-demo",
            "agent_role": "procurement",
            "session_id": "demo-001",
            "tool": "approve_purchase_order",
            "arguments": {"po_id": "PO-550", "vendor": "Apex Steel", "amount": 3200},
        },
    )

    # 4. Different finance agent submits high-value PO -> HITL pause + token
    paused = evaluate(
        "4. High-value PO-990 ($18,500) -> pause for approval",
        {
            "agent_id": "fin-demo",
            "agent_role": "finance",
            "session_id": "demo-002",
            "tool": "approve_purchase_order",
            "arguments": {"po_id": "PO-990", "vendor": "Global Timber", "amount": 18500},
        },
    )

    if paused.get("approval_id") and paused.get("continuation_token"):
        print(f"\n  Paused cleanly! approval_id={paused['approval_id']}")
        print(f"  Open {BASE_URL} -> Approval Queue to approve or reject it.")

        # 5. Tampering attempt with same token but altered amount -> BLOCKED!
        evaluate(
            "5. Tampering test: resume token with inflated amount ($99,000)",
            {
                "agent_id": "fin-demo",
                "agent_role": "finance",
                "session_id": "demo-002",
                "tool": "approve_purchase_order",
                "arguments": {"po_id": "PO-990", "vendor": "Global Timber", "amount": 99000},
                "continuation_token": paused["continuation_token"],
            },
        )


if __name__ == "__main__":
    main()
