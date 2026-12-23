# `@averoftlabs/gate-sdk`

Zero-dependency TypeScript / Node.js (`>=18`) client for **Averoft Gate**.

## Usage
```ts
import { AveroftGateClient, ApprovalRequiredError, PolicyDeniedError } from "@averoftlabs/gate-sdk";

const gate = new AveroftGateClient({
  baseUrl: "http://127.0.0.1:8080",
  apiKey: "ag_live_...",
  tenantId: "default",
});

try {
  await gate.guard(
    {
      agent_id: "erp-agent",
      agent_role: "finance",
      tool: "approve_purchase_order",
      arguments: { po_id: "PO-101", amount: 24500 },
    },
    async () => approvePO("PO-101"),
  );
} catch (err) {
  if (err instanceof ApprovalRequiredError) {
    console.log("Paused for human approval:", err.approvalId, err.continuationToken);
  } else if (err instanceof PolicyDeniedError) {
    console.error("Blocked:", err.message);
  }
}
```

## Build from source
```bash
npm install
npm run build
```
