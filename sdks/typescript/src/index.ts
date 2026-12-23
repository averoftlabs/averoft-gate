export interface EvaluateRequest {
  agent_id: string;
  agent_role?: string;
  session_id?: string;
  tenant_id?: string;
  environment?: string;
  tool: string;
  arguments?: Record<string, unknown>;
  continuation_token?: string;
  idempotency_key?: string;
  dry_run?: boolean;
}

export interface EvaluateResponse {
  decision_id: string;
  tenant_id: string;
  action: "allow" | "deny" | "require_approval";
  status: string;
  rule_id?: string;
  rule_name?: string;
  rule_type: string;
  severity: "low" | "medium" | "high" | "critical";
  reason: string;
  approval_id?: string;
  continuation_token?: string;
  required_roles: string[];
  quorum: number;
  audit_hash: string;
  cumulative_spend?: number;
  idempotent_replay?: boolean;
}

export class PolicyDeniedError extends Error {
  constructor(public readonly decision: EvaluateResponse) {
    super(decision.reason);
    this.name = "PolicyDeniedError";
  }
}

export class ApprovalRequiredError extends Error {
  public readonly approvalId?: string;
  public readonly continuationToken?: string;

  constructor(public readonly decision: EvaluateResponse) {
    super(decision.reason);
    this.name = "ApprovalRequiredError";
    this.approvalId = decision.approval_id;
    this.continuationToken = decision.continuation_token;
  }
}

export class AveroftGateClient {
  private readonly baseUrl: string;
  private readonly headers: Record<string, string>;

  constructor(opts: { baseUrl?: string; apiKey?: string; tenantId?: string } = {}) {
    this.baseUrl = (opts.baseUrl ?? "http://127.0.0.1:8080").replace(/\/$/, "");
    this.headers = { "Content-Type": "application/json" };
    if (opts.apiKey) this.headers["X-API-Key"] = opts.apiKey;
    if (opts.tenantId) this.headers["X-Tenant-ID"] = opts.tenantId;
  }

  async evaluate(req: EvaluateRequest): Promise<EvaluateResponse> {
    const res = await fetch(`${this.baseUrl}/v1/evaluate`, {
      method: "POST",
      headers: this.headers,
      body: JSON.stringify(req),
    });
    if (!res.ok) {
      throw new Error(`Averoft Gate HTTP ${res.status}: ${await res.text()}`);
    }
    return (await res.json()) as EvaluateResponse;
  }

  async guard<T>(req: EvaluateRequest, fn: () => Promise<T>): Promise<T> {
    const decision = await this.evaluate(req);
    if (decision.action === "allow") return fn();
    if (decision.action === "require_approval") throw new ApprovalRequiredError(decision);
    throw new PolicyDeniedError(decision);
  }
}
