from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import create_app
from .compliance import build_csv_evidence, build_json_evidence_pack, build_pdf_evidence_pack
from .config import Settings
from .mcp_stdio import run_stdio_proxy
from .policy_engine import load_policy_from_yaml
from .policy_tester import run_policy_test_suite
from .security import hash_password
from .storage import GateStorage


def _build_settings(args: argparse.Namespace, *, demo: bool = False) -> Settings:
    d = Settings()
    if demo:
        ephemeral = secrets.token_hex(32)
        return Settings(
            host=getattr(args, "host", None) or "127.0.0.1",
            port=getattr(args, "port", None) or 8080,
            policy_path=Path(args.policy) if getattr(args, "policy", None) else d.policy_path,
            db_path=Path(args.db) if getattr(args, "db", None) else d.db_path,
            database_url=None,
            secret_keys=(ephemeral,),
            secret_key=ephemeral,
            auth_required=False,
            demo_mode=True,
            environment="development",
            cors_origins="",
        )
    return Settings(
        host=getattr(args, "host", None) or d.host,
        port=getattr(args, "port", None) or d.port,
        policy_path=Path(args.policy) if getattr(args, "policy", None) else d.policy_path,
        db_path=Path(args.db) if getattr(args, "db", None) else d.db_path,
        database_url=d.database_url,
        secret_keys=d.secret_keys,
        secret_key=d.secret_key,
        auth_required=d.auth_required,
        demo_mode=d.demo_mode,
        admin_api_key=d.admin_api_key,
        session_ttl_seconds=d.session_ttl_seconds,
        default_tenant=d.default_tenant,
        oidc_issuer=d.oidc_issuer,
        oidc_client_id=d.oidc_client_id,
        oidc_client_secret=d.oidc_client_secret,
        oidc_redirect_uri=d.oidc_redirect_uri,
        oidc_roles_claim=d.oidc_roles_claim,
        webhook_url=d.webhook_url,
        webhook_secret=d.webhook_secret,
        slack_signing_secret=d.slack_signing_secret,
        slack_webhook_url=d.slack_webhook_url,
        teams_webhook_url=d.teams_webhook_url,
        teams_signing_secret=d.teams_signing_secret,
        siem_url=d.siem_url,
        siem_secret=d.siem_secret,
        mcp_upstream_url=d.mcp_upstream_url,
        environment=d.environment,
        cors_origins=d.cors_origins,
        escalation_check_interval=d.escalation_check_interval,
    )


def main(argv: list[str] | None = None) -> None:
    raw_argv = list(argv if argv is not None else sys.argv[1:])

    known_cmds = {"serve", "demo", "check", "test-policy", "stdio-proxy", "create-admin", "export-evidence", "-h", "--help"}
    if not raw_argv or raw_argv[0] not in known_cmds:
        raw_argv = ["serve", *raw_argv]

    parser = argparse.ArgumentParser(
        prog="averoft-gate",
        description="Averoft Gate — Runtime Governance Infrastructure for AI Agents and MCP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # serve (secure-by-default)
    p_serve = sub.add_parser("serve", help="Start Averoft Gate with authentication enabled (production default).")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--policy", default=None)
    p_serve.add_argument("--db", default=None)

    # demo (explicit local non-production mode)
    p_demo = sub.add_parser("demo", help="Start a local non-production demo on 127.0.0.1 with an ephemeral key.")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=8080)
    p_demo.add_argument("--policy", default=None)
    p_demo.add_argument("--db", default=None)

    # check
    p_check = sub.add_parser("check", help="Validate a YAML policy file.")
    p_check.add_argument("policy_file")

    # test-policy
    p_test = sub.add_parser("test-policy", help="Run a YAML regression test suite against a policy (CI/CD).")
    p_test.add_argument("policy_file")
    p_test.add_argument("suite_file")

    # stdio-proxy
    p_stdio = sub.add_parser("stdio-proxy", help="Wrap a local stdio MCP server with Averoft Gate guardrails.")
    p_stdio.add_argument("--policy", default="policies/enterprise_erp.yaml")
    p_stdio.add_argument("--db", default="data/averoft_gate.db")
    p_stdio.add_argument("--agent-id", default="stdio-mcp-agent")
    p_stdio.add_argument("--agent-role", default="agent")
    p_stdio.add_argument("cmd", nargs=argparse.REMAINDER)

    # create-admin
    p_admin = sub.add_parser("create-admin", help="Create a local administrator user.")
    p_admin.add_argument("--db", default="data/averoft_gate.db")
    p_admin.add_argument("--email", required=True)
    p_admin.add_argument("--name", default="Administrator")
    p_admin.add_argument("--password", required=True)
    p_admin.add_argument("--tenant", default="default")

    # export-evidence
    p_exp = sub.add_parser("export-evidence", help="Export an audit evidence pack (JSON / CSV / PDF).")
    p_exp.add_argument("--db", default="data/averoft_gate.db")
    p_exp.add_argument("--tenant", default="default")
    p_exp.add_argument("--format", choices=["json", "csv", "pdf"], default="pdf")
    p_exp.add_argument("--out", required=True)

    args = parser.parse_args(raw_argv)

    if args.command in ("serve", "demo"):
        is_demo = args.command == "demo"
        cfg = _build_settings(args, demo=is_demo)
        app = create_app(cfg)
        print(f"Averoft Gate v{__version__} listening on http://{cfg.host}:{cfg.port}")
        if is_demo:
            print("  WARNING: DEMO MODE ACTIVE — anonymous local access enabled for evaluation ONLY.")
            print("           Do NOT expose this instance to the internet or production traffic.")
        else:
            print("  Auth Mode:   REQUIRED (JWT / scoped API token / OIDC)")
        print(f"  Dashboard:   http://{cfg.host}:{cfg.port}/")
        print(f"  MCP Proxy:   http://{cfg.host}:{cfg.port}/mcp")
        print(f"  Metrics:     http://{cfg.host}:{cfg.port}/metrics")
        print(f"  Policy File: {cfg.policy_path}")
        uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")
        return

    if args.command == "check":
        path = Path(args.policy_file)
        doc = load_policy_from_yaml(path.read_text(encoding="utf-8"))
        print(
            f"VALID: {doc.name} v{doc.version} "
            f"(rules={len(doc.rules)}, sod={len(doc.sod_rules)}, spend={len(doc.spend_limits)}, "
            f"rate={len(doc.rate_limits)}, hidden_tools={len(doc.hidden_tools)})"
        )
        return

    if args.command == "test-policy":
        results = asyncio.run(run_policy_test_suite(Path(args.policy_file), Path(args.suite_file)))
        passed = 0
        for r in results:
            status = "PASS" if r.passed else "FAIL"
            print(f"[{status}] {r.name} (expected={r.expected_action}, actual={r.actual_action}, rule={r.actual_rule_id})")
            if r.passed:
                passed += 1
        print(f"\nResult: {passed}/{len(results)} passed.")
        if passed != len(results):
            sys.exit(1)
        return

    if args.command == "stdio-proxy":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        sys.exit(run_stdio_proxy(cmd, Path(args.policy), Path(args.db), agent_id=args.agent_id, agent_role=args.agent_role))

    if args.command == "create-admin":
        storage = GateStorage(Path(args.db))
        try:
            user = storage.create_user(
                email=args.email,
                display_name=args.name,
                password_hash=hash_password(args.password),
                roles=["admin", "security_admin", "approver", "auditor"],
                tenant_id=args.tenant,
            )
            print(f"Created admin user: {user['email']} (tenant={user['tenant_id']}, id={user['user_id']})")
        finally:
            storage.close()
        return

    if args.command == "export-evidence":
        storage = GateStorage(Path(args.db))
        try:
            events = storage.list_audit_events(limit=1000, tenant_id=args.tenant)
            verify = storage.verify_audit_chain(args.tenant)
            stats = storage.get_stats(args.tenant)
            active_ver = storage.get_active_policy_version(args.tenant)
            if active_ver is not None:
                doc = load_policy_from_yaml(active_ver.yaml_content)
                pol_name = doc.name
                pol_version = f"{doc.version} (rev v{active_ver.version_num})"
            else:
                pol_name = "none"
                pol_version = "0.0"
            out_path = Path(args.out)
            if args.format == "csv":
                out_path.write_text(build_csv_evidence(events), encoding="utf-8")
            elif args.format == "pdf":
                out_path.write_bytes(
                    build_pdf_evidence_pack(
                        tenant_id=args.tenant,
                        policy_name=pol_name,
                        policy_version=pol_version,
                        stats=stats,
                        verify=verify,
                        events=events,
                    )
                )
            else:
                pack = build_json_evidence_pack(
                    tenant_id=args.tenant,
                    policy_name=pol_name,
                    policy_version=pol_version,
                    stats=stats,
                    verify=verify,
                    events=events,
                )
                out_path.write_text(json.dumps(pack, indent=2), encoding="utf-8")
            print(f"Exported {args.format.upper()} evidence pack to {out_path} (policy={pol_name} {pol_version})")
        finally:
            storage.close()


if __name__ == "__main__":
    main()
