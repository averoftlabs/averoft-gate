from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .models import AuditEvent, AuditVerifyResult

CONTROL_MAPPINGS = {
    "soc2": ["CC6.1 (Logical Access Controls)", "CC6.3 (Role-Based Access & SoD)", "CC7.2 (Monitoring & Anomaly Logging)"],
    "iso27001": ["A.5.3 (Segregation of Duties)", "A.8.2 (Privileged Access Rights)", "A.8.15 (Logging & Tamper Evidence)"],
    "owasp_llm": ["LLM06:2025 (Excessive Agency Prevention)", "LLM02:2025 (Sensitive Information Disclosure Redaction)"],
}


def build_json_evidence_pack(
    *,
    tenant_id: str,
    policy_name: str,
    policy_version: str,
    stats: dict[str, Any],
    verify: AuditVerifyResult,
    events: list[AuditEvent],
) -> dict[str, Any]:
    return {
        "report_type": "averoft-gate-compliance-evidence-pack",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "product": f"Averoft Gate v{__version__}",
        "tenant_id": tenant_id,
        "policy": {"name": policy_name, "version": policy_version},
        "control_mappings": CONTROL_MAPPINGS,
        "summary": stats,
        "integrity_verification": verify.model_dump(mode="json"),
        "events": [e.model_dump(mode="json") for e in reversed(events)],
    }


def build_csv_evidence(events: list[AuditEvent]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "tenant_id",
            "timestamp",
            "event_type",
            "agent_id",
            "agent_role",
            "tool",
            "action",
            "rule_id",
            "severity",
            "actor",
            "reason",
            "prev_hash",
            "event_hash",
        ]
    )
    for e in reversed(events):
        writer.writerow(
            [
                e.id,
                e.tenant_id,
                e.timestamp.isoformat(),
                e.event_type,
                e.agent_id or "",
                e.agent_role or "",
                e.tool or "",
                e.action or "",
                e.rule_id or "",
                e.severity or "",
                e.actor or "",
                e.reason,
                e.prev_hash,
                e.event_hash,
            ]
        )
    return buf.getvalue()


def _pdf_escape(text: str) -> str:
    clean = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in text)
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_pdf_evidence_pack(
    *,
    tenant_id: str,
    policy_name: str,
    policy_version: str,
    stats: dict[str, Any],
    verify: AuditVerifyResult,
    events: list[AuditEvent],
) -> bytes:
    """Zero-dependency pure-Python PDF generator for SOC 2 / ISO 27001 / OWASP LLM06 evidence packs."""
    lines: list[str] = [
        "AVEROFT GATE - COMPLIANCE EVIDENCE PACK",
        f"Product: Averoft Gate Enterprise v{__version__} (Apache 2.0)",
        f"Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Tenant: {tenant_id} | Active Policy: {policy_name} (v{policy_version})",
        "--------------------------------------------------------------------------------",
        "INTEGRITY VERIFICATION (SHA-256 HASH CHAIN)",
        f"Status: {'VERIFIED INTACT' if verify.valid else 'TAMPER DETECTED'}",
        f"Total Events Verified: {verify.total_events}",
        f"Head Hash: {(verify.head_hash or 'N/A')[:48]}",
        "--------------------------------------------------------------------------------",
        "CONTROL MAPPINGS",
        "SOC 2: CC6.1, CC6.3 (SoD), CC7.2 (Audit Logging)",
        "ISO 27001: A.5.3 (SoD), A.8.2 (Privileged Access), A.8.15 (Logging)",
        "OWASP LLM: LLM06 (Excessive Agency), LLM02 (Sensitive Info Redaction)",
        "--------------------------------------------------------------------------------",
        "SUMMARY METRICS",
        f"Evaluations: {stats.get('total_evaluations', 0)} | Allowed: {stats.get('allowed', 0)} | Blocked: {stats.get('blocked', 0)}",
        f"Pending Approvals: {stats.get('pending_approvals', 0)} | SoD Violations: {stats.get('sod_violations', 0)} | Frozen Agents: {stats.get('frozen_agents', 0)}",
        "--------------------------------------------------------------------------------",
        "RECENT AUDIT EVENTS (LATEST 25)",
    ]
    for e in events[:25]:
        ts = e.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        lines.append(
            f"#{e.id} [{ts}] {e.action or e.event_type} | {e.agent_id or e.actor or 'sys'} -> {e.tool or '-'} | {e.event_hash[:12]}"
        )

    # Paginate cleanly into standard US Letter PDF pages
    per_page = 46
    pages_lines = [lines[i : i + per_page] for i in range(0, len(lines), per_page)] or [["(Empty report)"]]

    objects: list[bytes] = []

    def add_obj(data: bytes) -> int:
        objects.append(data)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    font_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_ids: list[int] = []
    for p_lines in pages_lines:
        stream_cmds = ["BT", "/F1 9 Tf", "40 755 Td", "14 TL"]
        for i, line in enumerate(p_lines):
            escaped = _pdf_escape(line[:98])
            if i == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
