from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .tokens import sign_webhook_payload

logger = logging.getLogger("averoft_gate.webhooks")


async def send_webhook_notification(
    webhook_url: str | None,
    webhook_secret: str | None,
    event_type: str,
    payload: dict[str, Any],
) -> None:
    if not webhook_url:
        return
    body = json.dumps({"event": event_type, "data": payload}, default=str).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-Averoft-Gate-Event": event_type}
    if webhook_secret:
        headers["X-Averoft-Gate-Signature"] = sign_webhook_payload(webhook_secret, body)
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(webhook_url, content=body, headers=headers)
    except Exception as exc:  # pragma: no cover - best-effort notification
        logger.warning("Webhook delivery failed (%s): %s", event_type, exc)


async def forward_to_siem(
    siem_url: str | None,
    siem_secret: str | None,
    event_dict: dict[str, Any],
) -> None:
    if not siem_url:
        return
    body = json.dumps(event_dict, default=str).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-Averoft-Gate-Sink": "siem-audit"}
    if siem_secret:
        headers["X-Averoft-Gate-Signature"] = sign_webhook_payload(siem_secret, body)
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(siem_url, content=body, headers=headers)
    except Exception as exc:  # pragma: no cover - best-effort SIEM export
        logger.warning("SIEM forwarding failed: %s", exc)
