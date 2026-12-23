from __future__ import annotations

import json
import logging
from typing import Any

import httpx

logger = logging.getLogger("averoft_gate.chatops")


def build_slack_approval_blocks(payload: dict[str, Any]) -> dict[str, Any]:
    approval_id = str(payload.get("approval_id", ""))
    agent_id = str(payload.get("agent_id", ""))
    tool = str(payload.get("tool", ""))
    severity = str(payload.get("severity", "high")).upper()
    reason = str(payload.get("reason", ""))
    roles = ", ".join(payload.get("required_roles") or ["approver"])
    args_preview = json.dumps(payload.get("arguments") or {}, indent=2)[:800]

    return {
        "text": f"[Averoft Gate] Approval Required ({severity}): {agent_id} -> {tool}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"Averoft Gate · Approval Required ({severity})"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Agent:*\n`{agent_id}`"},
                    {"type": "mrkdwn", "text": f"*Tool:*\n`{tool}`"},
                    {"type": "mrkdwn", "text": f"*Approval ID:*\n`{approval_id}`"},
                    {"type": "mrkdwn", "text": f"*Required Roles:*\n{roles}"},
                ],
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Reason:* {reason}\n```{args_preview}```"}},
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Approve"},
                        "style": "primary",
                        "action_id": "averoft_gate_approve",
                        "value": json.dumps({"approval_id": approval_id, "decision": "approve"}),
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Reject"},
                        "style": "danger",
                        "action_id": "averoft_gate_reject",
                        "value": json.dumps({"approval_id": approval_id, "decision": "reject"}),
                    },
                ],
            },
        ],
    }


def build_teams_adaptive_card(payload: dict[str, Any]) -> dict[str, Any]:
    approval_id = str(payload.get("approval_id", ""))
    agent_id = str(payload.get("agent_id", ""))
    tool = str(payload.get("tool", ""))
    severity = str(payload.get("severity", "high")).upper()
    reason = str(payload.get("reason", ""))
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": f"Averoft Gate · Approval Required ({severity})",
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Approval ID", "value": approval_id},
                                {"title": "Agent", "value": agent_id},
                                {"title": "Tool", "value": tool},
                                {"title": "Reason", "value": reason},
                            ],
                        },
                    ],
                },
            }
        ],
    }


async def send_chatops_approval(
    *,
    slack_webhook_url: str | None,
    teams_webhook_url: str | None,
    payload: dict[str, Any],
) -> None:
    if slack_webhook_url:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                await client.post(slack_webhook_url, json=build_slack_approval_blocks(payload))
        except Exception as exc:  # pragma: no cover
            logger.warning("Slack notification failed: %s", exc)
    if teams_webhook_url:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                await client.post(teams_webhook_url, json=build_teams_adaptive_card(payload))
        except Exception as exc:  # pragma: no cover
            logger.warning("Teams notification failed: %s", exc)
