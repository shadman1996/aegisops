from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect

from app.aws_layer.service import aws_service
from app.config import detect_capabilities
from app.realtime import event_bus
from app.security.auth import decode_access_token, get_current_user
from app.security.guardrails import audit_logger
from app.tools.ids_suricata_snort import list_alerts, list_rules
from app.tools.pcap_wireshark import list_pcaps
from app.tools.scanner_nmap import list_scans
from app.tools.siem_kibana import get_aggregations
from app.tools.validation_metasploit import APPROVALS_TABLE

router = APIRouter(tags=["overview"])


@router.get("/health")
def health() -> dict[str, Any]:
    caps = detect_capabilities()
    return {
        "status": "ok",
        "service": "AegisOps Unified SecOps & SOAR Control Plane",
        "aws_mode": caps["aws_mode"],
        "capabilities": caps,
    }


@router.get("/api/overview")
def overview(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    alerts = list_alerts()
    rules = list_rules()
    pcaps = list_pcaps()
    scans = list_scans()
    approvals = aws_service.ddb_scan(APPROVALS_TABLE, limit=100, ascending=False)
    ec2 = aws_service.ec2_list()
    aws_stat = aws_service.status()
    aggs = get_aggregations()
    chain = audit_logger.verify_chain()

    return {
        "metrics": {
            "open_alerts": sum(1 for a in alerts if a.get("status") in ("NEW", "IN_PROGRESS", "ESCALATED")),
            "critical_alerts": sum(1 for a in alerts if a.get("severity") == "CRITICAL" and a.get("status") != "RESOLVED"),
            "active_rules": sum(1 for r in rules if r.get("enabled")),
            "total_rules": len(rules),
            "pcaps_stored": len(pcaps),
            "scans_completed": len(scans),
            "pending_approvals": sum(1 for a in approvals if a.get("status") == "PENDING"),
            "ec2_running": sum(1 for i in ec2 if i.get("state") == "running"),
            "ec2_quarantined": sum(1 for i in ec2 if i.get("state") == "quarantined"),
            "s3_evidence_objects": aws_stat["services"]["s3"]["object_count"],
            "siem_events_indexed": aggs["total"],
        },
        "audit_integrity": chain,
        "capabilities": detect_capabilities(),
        "aws_status": aws_stat,
        "recent_alerts": alerts[:6],
        "ec2_fleet": ec2,
        "siem_aggregations": aggs,
    }


@router.websocket("/api/ws/events")
async def websocket_events(websocket: WebSocket, token: str = "") -> None:
    try:
        payload = decode_access_token(token)
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    queue = event_bus.subscribe()
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "user": payload.get("sub"),
                "role": payload.get("role"),
            }
        )
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=20.0)
                await websocket.send_json(event)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        event_bus.unsubscribe(queue)
