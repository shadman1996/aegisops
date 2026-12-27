from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from pydantic import BaseModel

from app.security.auth import get_current_user, require_roles
from app.security.guardrails import audit_logger
from app.tools.ids_suricata_snort import (
    build_incident_report,
    create_rule,
    evaluate_pcap_with_rules,
    list_alerts,
    list_rules,
    toggle_rule,
    triage_alert,
)

router = APIRouter(prefix="/api/ids", tags=["ids-sguil"])


class CreateRuleRequest(BaseModel):
    raw: str
    engine: str = "suricata"
    severity: str = "HIGH"


class ToggleRuleRequest(BaseModel):
    enabled: bool


class TriageAlertRequest(BaseModel):
    status: str
    note: str = ""


@router.get("/rules")
def get_rules(engine: str | None = None, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"rules": list_rules(engine=engine)}


@router.post("/rules")
def add_rule(body: CreateRuleRequest, user: dict[str, Any] = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    rule = create_rule(body.raw, engine=body.engine, severity=body.severity, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="CREATE_IDS_RULE",
        resource=f"{rule['engine']}:sid:{rule['sid']}",
        outcome="SUCCESS",
    )
    return {"rule": rule}


@router.patch("/rules/{rule_id}")
def patch_rule(
    rule_id: str,
    body: ToggleRuleRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    rule = toggle_rule(rule_id, enabled=body.enabled, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="TOGGLE_IDS_RULE",
        resource=f"rule:{rule_id}",
        outcome="SUCCESS",
        details={"enabled": body.enabled},
    )
    return {"rule": rule}


@router.post("/evaluate/{pcap_id}")
def evaluate_pcap(pcap_id: str, user: dict[str, Any] = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    res = evaluate_pcap_with_rules(pcap_id, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="EVALUATE_PCAP_IDS",
        resource=f"pcap:{pcap_id}",
        outcome="SUCCESS",
        details={"alerts_generated": res["alerts_generated"]},
    )
    return res


@router.get("/alerts")
def get_alerts(
    status: str | None = None,
    engine: str | None = None,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return {"alerts": list_alerts(status_filter=status, engine=engine)}


@router.patch("/alerts/{alert_id}/triage")
def update_triage(
    alert_id: str,
    body: TriageAlertRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    alert = triage_alert(alert_id, new_status=body.status, note=body.note, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="TRIAGE_ALERT",
        resource=f"alert:{alert_id}",
        outcome="SUCCESS",
        details={"status": body.status},
    )
    return {"alert": alert}


@router.get("/alerts/{alert_id}/report")
def export_incident_report(
    alert_id: str,
    format: str = "markdown",
    user: dict[str, Any] = Depends(get_current_user),
):
    report = build_incident_report(alert_id)
    if format.lower() == "json":
        return report["json"]
    return Response(
        content=report["markdown"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="incident_{alert_id}.md"'},
    )
