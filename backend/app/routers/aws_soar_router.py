from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel

from app.aws_layer.service import aws_service
from app.security.auth import get_current_user, require_roles
from app.security.guardrails import audit_logger, validate_target_scope
from app.tools.siem_kibana import log_event
from app.tools.soar_playbooks import (
    STEP_ACTION_CATALOG,
    create_playbook_definition,
    delete_playbook_definition,
    list_playbook_definitions,
    list_playbook_jobs,
    run_playbook,
)

router = APIRouter(prefix="/api/aws", tags=["aws-soar"])


class QuarantineRequest(BaseModel):
    reason: str = "Manual containment by SecOps"


class CreateEc2Request(BaseModel):
    name: str
    private_ip: str
    instance_type: str = "t3.medium"
    os: str = "Ubuntu 24.04 LTS"
    security_groups: list[str] = ["sg-internal-mgmt"]
    open_ports: list[dict[str, Any]] = []
    tags: dict[str, str] = {"ManagedBy": "AegisOps"}
    cves: list[str] = []
    tls_profile: dict[str, Any] | None = None


class PlaybookRequest(BaseModel):
    playbook: str
    params: dict[str, Any] = {}


class CreatePlaybookRequest(BaseModel):
    name: str
    description: str = ""
    steps: list[dict[str, str]]


@router.get("/status")
def status(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return aws_service.status()


@router.get("/ec2")
def list_ec2(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"instances": aws_service.ec2_list()}


@router.post("/ec2")
def create_ec2(
    body: CreateEc2Request,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    validated_ip = validate_target_scope(body.private_ip)
    inst = aws_service.ec2_create(
        name=body.name,
        private_ip=validated_ip,
        instance_type=body.instance_type,
        os_name=body.os,
        security_groups=body.security_groups,
        open_ports=body.open_ports,
        tags=body.tags,
        cves=body.cves,
        tls_profile=body.tls_profile,
    )
    log_event(
        source="aws_soar",
        event_type="ec2_registered",
        severity="INFO",
        message=f"Registered EC2 asset {inst['name']} ({inst['private_ip']}) [{inst['instance_id']}]",
        dst_ip=inst["private_ip"],
        actor=user["username"],
    )
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="EC2_REGISTER",
        resource=f"ec2:{inst['instance_id']}",
        outcome="SUCCESS",
        details={"name": inst["name"], "ip": inst["private_ip"]},
    )
    return {"instance": inst}


@router.delete("/ec2/{instance_id}")
def delete_ec2(
    instance_id: str,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    deleted = aws_service.ec2_delete(instance_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"EC2 instance '{instance_id}' not found.")
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="EC2_DELETE",
        resource=f"ec2:{instance_id}",
        outcome="SUCCESS",
    )
    return {"deleted": instance_id}


@router.post("/ec2/{instance_id}/quarantine")
def quarantine_ec2(
    instance_id: str,
    body: QuarantineRequest,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    res = aws_service.ec2_quarantine(instance_id, reason=body.reason, actor=user["username"])
    if not res:
        raise HTTPException(status_code=404, detail=f"EC2 instance '{instance_id}' not found.")
    aws_service.lambda_record(
        "ec2_quarantine_handler",
        "SUCCESS",
        11,
        {"instance_id": instance_id, "reason": body.reason},
        {"after": res["after_security_groups"]},
    )
    log_event(
        source="aws_soar",
        event_type="ec2_quarantined",
        severity="HIGH",
        message=f"EC2 {res['instance']['name']} ({instance_id}) quarantined → sg-quarantine-isolated",
        dst_ip=res["instance"]["private_ip"],
        actor=user["username"],
    )
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="EC2_QUARANTINE",
        resource=f"ec2:{instance_id}",
        outcome="SUCCESS",
        details={"before": res["before_security_groups"], "after": res["after_security_groups"]},
    )
    return res


@router.post("/ec2/{instance_id}/release")
def release_ec2(
    instance_id: str,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    res = aws_service.ec2_release(instance_id, actor=user["username"])
    if not res:
        raise HTTPException(status_code=404, detail=f"EC2 instance '{instance_id}' not found.")
    log_event(
        source="aws_soar",
        event_type="ec2_released",
        severity="INFO",
        message=f"EC2 {res['instance']['name']} ({instance_id}) restored from quarantine",
        dst_ip=res["instance"]["private_ip"],
        actor=user["username"],
    )
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="EC2_RELEASE",
        resource=f"ec2:{instance_id}",
        outcome="SUCCESS",
        details={"restored": res["after_security_groups"]},
    )
    return res


@router.get("/sqs")
def sqs_info(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return aws_service.sqs_stats()


@router.post("/sqs/redrive")
def sqs_redrive(user: dict[str, Any] = Depends(require_roles("admin"))) -> dict[str, Any]:
    count = aws_service.sqs_redrive_dlq()
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="SQS_DLQ_REDRIVE",
        resource="sqs:aegis-security-dlq",
        outcome="SUCCESS",
        details={"redriven": count},
    )
    return {"redriven_messages": count}


@router.get("/s3")
def s3_list(prefix: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"bucket": aws_service.bucket, "objects": aws_service.s3_list_objects(prefix=prefix)}


@router.get("/s3/download/{object_key:path}")
def s3_download(object_key: str, user: dict[str, Any] = Depends(get_current_user)) -> Response:
    item = aws_service.s3_get_object(object_key)
    if not item:
        raise HTTPException(status_code=404, detail=f"S3 object '{object_key}' not found.")
    raw, meta = item
    filename = object_key.split("/")[-1]
    return Response(
        content=raw,
        media_type=meta.get("content_type", "application/octet-stream"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/dynamodb")
def ddb_tables(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"tables": aws_service.ddb_list_tables()}


@router.get("/dynamodb/{table_name}")
def ddb_scan(table_name: str, limit: int = 50, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    items = aws_service.ddb_scan(table_name, limit=limit, ascending=False)
    # Redact password hashes for security hygiene
    sanitized = []
    for it in items:
        copy = dict(it)
        if "password_hash" in copy:
            copy["password_hash"] = "***REDACTED***"
        sanitized.append(copy)
    return {"table_name": table_name, "count": len(sanitized), "items": sanitized}


@router.get("/lambda")
def lambda_info(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "functions": aws_service.lambda_list(),
        "invocations": aws_service.lambda_invocations(limit=30),
    }


@router.get("/playbooks")
def get_playbooks(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "available": list_playbook_definitions(),
        "step_catalog": STEP_ACTION_CATALOG,
        "history": list_playbook_jobs(),
    }


@router.post("/playbooks")
def create_playbook(
    body: CreatePlaybookRequest,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    pb = create_playbook_definition(body.name, body.description, body.steps, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="CREATE_SOAR_PLAYBOOK",
        resource=f"playbook:{pb['playbook_id']}",
        outcome="SUCCESS",
        details={"name": pb["name"], "steps": len(pb["steps"])},
    )
    return {"playbook": pb}


@router.delete("/playbooks/{playbook_id}")
def remove_playbook(
    playbook_id: str,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    delete_playbook_definition(playbook_id)
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="DELETE_SOAR_PLAYBOOK",
        resource=f"playbook:{playbook_id}",
        outcome="SUCCESS",
    )
    return {"deleted": playbook_id}


@router.post("/playbooks/run")
def execute_playbook(
    body: PlaybookRequest,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    job = run_playbook(body.playbook, body.params, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="RUN_SOAR_PLAYBOOK",
        resource=f"playbook:{body.playbook}",
        outcome="SUCCESS",
        details={"job_id": job["job_id"]},
    )
    return {"job": job}
