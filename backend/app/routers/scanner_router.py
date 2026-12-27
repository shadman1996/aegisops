from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.security.auth import get_current_user, require_roles
from app.security.guardrails import audit_logger
from app.tools.scanner_nmap import SCAN_PROFILES, get_topology, list_scans, run_nmap_scan
from app.tools.validation_metasploit import list_modules, list_msf_jobs, submit_msf_job

router = APIRouter(prefix="/api/scanner", tags=["nmap-metasploit"])


class NmapScanRequest(BaseModel):
    target: str
    profile: str = "service_version"


class MsfJobRequest(BaseModel):
    module: str
    target: str
    justification: str = ""


@router.get("/nmap")
def get_scans(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "profiles": [{"id": k, "label": v["label"]} for k, v in SCAN_PROFILES.items()],
        "scans": list_scans(),
    }


@router.post("/nmap")
def trigger_scan(
    body: NmapScanRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    scan = run_nmap_scan(body.target, profile=body.profile, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="RUN_NMAP_SCAN",
        resource=f"target:{scan['target']}",
        outcome="SUCCESS",
        details={"scan_id": scan["scan_id"], "profile": body.profile, "open_ports": scan["total_open_ports"]},
    )
    return {"scan": scan}


@router.get("/topology")
def topology(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return get_topology()


@router.get("/metasploit/modules")
def msf_modules(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"modules": list_modules()}


@router.get("/metasploit/jobs")
def msf_jobs(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"jobs": list_msf_jobs()}


@router.post("/metasploit/jobs")
def create_msf_job(
    body: MsfJobRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    job = submit_msf_job(body.module, body.target, user=user, justification=body.justification)
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="SUBMIT_MSF_JOB",
        resource=f"msf:{body.module}@{job['target']}",
        outcome=job["status"],
        details={"job_id": job["job_id"]},
    )
    return {"job": job}
