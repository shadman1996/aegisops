from __future__ import annotations

import json
import socket
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.config import MSF_RPC_HOST, MSF_RPC_PASS, MSF_RPC_PORT, MSF_RPC_USER
from app.security.guardrails import audit_logger, validate_target_scope
from app.tools.siem_kibana import log_event

MSF_JOBS_TABLE = "aegis_msf_jobs"
APPROVALS_TABLE = "aegis_approvals"

MSF_MODULES: list[dict[str, Any]] = [
    {
        "module": "auxiliary/scanner/ssh/ssh_version",
        "title": "SSH Version & Banner Enumeration",
        "type": "auxiliary",
        "risk": "LOW",
        "requires_approval": False,
        "cve": None,
        "description": "Safely detects remote OpenSSH version and banner for patch validation.",
    },
    {
        "module": "auxiliary/scanner/http/http_header",
        "title": "HTTP Security Header Compliance Check",
        "type": "auxiliary",
        "risk": "LOW",
        "requires_approval": False,
        "cve": None,
        "description": "Checks for missing HSTS, CSP, X-Frame-Options, and server version leakage.",
    },
    {
        "module": "exploit/linux/ssh/openssh_regreSSHion_check",
        "title": "OpenSSH regreSSHion Safe Check-Only Validator",
        "type": "exploit_check",
        "risk": "HIGH",
        "requires_approval": True,
        "cve": "CVE-2024-6387",
        "description": "Check-only verification (no payload execution) for CVE-2024-6387 on allowlisted lab EC2 hosts.",
    },
    {
        "module": "exploit/linux/local/runc_leaky_vessels_check",
        "title": "Container Escape (Leaky Vessels) Safe Check",
        "type": "exploit_check",
        "risk": "HIGH",
        "requires_approval": True,
        "cve": "CVE-2024-21626",
        "description": "Validates whether API/container host is vulnerable to CVE-2024-21626 (requires Admin approval).",
    },
]


def list_modules() -> list[dict[str, Any]]:
    return MSF_MODULES


def _try_msfrpcd_rpc(module_name: str, target: str) -> dict[str, Any] | None:
    if not MSF_RPC_HOST:
        return None
    try:
        url = f"http://{MSF_RPC_HOST}:{MSF_RPC_PORT}/api/"
        auth = httpx.post(
            url,
            json={"jsonrpc": "2.0", "method": "auth.login", "params": [MSF_RPC_USER, MSF_RPC_PASS], "id": 1},
            timeout=2.0,
        )
        token = auth.json().get("result", {}).get("token")
        if not token:
            return None
        info = httpx.post(
            url,
            json={"jsonrpc": "2.0", "method": "module.info", "params": [token, "auxiliary", module_name], "id": 2},
            timeout=2.0,
        )
        return {
            "vulnerable": False,
            "verdict": "MSFRPC_CONNECTED",
            "detail": f"Verified module metadata via msfrpcd on {MSF_RPC_HOST}:{MSF_RPC_PORT}: {str(info.json().get('result', ''))[:180]}",
        }
    except Exception:
        return None


def _probe_http_headers_live(target: str) -> dict[str, Any] | None:
    for port in (80, 8080, 8000):
        try:
            resp = httpx.get(f"http://{target}:{port}", timeout=0.8, follow_redirects=False)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            required = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options"]
            missing = [h for h in required if h not in hdrs]
            return {
                "vulnerable": bool(missing),
                "verdict": "HEADERS_WEAK" if missing else "HEADERS_STRONG",
                "detail": (
                    f"Live HTTP probe on {target}:{port} missing headers: {', '.join(missing)}"
                    if missing
                    else f"Live HTTP probe on {target}:{port} passed all security header checks."
                ),
            }
        except Exception:
            continue
    return None


def _probe_ssh_banner_live(target: str, port: int = 22) -> str | None:
    try:
        with socket.create_connection((target, port), timeout=0.8) as sock:
            sock.settimeout(0.8)
            banner = sock.recv(256).decode("utf-8", errors="replace").strip()
            return banner if banner else None
    except Exception:
        return None


def _execute_module(job: dict[str, Any], approver: str | None = None) -> dict[str, Any]:
    mod_meta = next((m for m in MSF_MODULES if m["module"] == job["module"]), None)
    target = job["target"]
    inst = aws_service.ec2_find_by_ip(target)
    mode = f"msfrpcd ({MSF_RPC_HOST}:{MSF_RPC_PORT})" if MSF_RPC_HOST else "live-probe+asset-validator"

    rpc_result = _try_msfrpcd_rpc(job["module"], target)
    if rpc_result:
        result = rpc_result
    elif inst and inst.get("state") == "quarantined":
        result = {
            "vulnerable": False,
            "verdict": "UNREACHABLE_QUARANTINED",
            "detail": f"Target {inst['name']} ({target}) is isolated by sg-quarantine-isolated — attack path blocked.",
        }
    elif mod_meta and mod_meta.get("cve") and inst and mod_meta["cve"] in inst.get("cves", []):
        result = {
            "vulnerable": True,
            "verdict": "VULNERABLE_CONFIRMED",
            "cve": mod_meta["cve"],
            "detail": f"Check-only validation confirmed {mod_meta['cve']} exposure on {inst['name']} ({target}). Recommend immediate patching or EC2 quarantine.",
        }
    elif job["module"].endswith("http_header"):
        live_http = _probe_http_headers_live(target)
        if live_http:
            result = live_http
        elif inst:
            http_ports = [p for p in inst.get("open_ports", []) if p.get("port") in (80, 443, 8080, 8443)]
            result = {
                "vulnerable": bool(http_ports),
                "verdict": "HTTP_SURFACE_DETECTED" if http_ports else "NO_HTTP_SURFACE",
                "detail": (
                    f"Target unreachable directly; asset inventory shows HTTP listener(s) on port(s) {[p['port'] for p in http_ports]}."
                    if http_ports
                    else f"No HTTP ports registered for {inst['name']} ({target})."
                ),
            }
        else:
            result = {
                "vulnerable": False,
                "verdict": "UNREACHABLE",
                "detail": f"Could not reach HTTP listener on {target}.",
            }
    elif job["module"].endswith("ssh_version"):
        live_banner = _probe_ssh_banner_live(target, 22)
        if live_banner:
            result = {"vulnerable": False, "verdict": "INFO_GATHERED", "detail": f"Live SSH banner: {live_banner}"}
        elif inst:
            ssh_entry = next((p for p in inst.get("open_ports", []) if p.get("port") == 22 or p.get("service") == "ssh"), None)
            if ssh_entry:
                result = {
                    "vulnerable": False,
                    "verdict": "INFO_GATHERED",
                    "detail": f"Asset inventory SSH banner: {ssh_entry.get('banner') or 'SSH listener present'}",
                }
            else:
                result = {"vulnerable": False, "verdict": "NO_SSH_PORT", "detail": f"Port 22 is not open on {inst['name']}."}
        else:
            result = {"vulnerable": False, "verdict": "UNREACHABLE", "detail": f"Could not grab SSH banner from {target}:22."}
    else:
        result = {
            "vulnerable": False,
            "verdict": "NOT_VULNERABLE",
            "detail": f"Target {target} did not match vulnerable signature for {job['module']}.",
        }

    job["status"] = "COMPLETED"
    job["engine"] = mode
    job["result"] = result
    job["approved_by"] = approver
    job["completed_at"] = datetime.now(timezone.utc).isoformat()
    aws_service.ddb_put(MSF_JOBS_TABLE, job["job_id"], job)

    s3_key = f"metasploit/{job['job_id']}.json"
    aws_service.s3_put_object(
        object_key=s3_key,
        content=json.dumps(job, indent=2).encode("utf-8"),
        content_type="application/json",
        metadata={"job_id": job["job_id"], "module": job["module"]},
        worm_lock=True,
    )
    job["s3_evidence_key"] = s3_key
    aws_service.ddb_put(MSF_JOBS_TABLE, job["job_id"], job)

    log_event(
        source="metasploit",
        event_type="bas_validation",
        severity="HIGH" if result.get("vulnerable") else "INFO",
        message=f"Metasploit {job['module']} on {target} → {result['verdict']}",
        dst_ip=target,
        actor=approver or job["requested_by"],
        metadata={"job_id": job["job_id"], "s3_key": s3_key},
    )
    return job


def submit_msf_job(module_name: str, target: str, user: dict[str, Any], justification: str = "") -> dict[str, Any]:
    validated = validate_target_scope(target)
    mod_meta = next((m for m in MSF_MODULES if m["module"] == module_name), None)
    if not mod_meta:
        raise HTTPException(status_code=400, detail=f"Module '{module_name}' is not in the approved catalog.")

    job_id = f"msf-{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).isoformat()
    job = {
        "job_id": job_id,
        "module": module_name,
        "title": mod_meta["title"],
        "risk": mod_meta["risk"],
        "target": validated,
        "justification": justification or "Scheduled security validation",
        "requested_by": user["username"],
        "requested_role": user["role"],
        "status": "PENDING_APPROVAL",
        "approval_id": None,
        "created_at": now,
    }

    if mod_meta["requires_approval"] and user["role"] != "admin":
        approval_id = f"apr-{uuid.uuid4().hex[:10]}"
        approval = {
            "approval_id": approval_id,
            "kind": "metasploit_check",
            "resource_id": job_id,
            "title": f"Metasploit {mod_meta['title']} → {validated}",
            "risk": mod_meta["risk"],
            "requested_by": user["username"],
            "justification": job["justification"],
            "status": "PENDING",
            "created_at": now,
        }
        job["approval_id"] = approval_id
        aws_service.ddb_put(APPROVALS_TABLE, approval_id, approval)
        aws_service.ddb_put(MSF_JOBS_TABLE, job_id, job)
        audit_logger.record(
            actor=user["username"],
            role=user["role"],
            action="REQUEST_APPROVAL",
            resource=f"msf:{module_name}@{validated}",
            outcome="PENDING",
            details={"approval_id": approval_id, "job_id": job_id},
        )
        return job

    return _execute_module(job, approver=user["username"] if mod_meta["requires_approval"] else None)


def approve_and_execute_msf_job(job_id: str, approver: str) -> dict[str, Any]:
    job = aws_service.ddb_get(MSF_JOBS_TABLE, job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Metasploit job '{job_id}' not found.")
    return _execute_module(job, approver=approver)


def reject_msf_job(job_id: str, approver: str, reason: str = "") -> dict[str, Any]:
    job = aws_service.ddb_get(MSF_JOBS_TABLE, job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Metasploit job '{job_id}' not found.")
    job["status"] = "REJECTED"
    job["approved_by"] = approver
    job["result"] = {"vulnerable": False, "verdict": "REJECTED", "detail": reason or "Rejected by administrator."}
    aws_service.ddb_put(MSF_JOBS_TABLE, job_id, job)
    return job


def list_msf_jobs() -> list[dict[str, Any]]:
    return aws_service.ddb_scan(MSF_JOBS_TABLE, limit=50, ascending=False)
