from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel

from app.aws_layer.service import aws_service
from app.security.auth import (
    authenticate_user,
    bearer_scheme,
    change_password,
    create_access_token,
    create_user,
    delete_user,
    get_auth_config,
    get_current_user,
    list_public_users,
    login_rate_limiter,
    require_roles,
    revoke_token,
)
from app.security.guardrails import audit_logger, get_allowlist, set_allowlist
from app.tools.validation_metasploit import (
    APPROVALS_TABLE,
    approve_and_execute_msf_job,
    reject_msf_job,
)

router = APIRouter(prefix="/api/auth", tags=["auth-access-control"])


class LoginRequest(BaseModel):
    username: str
    password: str


class AllowlistRequest(BaseModel):
    entries: list[str]


class ApprovalDecisionRequest(BaseModel):
    decision: str  # approve | reject
    reason: str = ""


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "analyst"
    full_name: str = ""


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.get("/config")
def auth_config() -> dict[str, Any]:
    return get_auth_config()


@router.post("/login")
def login(body: LoginRequest, request: Request) -> dict[str, Any]:
    client_ip = request.client.host if request.client else "unknown"
    try:
        login_rate_limiter.check_allowed(body.username, client_ip)
    except HTTPException:
        audit_logger.record(
            actor=body.username,
            role="anonymous",
            action="LOGIN_RATE_LIMITED",
            resource="auth",
            outcome="DENIED",
            details={"client_ip": client_ip},
        )
        raise

    user = authenticate_user(body.username, body.password)
    if not user:
        locked = login_rate_limiter.record_failure(body.username, client_ip)
        audit_logger.record(
            actor=body.username,
            role="anonymous",
            action="LOGIN_RATE_LIMITED" if locked else "LOGIN",
            resource="auth",
            outcome="DENIED",
            details={"reason": "Invalid credentials", "client_ip": client_ip, "locked_out": locked},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")
    login_rate_limiter.reset(body.username, client_ip)
    token = create_access_token(user["username"], user["role"], user["full_name"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="LOGIN",
        resource="auth",
        outcome="SUCCESS",
        details={"client_ip": client_ip},
    )
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if credentials and credentials.credentials:
        revoke_token(credentials.credentials)
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="LOGOUT",
        resource="auth",
        outcome="SUCCESS",
        details={"revoked": True},
    )
    return {"status": "logged_out", "token_revoked": True}


@router.get("/me")
def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return user


@router.get("/users")
def users(user: dict[str, Any] = Depends(require_roles("admin", "auditor", "analyst"))) -> dict[str, Any]:
    return {"users": list_public_users()}


@router.post("/users")
def add_user(body: CreateUserRequest, user: dict[str, Any] = Depends(require_roles("admin"))) -> dict[str, Any]:
    created = create_user(body.username, body.password, body.role, body.full_name)
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="CREATE_USER",
        resource=f"user:{created['username']}",
        outcome="SUCCESS",
        details={"role": created["role"]},
    )
    return {"user": created}


@router.delete("/users/{username}")
def remove_user(username: str, user: dict[str, Any] = Depends(require_roles("admin"))) -> dict[str, Any]:
    delete_user(username, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="DELETE_USER",
        resource=f"user:{username.lower()}",
        outcome="SUCCESS",
    )
    return {"deleted": username.lower()}


@router.post("/password")
def update_password(body: ChangePasswordRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    change_password(user["username"], body.current_password, body.new_password)
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="CHANGE_PASSWORD",
        resource=f"user:{user['username']}",
        outcome="SUCCESS",
    )
    return {"status": "password_updated"}


@router.get("/audit")
def list_audit(limit: int = 150, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"entries": audit_logger.list_entries(limit=limit)}


@router.get("/audit/verify")
def verify_audit(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return audit_logger.verify_chain()


@router.get("/allowlist")
def read_allowlist(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"entries": get_allowlist()}


@router.post("/allowlist")
def update_allowlist(body: AllowlistRequest, user: dict[str, Any] = Depends(require_roles("admin"))) -> dict[str, Any]:
    updated = set_allowlist(body.entries, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="UPDATE_ALLOWLIST",
        resource="guardrails:target_allowlist",
        outcome="SUCCESS",
        details={"entries": updated},
    )
    return {"entries": updated}


@router.get("/approvals")
def list_approvals(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"approvals": aws_service.ddb_scan(APPROVALS_TABLE, limit=100, ascending=False)}


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    apr = aws_service.ddb_get(APPROVALS_TABLE, approval_id)
    if not apr:
        raise HTTPException(status_code=404, detail=f"Approval '{approval_id}' not found.")
    if apr.get("status") != "PENDING":
        raise HTTPException(status_code=400, detail=f"Approval already decided: {apr.get('status')}")

    decision = body.decision.lower().strip()
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="decision must be 'approve' or 'reject'.")

    apr["status"] = "APPROVED" if decision == "approve" else "REJECTED"
    apr["decided_by"] = user["username"]
    apr["decision_reason"] = body.reason
    aws_service.ddb_put(APPROVALS_TABLE, approval_id, apr)

    job_result = None
    if apr.get("kind") == "metasploit_check":
        if decision == "approve":
            job_result = approve_and_execute_msf_job(apr["resource_id"], approver=user["username"])
        else:
            job_result = reject_msf_job(apr["resource_id"], approver=user["username"], reason=body.reason)

    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action=f"APPROVAL_{apr['status']}",
        resource=f"approval:{approval_id}",
        outcome="SUCCESS",
        details={"kind": apr.get("kind"), "resource_id": apr.get("resource_id"), "reason": body.reason},
    )
    return {"approval": apr, "job": job_result}
