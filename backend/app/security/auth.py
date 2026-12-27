from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import deque
from typing import Any, Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.aws_layer.service import aws_service
from app.config import (
    AEGIS_ADMIN_PASSWORD,
    AEGIS_ANALYST_PASSWORD,
    AEGIS_AUDITOR_PASSWORD,
    AEGIS_DEMO_MODE,
    AEGIS_SECRET_KEY,
    JWT_EXPIRE_MINUTES,
)

ROLE_DEFAULT_PERMISSIONS: dict[str, list[str]] = {
    "admin": [
        "read:*",
        "write:rules",
        "write:pcap",
        "run:scans",
        "run:crypto",
        "run:ipsec",
        "run:soar",
        "quarantine:ec2",
        "approve:high_risk",
        "write:allowlist",
        "manage:users",
        "manage:assets",
        "manage:playbooks",
    ],
    "analyst": [
        "read:*",
        "write:rules",
        "write:pcap",
        "run:scans",
        "run:crypto",
        "run:ipsec",
        "request:high_risk",
        "triage:alerts",
    ],
    "auditor": ["read:*", "verify:audit"],
}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")

USERS_TABLE = "aegis_users"
REVOKED_TOKENS_TABLE = "aegis_revoked_tokens"
bearer_scheme = HTTPBearer(auto_error=False)


class LoginRateLimiter:
    """Thread-safe sliding-window login rate limiter keyed by (username, client_ip)."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300, lockout_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._lock = threading.RLock()
        self._failures: dict[tuple[str, str], deque[float]] = {}
        self._lockouts: dict[tuple[str, str], float] = {}

    def _key(self, username: str, client_ip: str) -> tuple[str, str]:
        return ((username or "").strip().lower(), (client_ip or "unknown").strip())

    def check_allowed(self, username: str, client_ip: str) -> None:
        now = time.time()
        key = self._key(username, client_ip)
        with self._lock:
            locked_until = self._lockouts.get(key)
            if locked_until and locked_until > now:
                retry_after = max(1, int(locked_until - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many failed login attempts. Try again in {retry_after}s.",
                    headers={"Retry-After": str(retry_after)},
                )
            elif locked_until and locked_until <= now:
                self._lockouts.pop(key, None)
                self._failures.pop(key, None)

    def record_failure(self, username: str, client_ip: str) -> bool:
        now = time.time()
        key = self._key(username, client_ip)
        with self._lock:
            dq = self._failures.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.max_attempts:
                self._lockouts[key] = now + self.lockout_seconds
                dq.clear()
                return True
            return False

    def reset(self, username: str, client_ip: str) -> None:
        key = self._key(username, client_ip)
        with self._lock:
            self._failures.pop(key, None)
            self._lockouts.pop(key, None)


login_rate_limiter = LoginRateLimiter()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt_val}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_val, expected_hex = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        actual = hash_password(password, salt_val).split("$", 2)[2]
        return hmac.compare_digest(actual, expected_hex)
    except Exception:
        return False


def create_access_token(username: str, role: str, full_name: str) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "jti": secrets.token_hex(16),
        "sub": username,
        "role": role,
        "name": full_name,
        "iat": now,
        "exp": now + (JWT_EXPIRE_MINUTES * 60),
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(AEGIS_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def is_token_revoked(jti: str | None) -> bool:
    if not jti:
        return False
    return aws_service.ddb_get(REVOKED_TOKENS_TABLE, jti) is not None


def revoke_token(token: str) -> dict[str, Any]:
    payload = decode_access_token(token)
    jti = payload.get("jti")
    if jti:
        aws_service.ddb_put(
            REVOKED_TOKENS_TABLE,
            jti,
            {
                "jti": jti,
                "sub": payload.get("sub"),
                "exp": payload.get("exp"),
                "revoked_at": int(time.time()),
            },
        )
    return payload


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token structure")
        h_b64, p_b64, s_b64 = parts
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(AEGIS_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_encode(expected_sig), s_b64):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        if is_token_revoked(payload.get("jti")):
            raise ValueError("Token has been revoked")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {exc}",
        ) from exc


def seed_default_users() -> None:
    defaults: list[dict[str, Any]] = []
    if AEGIS_ADMIN_PASSWORD:
        defaults.append(
            {
                "username": "admin",
                "password": AEGIS_ADMIN_PASSWORD,
                "role": "admin",
                "full_name": "Elena Vance (SecOps Admin)",
            }
        )
    if AEGIS_DEMO_MODE and AEGIS_ANALYST_PASSWORD:
        defaults.append(
            {
                "username": "analyst",
                "password": AEGIS_ANALYST_PASSWORD,
                "role": "analyst",
                "full_name": "Marcus Chen (SOC Analyst)",
            }
        )
    if AEGIS_DEMO_MODE and AEGIS_AUDITOR_PASSWORD:
        defaults.append(
            {
                "username": "auditor",
                "password": AEGIS_AUDITOR_PASSWORD,
                "role": "auditor",
                "full_name": "Priya Patel (Compliance Auditor)",
            }
        )
    for u in defaults:
        if not aws_service.ddb_get(USERS_TABLE, u["username"]):
            aws_service.ddb_put(
                USERS_TABLE,
                u["username"],
                {
                    "username": u["username"],
                    "password_hash": hash_password(u["password"]),
                    "role": u["role"],
                    "full_name": u["full_name"],
                    "permissions": ROLE_DEFAULT_PERMISSIONS[u["role"]],
                    "mfa_enabled": True,
                },
            )


def get_auth_config() -> dict[str, Any]:
    demo_accounts: list[dict[str, str]] = []
    if AEGIS_DEMO_MODE:
        if AEGIS_ADMIN_PASSWORD:
            demo_accounts.append({"username": "admin", "password": AEGIS_ADMIN_PASSWORD, "role": "admin", "label": "Full + Approve"})
        if AEGIS_ANALYST_PASSWORD:
            demo_accounts.append({"username": "analyst", "password": AEGIS_ANALYST_PASSWORD, "role": "analyst", "label": "Ops + Request"})
        if AEGIS_AUDITOR_PASSWORD:
            demo_accounts.append({"username": "auditor", "password": AEGIS_AUDITOR_PASSWORD, "role": "auditor", "label": "Read-Only"})
    return {"demo_mode": AEGIS_DEMO_MODE, "demo_accounts": demo_accounts}


def create_user(username: str, password: str, role: str, full_name: str) -> dict[str, Any]:
    uname = (username or "").strip().lower()
    if not USERNAME_RE.match(uname):
        raise HTTPException(status_code=400, detail="Username must be 3-32 chars (letters, digits, ., _, -).")
    if len(password or "") < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    r = (role or "").strip().lower()
    if r not in ROLE_DEFAULT_PERMISSIONS:
        raise HTTPException(status_code=400, detail=f"Invalid role '{role}'. Choose from {list(ROLE_DEFAULT_PERMISSIONS.keys())}.")
    if aws_service.ddb_get(USERS_TABLE, uname):
        raise HTTPException(status_code=409, detail=f"User '{uname}' already exists.")
    record = {
        "username": uname,
        "password_hash": hash_password(password),
        "role": r,
        "full_name": (full_name or uname).strip(),
        "permissions": ROLE_DEFAULT_PERMISSIONS[r],
        "mfa_enabled": True,
    }
    aws_service.ddb_put(USERS_TABLE, uname, record)
    return {
        "username": uname,
        "role": r,
        "full_name": record["full_name"],
        "permissions": record["permissions"],
        "mfa_enabled": True,
    }


def delete_user(username: str, actor: str) -> bool:
    uname = (username or "").strip().lower()
    if uname == actor.lower():
        raise HTTPException(status_code=400, detail="Cannot delete your own active account.")
    if not aws_service.ddb_get(USERS_TABLE, uname):
        raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")
    return aws_service.ddb_delete(USERS_TABLE, uname)


def change_password(username: str, current_password: str, new_password: str) -> None:
    if len(new_password or "") < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters.")
    user = aws_service.ddb_get(USERS_TABLE, username.strip().lower())
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if not verify_password(current_password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    user["password_hash"] = hash_password(new_password)
    aws_service.ddb_put(USERS_TABLE, user["username"], user)


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    user = aws_service.ddb_get(USERS_TABLE, username.strip().lower())
    if not user:
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return {
        "username": user["username"],
        "role": user["role"],
        "full_name": user["full_name"],
        "permissions": user.get("permissions", []),
        "mfa_enabled": user.get("mfa_enabled", True),
    }


def list_public_users() -> list[dict[str, Any]]:
    users = aws_service.ddb_scan(USERS_TABLE, ascending=True)
    return [
        {
            "username": u["username"],
            "role": u["role"],
            "full_name": u["full_name"],
            "permissions": u.get("permissions", []),
            "mfa_enabled": u.get("mfa_enabled", True),
        }
        for u in users
    ]


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide Bearer token.",
        )
    payload = decode_access_token(credentials.credentials)
    user = aws_service.ddb_get(USERS_TABLE, payload["sub"])
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")
    return {
        "username": user["username"],
        "role": user["role"],
        "full_name": user["full_name"],
        "permissions": user.get("permissions", []),
    }


def require_roles(*allowed_roles: str) -> Callable[..., dict[str, Any]]:
    def _dep(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"RBAC denied: role '{user['role']}' requires one of {list(allowed_roles)}.",
            )
        return user

    return _dep
