from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status

from app.aws_layer.service import aws_service
from app.config import DEFAULT_ALLOWLIST

AUDIT_TABLE = "aegis_audit_log"
SETTINGS_TABLE = "aegis_settings"
ALLOWLIST_KEY = "target_allowlist"
GENESIS_HASH = "0" * 64
SHELL_META_RE = re.compile(r"[;&|`$<>\\]")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_allowlist() -> list[str]:
    item = aws_service.ddb_get(SETTINGS_TABLE, ALLOWLIST_KEY)
    if item and isinstance(item.get("entries"), list):
        return item["entries"]
    aws_service.ddb_put(SETTINGS_TABLE, ALLOWLIST_KEY, {"key": ALLOWLIST_KEY, "entries": DEFAULT_ALLOWLIST})
    return list(DEFAULT_ALLOWLIST)


def set_allowlist(entries: list[str], actor: str) -> list[str]:
    cleaned: list[str] = []
    for raw in entries:
        val = raw.strip()
        if not val:
            continue
        if SHELL_META_RE.search(val):
            raise HTTPException(status_code=400, detail=f"Invalid characters in allowlist entry: {val}")
        if val.lower() == "localhost":
            cleaned.append("localhost")
            continue
        try:
            net = ipaddress.ip_network(val, strict=False)
            if net.prefixlen == 0:
                raise HTTPException(
                    status_code=400,
                    detail=f"Overly broad CIDR '{val}' (prefix length /0) is forbidden by security guardrails.",
                )
            cleaned.append(str(net))
        except ValueError:
            if re.match(r"^\*\.[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$", val):
                cleaned.append(val.lower())
            elif re.match(r"^[a-zA-Z0-9.-]+$", val):
                cleaned.append(val.lower())
            else:
                raise HTTPException(status_code=400, detail=f"Invalid CIDR or hostname: {val}")
    deduped = list(dict.fromkeys(cleaned))
    aws_service.ddb_put(
        SETTINGS_TABLE,
        ALLOWLIST_KEY,
        {"key": ALLOWLIST_KEY, "entries": deduped, "updated_by": actor},
    )
    return deduped


def validate_target_scope(target: str, allowlist: list[str] | None = None) -> str:
    """Strictly validates that a target IP/CIDR/hostname is well-formed and inside the approved allowlist."""
    val = (target or "").strip()
    if not val:
        raise HTTPException(status_code=400, detail="Target cannot be empty.")
    if SHELL_META_RE.search(val) or " " in val:
        raise HTTPException(
            status_code=400,
            detail="Security guardrail blocked target: forbidden shell metacharacters detected.",
        )

    scope = allowlist if allowlist is not None else get_allowlist()
    if val.lower() == "localhost":
        if "localhost" in [s.lower() for s in scope] or "127.0.0.1/32" in scope:
            return "127.0.0.1"
        raise HTTPException(status_code=403, detail=f"Target '{val}' is outside the authorized allowlist.")

    # Check if IP or CIDR
    target_net = None
    try:
        target_net = ipaddress.ip_network(val, strict=False)
    except ValueError:
        pass

    if target_net is not None:
        for entry in scope:
            if entry.lower() == "localhost":
                continue
            try:
                allowed_net = ipaddress.ip_network(entry, strict=False)
                if target_net.version == allowed_net.version and target_net.subnet_of(allowed_net):
                    return val
            except ValueError:
                continue
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target scope violation: '{val}' is outside authorized allowlist {scope}.",
        )

    # Hostname validation
    if not re.match(r"^[a-zA-Z0-9.-]+$", val):
        raise HTTPException(status_code=400, detail=f"Invalid hostname format: '{val}'.")
    if val.lower() in [s.lower() for s in scope]:
        return val.lower()
    for entry in scope:
        if entry.startswith("*.") and val.lower().endswith(entry[1:].lower()):
            return val.lower()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Target scope violation: hostname '{val}' is not in authorized allowlist.",
    )


class AuditLogger:
    """O(1)-write hash-chained immutable audit log backed by DynamoDB table aegis_audit_log."""

    HEAD_KEY = "audit_head"

    def __init__(self) -> None:
        self._lock = threading.RLock()

    @staticmethod
    def _compute_hash(prev_hash: str, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()

    def _get_head(self) -> tuple[int, str]:
        head = aws_service.ddb_get(SETTINGS_TABLE, self.HEAD_KEY)
        if head and isinstance(head.get("seq"), int) and head.get("latest_hash"):
            return head["seq"], head["latest_hash"]
        # Bootstrap head pointer once from existing audit table if present
        existing = aws_service.ddb_scan(AUDIT_TABLE, limit=1_000_000, ascending=True)
        if existing:
            existing.sort(key=lambda e: e.get("seq", 0))
            last = existing[-1]
            seq, latest_hash = int(last.get("seq", len(existing))), last["entry_hash"]
        else:
            seq, latest_hash = 0, GENESIS_HASH
        aws_service.ddb_put(SETTINGS_TABLE, self.HEAD_KEY, {"key": self.HEAD_KEY, "seq": seq, "latest_hash": latest_hash})
        return seq, latest_hash

    def record(
        self,
        actor: str,
        role: str,
        action: str,
        resource: str,
        outcome: str = "SUCCESS",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            prev_seq, prev_hash = self._get_head()
            seq = prev_seq + 1
            entry_id = f"aud-{seq:06d}-{uuid.uuid4().hex[:6]}"
            timestamp = _utc_now()
            body = {
                "entry_id": entry_id,
                "seq": seq,
                "timestamp": timestamp,
                "actor": actor,
                "role": role,
                "action": action,
                "resource": resource,
                "outcome": outcome,
                "details": details or {},
                "prev_hash": prev_hash,
            }
            entry_hash = self._compute_hash(prev_hash, body)
            record = {**body, "entry_hash": entry_hash, "created_at": f"{seq:010d}-{timestamp}"}
            aws_service.ddb_put(AUDIT_TABLE, entry_id, record)
            aws_service.ddb_put(SETTINGS_TABLE, self.HEAD_KEY, {"key": self.HEAD_KEY, "seq": seq, "latest_hash": entry_hash})
            return record

    def list_entries(self, limit: int = 200) -> list[dict[str, Any]]:
        entries = aws_service.ddb_scan(AUDIT_TABLE, limit=limit, ascending=False)
        entries.sort(key=lambda e: e.get("seq", 0), reverse=True)
        return entries

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            entries = aws_service.ddb_scan(AUDIT_TABLE, limit=1_000_000, ascending=True)
            entries.sort(key=lambda e: e.get("seq", 0))
            expected_prev = GENESIS_HASH
            for entry in entries:
                body = {
                    "entry_id": entry["entry_id"],
                    "seq": entry["seq"],
                    "timestamp": entry["timestamp"],
                    "actor": entry["actor"],
                    "role": entry["role"],
                    "action": entry["action"],
                    "resource": entry["resource"],
                    "outcome": entry["outcome"],
                    "details": entry.get("details", {}),
                    "prev_hash": entry["prev_hash"],
                }
                if entry["prev_hash"] != expected_prev:
                    return {
                        "valid": False,
                        "checked_entries": entry["seq"],
                        "broken_at": entry["entry_id"],
                        "reason": "prev_hash linkage mismatch",
                        "latest_hash": expected_prev,
                    }
                computed = self._compute_hash(expected_prev, body)
                if entry["entry_hash"] != computed:
                    return {
                        "valid": False,
                        "checked_entries": entry["seq"],
                        "broken_at": entry["entry_id"],
                        "reason": "SHA-256 entry_hash tampered",
                        "latest_hash": expected_prev,
                    }
                expected_prev = entry["entry_hash"]
            return {
                "valid": True,
                "checked_entries": len(entries),
                "broken_at": None,
                "reason": "All hash links verified intact",
                "latest_hash": expected_prev,
            }


audit_logger = AuditLogger()
