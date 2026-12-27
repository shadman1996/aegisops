from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.security.auth import get_current_user
from app.tools.siem_kibana import get_aggregations, search_logs

router = APIRouter(prefix="/api/siem", tags=["siem-kibana"])


@router.get("/search")
def siem_search(
    q: str = "",
    source: str | None = None,
    severity: str | None = None,
    limit: int = 200,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return search_logs(query=q, source=source, severity=severity, limit=limit)


@router.get("/aggregations")
def siem_aggs(q: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return get_aggregations(query=q)
