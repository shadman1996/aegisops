from __future__ import annotations

import logging
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import httpx

from app.aws_layer.service import aws_service
from app.config import OPENSEARCH_URL
from app.realtime import event_bus

logger = logging.getLogger("aegisops.siem")
SIEM_TABLE = "aegis_siem_logs"
OPENSEARCH_INDEX = "aegis-siem"


def _opensearch_index_doc(doc: dict[str, Any]) -> None:
    if not OPENSEARCH_URL:
        return
    try:
        base = OPENSEARCH_URL.rstrip("/")
        httpx.post(f"{base}/{OPENSEARCH_INDEX}/_doc/{doc['event_id']}", json=doc, timeout=1.5)
    except Exception as exc:
        logger.debug("OpenSearch index skipped (%s)", exc)


def log_event(
    source: str,
    event_type: str,
    severity: str,
    message: str,
    metadata: dict[str, Any] | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    actor: str | None = None,
) -> dict[str, Any]:
    event_id = f"ev-{uuid.uuid4().hex[:14]}"
    now = datetime.now(timezone.utc).isoformat()
    meta = dict(metadata or {})
    doc = {
        "event_id": event_id,
        "timestamp": now,
        "created_at": now,
        "source": source.lower(),
        "event_type": event_type,
        "severity": severity.upper(),
        "message": message,
        "src_ip": src_ip or meta.get("src_ip"),
        "dst_ip": dst_ip or meta.get("dst_ip"),
        "actor": actor or meta.get("actor"),
        "metadata": meta,
    }
    aws_service.ddb_put(SIEM_TABLE, event_id, doc)
    _opensearch_index_doc(doc)
    event_bus.publish("siem", {"event_id": event_id, "source": doc["source"], "severity": doc["severity"], "message": doc["message"]})
    return doc


def _parse_query(query: str) -> tuple[list[tuple[str, str]], list[str]]:
    filters: list[tuple[str, str]] = []
    terms: list[str] = []
    if not query:
        return filters, terms
    tokens = re.findall(r'[\w.-]+:"[^"]+"|\S+', query.strip())
    for tok in tokens:
        if ":" in tok and not tok.startswith(":"):
            field, val = tok.split(":", 1)
            val = val.strip('"').strip("'").lower()
            filters.append((field.lower(), val))
        else:
            terms.append(tok.strip('"').strip("'").lower())
    return filters, terms


def _matches_event(ev: dict[str, Any], filters: list[tuple[str, str]], terms: list[str]) -> bool:
    for field, val in filters:
        ev_val = ev.get(field)
        if ev_val is None and isinstance(ev.get("metadata"), dict):
            ev_val = ev["metadata"].get(field)
        if ev_val is None:
            return False
        if val not in str(ev_val).lower():
            return False

    if terms:
        blob = " ".join(
            [
                str(ev.get("source", "")),
                str(ev.get("event_type", "")),
                str(ev.get("severity", "")),
                str(ev.get("message", "")),
                str(ev.get("src_ip", "")),
                str(ev.get("dst_ip", "")),
                str(ev.get("metadata", "")),
            ]
        ).lower()
        for t in terms:
            if t not in blob:
                return False
    return True


def search_logs(
    query: str = "",
    source: str | None = None,
    severity: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    if OPENSEARCH_URL:
        try:
            must: list[dict[str, Any]] = []
            if query.strip():
                must.append({"query_string": {"query": query.strip()}})
            if source and source.lower() != "all":
                must.append({"term": {"source.keyword": source.lower()}})
            if severity and severity.lower() != "all":
                must.append({"term": {"severity.keyword": severity.upper()}})
            body = {
                "size": limit,
                "sort": [{"timestamp": {"order": "desc"}}],
                "query": {"bool": {"must": must}} if must else {"match_all": {}},
            }
            resp = httpx.post(f"{OPENSEARCH_URL.rstrip('/')}/{OPENSEARCH_INDEX}/_search", json=body, timeout=2.0)
            if resp.status_code == 200:
                data = resp.json()
                hits = [h["_source"] for h in data.get("hits", {}).get("hits", [])]
                total = data.get("hits", {}).get("total", {})
                total_val = total.get("value", len(hits)) if isinstance(total, dict) else int(total)
                return {
                    "query": query,
                    "total_matched": total_val,
                    "total_indexed": total_val,
                    "events": hits,
                    "engine": f"OpenSearch ({OPENSEARCH_URL})",
                }
        except Exception as exc:
            logger.debug("OpenSearch query fallback to DynamoDB (%s)", exc)

    all_events = aws_service.ddb_scan(SIEM_TABLE, limit=1000, ascending=False)
    filters, terms = _parse_query(query)
    if source and source.lower() != "all":
        filters.append(("source", source.lower()))
    if severity and severity.lower() != "all":
        filters.append(("severity", severity.lower()))

    matched = [ev for ev in all_events if _matches_event(ev, filters, terms)]
    return {
        "query": query,
        "total_matched": len(matched),
        "total_indexed": len(all_events),
        "events": matched[:limit],
        "engine": "OpenSearch-Compatible SIEM (DynamoDB Index)",
    }


def get_aggregations(query: str = "") -> dict[str, Any]:
    res = search_logs(query=query, limit=1000)
    events = res["events"]

    by_severity = Counter(ev.get("severity", "INFO") for ev in events)
    by_source = Counter(ev.get("source", "unknown") for ev in events)
    by_src_ip = Counter(ev["src_ip"] for ev in events if ev.get("src_ip"))

    # Time histogram (group by minute or hour depending on span)
    buckets: Counter[str] = Counter()
    for ev in events:
        ts = ev.get("timestamp", "")
        if len(ts) >= 16:
            buckets[ts[11:16]] += 1
    histogram = [{"bucket": k, "count": v} for k, v in sorted(buckets.items())[-16:]]

    return {
        "total": len(events),
        "by_severity": [
            {"key": sev, "count": by_severity.get(sev, 0)}
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        ],
        "by_source": [{"key": k, "count": v} for k, v in by_source.most_common(12)],
        "top_src_ips": [{"ip": k, "count": v} for k, v in by_src_ip.most_common(8)],
        "histogram": histogram,
    }
