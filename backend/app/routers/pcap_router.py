from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.security.auth import get_current_user, require_roles
from app.security.guardrails import audit_logger
from app.tools.pcap_wireshark import (
    archive_pcap_to_s3,
    filter_packets,
    generate_scenario_pcap,
    get_pcap_path,
    list_pcaps,
    parse_pcap_file,
    save_uploaded_pcap,
)

MAX_PCAP_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MB

router = APIRouter(prefix="/api/pcap", tags=["pcap-wireshark"])


class GeneratePcapRequest(BaseModel):
    scenario: str = "http_sqli_attack"
    name: str | None = None


@router.get("")
def get_all_pcaps(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"pcaps": list_pcaps()}


@router.post("/generate")
def generate_pcap(
    body: GeneratePcapRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    rec = generate_scenario_pcap(body.scenario, name=body.name, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="GENERATE_PCAP",
        resource=f"pcap:{rec['pcap_id']}",
        outcome="SUCCESS",
        details={"scenario": body.scenario},
    )
    return {"pcap": rec}


@router.post("/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_PCAP_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Upload exceeds maximum allowed size of {MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MB.",
            )
        chunks.append(chunk)
    content = b"".join(chunks)
    rec = save_uploaded_pcap(file.filename or "capture.pcap", content, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="UPLOAD_PCAP",
        resource=f"pcap:{rec['pcap_id']}",
        outcome="SUCCESS",
        details={"filename": rec["filename"], "bytes": rec["size_bytes"]},
    )
    return {"pcap": rec}


@router.get("/{pcap_id}/packets")
def get_packets(
    pcap_id: str,
    display_filter: str = "",
    limit: int = 300,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    path, rec = get_pcap_path(pcap_id)
    all_pkts = parse_pcap_file(path, max_packets=500)
    filtered = filter_packets(all_pkts, display_filter)
    return {
        "pcap": rec,
        "display_filter": display_filter,
        "total_packets": len(all_pkts),
        "matched_packets": len(filtered),
        "packets": filtered[:limit],
    }


@router.get("/{pcap_id}/download")
def download_pcap(pcap_id: str, user: dict[str, Any] = Depends(get_current_user)) -> FileResponse:
    path, rec = get_pcap_path(pcap_id)
    return FileResponse(path=str(path), filename=rec["filename"], media_type="application/vnd.tcpdump.pcap")


@router.post("/{pcap_id}/archive-s3")
def archive_s3(pcap_id: str, user: dict[str, Any] = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    s3_meta = archive_pcap_to_s3(pcap_id, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="ARCHIVE_PCAP_S3",
        resource=f"s3:{s3_meta['object_key']}",
        outcome="SUCCESS",
        details={"sha256": s3_meta["sha256"]},
    )
    return {"s3_object": s3_meta}
