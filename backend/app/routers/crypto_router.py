from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel

from app.security.auth import get_current_user, require_roles
from app.security.guardrails import audit_logger
from app.tools.crypto_openssl import (
    audit_tls_endpoint,
    decrypt_aes_gcm,
    decrypt_file_aes_gcm,
    encrypt_aes_gcm,
    encrypt_file_aes_gcm,
    generate_certificate_bundle,
    get_openssl_info,
    inspect_pem_certificate,
)
from app.tools.ipsec_setkey import apply_ipsec_policy, build_ipsec_policy, list_ipsec_policies

MAX_CRYPTO_FILE_BYTES = 25 * 1024 * 1024  # 25 MB
UPLOAD_CHUNK_BYTES = 1024 * 1024

router = APIRouter(prefix="/api/crypto", tags=["openssl-crypto-ipsec"])


class CertGenerateRequest(BaseModel):
    common_name: str
    organization: str = "AegisOps SecOps Lab"
    country: str = "US"
    san_dns: list[str] = []
    san_ips: list[str] = []
    key_algorithm: str = "rsa-2048"
    days_valid: int = 365


class CertInspectRequest(BaseModel):
    certificate_pem: str


class TlsAuditRequest(BaseModel):
    host: str
    port: int = 443


class EncryptRequest(BaseModel):
    plaintext: str
    passphrase: str
    aad: str = ""


class DecryptRequest(BaseModel):
    ciphertext: str
    salt: str
    nonce: str
    passphrase: str
    aad: str = ""


class IpsecPolicyRequest(BaseModel):
    name: str
    src_subnet: str
    dst_subnet: str
    enc_algo: str = "aes-gcm-16"
    auth_algo: str = "hmac-sha256"
    mode: str = "tunnel"
    spi: str | None = None


class IpsecApplyRequest(BaseModel):
    instance_id: str


@router.get("/info")
def crypto_info(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return get_openssl_info()


@router.post("/cert/generate")
def cert_generate(
    body: CertGenerateRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    bundle = generate_certificate_bundle(
        common_name=body.common_name,
        organization=body.organization,
        country=body.country,
        san_dns=body.san_dns,
        san_ips=body.san_ips,
        key_algorithm=body.key_algorithm,
        days_valid=body.days_valid,
        actor=user["username"],
    )
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="GENERATE_X509_CERT",
        resource=f"cn:{body.common_name}",
        outcome="SUCCESS",
        details={"algorithm": body.key_algorithm, "fingerprint": bundle["sha256_fingerprint"]},
    )
    return bundle


@router.post("/cert/inspect")
def cert_inspect(body: CertInspectRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return inspect_pem_certificate(body.certificate_pem)


@router.post("/tls/audit")
def tls_audit(
    body: TlsAuditRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    res = audit_tls_endpoint(body.host, port=body.port, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="TLS_AUDIT",
        resource=f"{res['host']}:{res['port']}",
        outcome="SUCCESS",
        details={"grade": res["grade"], "tls_version": res["tls_version"]},
    )
    return res


@router.post("/encrypt")
def encrypt(
    body: EncryptRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return encrypt_aes_gcm(body.plaintext, body.passphrase, aad=body.aad, actor=user["username"])


@router.post("/decrypt")
def decrypt(
    body: DecryptRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return decrypt_aes_gcm(body.ciphertext, body.salt, body.nonce, body.passphrase, aad=body.aad, actor=user["username"])


async def _read_limited(file: UploadFile) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_CRYPTO_FILE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="File exceeds maximum allowed size of 25 MB.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/file/encrypt")
async def encrypt_file(
    file: UploadFile = File(...),
    passphrase: str = Form(...),
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> Response:
    raw = await _read_limited(file)
    orig_name = file.filename or "artifact.bin"
    encrypted = encrypt_file_aes_gcm(raw, passphrase, filename=orig_name, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="ENCRYPT_FILE",
        resource=f"file:{orig_name}",
        outcome="SUCCESS",
        details={"input_bytes": len(raw), "output_bytes": len(encrypted)},
    )
    out_name = orig_name if orig_name.endswith(".aegis") else f"{orig_name}.aegis"
    return Response(
        content=encrypted,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@router.post("/file/decrypt")
async def decrypt_file(
    file: UploadFile = File(...),
    passphrase: str = Form(...),
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> Response:
    raw = await _read_limited(file)
    orig_name = file.filename or "artifact.aegis"
    plaintext = decrypt_file_aes_gcm(raw, passphrase, filename=orig_name, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="DECRYPT_FILE",
        resource=f"file:{orig_name}",
        outcome="SUCCESS",
        details={"output_bytes": len(plaintext)},
    )
    out_name = orig_name[:-6] if orig_name.endswith(".aegis") else f"decrypted_{orig_name}"
    return Response(
        content=plaintext,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@router.get("/ipsec/policies")
def get_ipsec_policies(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"policies": list_ipsec_policies()}


@router.post("/ipsec/policies")
def create_ipsec_policy(
    body: IpsecPolicyRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    pol = build_ipsec_policy(
        name=body.name,
        src_subnet=body.src_subnet,
        dst_subnet=body.dst_subnet,
        enc_algo=body.enc_algo,
        auth_algo=body.auth_algo,
        mode=body.mode,
        spi=body.spi,
        actor=user["username"],
    )
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="CREATE_IPSEC_POLICY",
        resource=f"ipsec:{pol['policy_id']}",
        outcome="SUCCESS",
        details={"name": pol["name"], "enc_algo": pol["enc_algo"]},
    )
    return {"policy": pol}


@router.post("/ipsec/policies/{policy_id}/apply")
def deploy_ipsec_policy(
    policy_id: str,
    body: IpsecApplyRequest,
    user: dict[str, Any] = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    res = apply_ipsec_policy(policy_id, body.instance_id, actor=user["username"])
    audit_logger.record(
        actor=user["username"],
        role=user["role"],
        action="APPLY_IPSEC_POLICY",
        resource=f"ec2:{body.instance_id}",
        outcome="SUCCESS",
        details={"policy_id": policy_id, "s3_key": res["s3_evidence_key"]},
    )
    return res
