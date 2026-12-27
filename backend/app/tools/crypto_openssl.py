from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import secrets
import socket
import ssl
import subprocess
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.config import find_openssl_path
from app.security.guardrails import validate_target_scope
from app.tools.siem_kibana import log_event


def get_openssl_info() -> dict[str, Any]:
    path = find_openssl_path()
    if not path:
        return {"binary_found": False, "path": None, "version": "Python cryptography backend"}
    try:
        proc = subprocess.run([path, "version"], capture_output=True, text=True, timeout=4, shell=False)
        return {
            "binary_found": True,
            "path": path,
            "version": (proc.stdout or proc.stderr).strip(),
        }
    except Exception:
        return {"binary_found": False, "path": path, "version": "Python cryptography backend"}


def generate_certificate_bundle(
    common_name: str,
    organization: str = "AegisOps SecOps Lab",
    country: str = "US",
    san_dns: list[str] | None = None,
    san_ips: list[str] | None = None,
    key_algorithm: str = "rsa-2048",
    days_valid: int = 365,
    actor: str = "system",
) -> dict[str, Any]:
    if not common_name.strip():
        raise HTTPException(status_code=400, detail="common_name is required.")
    if days_valid < 1 or days_valid > 3650:
        raise HTTPException(status_code=400, detail="days_valid must be between 1 and 3650.")

    algo = key_algorithm.lower()
    if algo == "rsa-2048":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif algo == "rsa-4096":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    elif algo == "ec-p256":
        private_key = ec.generate_private_key(ec.SECP256R1())
    elif algo == "ec-p384":
        private_key = ec.generate_private_key(ec.SECP384R1())
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported key_algorithm: {key_algorithm}")

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, (country or "US")[:2].upper()),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization[:64]),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip()[:64]),
        ]
    )

    san_entries: list[x509.GeneralName] = []
    seen_dns = {common_name.strip()}
    for d in san_dns or []:
        ds = d.strip()
        if ds and ds not in seen_dns:
            seen_dns.add(ds)
    for ds in seen_dns:
        try:
            ipaddress.ip_address(ds)
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ds)))
        except ValueError:
            san_entries.append(x509.DNSName(ds))
    for ip_str in san_ips or []:
        s = ip_str.strip()
        if s:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(s)))
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid SAN IP address: {s}")

    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = now + datetime.timedelta(days=days_valid)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    cert = builder.sign(private_key=private_key, algorithm=hashes.SHA256())

    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    if san_entries:
        csr_builder = csr_builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
    csr = csr_builder.sign(private_key, hashes.SHA256())

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    fp_sha256 = cert.fingerprint(hashes.SHA256()).hex(":")
    openssl_info = get_openssl_info()

    log_event(
        source="openssl",
        event_type="cert_generated",
        severity="INFO",
        message=f"Generated {algo.upper()} X.509 certificate & CSR for CN={common_name} (valid {days_valid}d)",
        actor=actor,
        metadata={"common_name": common_name, "algorithm": algo, "sha256_fingerprint": fp_sha256},
    )

    return {
        "common_name": common_name,
        "key_algorithm": algo,
        "serial_number": hex(cert.serial_number),
        "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown",
        "sha256_fingerprint": fp_sha256.upper(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_valid": days_valid,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": [str(g.value) for g in san_entries],
        "certificate_pem": cert_pem,
        "csr_pem": csr_pem,
        "private_key_pem": key_pem,
        "engine": openssl_info["version"],
    }


def inspect_pem_certificate(cert_pem: str) -> dict[str, Any]:
    raw = cert_pem.strip().encode("utf-8")
    try:
        cert = x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid PEM certificate: {exc}") from exc

    now = datetime.datetime.now(datetime.timezone.utc)
    days_remaining = (cert.not_valid_after_utc - now).days
    sig_algo = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else "unknown"
    warnings: list[str] = []

    if days_remaining < 0:
        warnings.append("Certificate has EXPIRED.")
    elif days_remaining < 30:
        warnings.append(f"Certificate expires soon ({days_remaining} days remaining).")
    if sig_algo in ("md5", "sha1"):
        warnings.append(f"Weak signature hash algorithm detected: {sig_algo.upper()}.")

    try:
        pub = cert.public_key()
        key_info = f"{type(pub).__name__} ({getattr(pub, 'key_size', 'unknown')} bits)"
        if isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
            warnings.append(f"Weak RSA key size: {pub.key_size} bits (< 2048).")
    except Exception:
        key_info = "Unknown"

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(x) for x in san_ext.value]
    except x509.ExtensionNotFound:
        pass

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": hex(cert.serial_number),
        "signature_algorithm": sig_algo.upper(),
        "public_key": key_info,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_remaining": days_remaining,
        "expired": days_remaining < 0,
        "sans": sans,
        "warnings": warnings,
        "grade": "F" if days_remaining < 0 or sig_algo in ("md5", "sha1") else ("B" if warnings else "A"),
    }


def _grade_tls_profile(tls_version: str, cipher_suite: str, cert_days_remaining: int | None) -> tuple[str, list[str], list[str]]:
    findings: list[str] = []
    recs: list[str] = []
    score = 100
    upper_cipher = (cipher_suite or "").upper()

    if tls_version == "TLSv1.3":
        findings.append(f"Strong TLSv1.3 AEAD cipher negotiated ({cipher_suite}).")
    elif tls_version == "TLSv1.2":
        score -= 10
        findings.append(f"TLSv1.2 negotiated ({cipher_suite}).")
        recs.append("Upgrade minimum protocol version to TLSv1.3.")
    else:
        score -= 50
        findings.append(f"Deprecated or missing TLS version: {tls_version}.")
        recs.append("Upgrade to TLSv1.3 immediately.")

    if "CBC" in upper_cipher or "RC4" in upper_cipher or "3DES" in upper_cipher or "NULL" in upper_cipher:
        score -= 20
        findings.append(f"Legacy/weak cipher suite detected: {cipher_suite}.")
        recs.append("Prefer AEAD ciphers (AES-GCM or ChaCha20-Poly1305).")

    if cert_days_remaining is not None:
        if cert_days_remaining < 0:
            score -= 50
            findings.append(f"Certificate EXPIRED ({cert_days_remaining} days).")
            recs.append("Rotate X.509 certificate immediately.")
        elif cert_days_remaining < 30:
            score -= 15
            findings.append(f"Certificate expires in {cert_days_remaining} days — rotation recommended.")
            recs.append("Rotate X.509 certificate via OpenSSL Workbench.")
        else:
            findings.append(f"Certificate valid ({cert_days_remaining} days remaining).")

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return grade, findings, recs or ["No immediate TLS hardening actions required."]


def audit_tls_endpoint(host: str, port: int = 443, actor: str = "system") -> dict[str, Any]:
    validated = validate_target_scope(host)
    if port < 1 or port > 65535:
        raise HTTPException(status_code=400, detail="Invalid port.")

    # 1. Always attempt a real live TLS handshake first (short timeout for snappy UX/tests)
    live_error: Exception | None = None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((validated, port), timeout=0.8) as sock:
            with ctx.wrap_socket(sock, server_hostname=validated) as ssock:
                tls_ver = ssock.version() or "Unknown"
                cipher = ssock.cipher() or ("Unknown", "Unknown", 0)
                cert_der = ssock.getpeercert(binary_form=True)
                days_rem = None
                if cert_der:
                    cert = x509.load_der_x509_certificate(cert_der)
                    days_rem = (cert.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)).days
                grade, findings, recommendations = _grade_tls_profile(tls_ver, cipher[0], days_rem)
                result = {
                    "host": validated,
                    "port": port,
                    "mode": "live-tls-handshake",
                    "reachable": True,
                    "tls_version": tls_ver,
                    "cipher_suite": cipher[0],
                    "key_bits": cipher[2],
                    "grade": grade,
                    "findings": findings,
                    "recommendations": recommendations,
                    "cert_days_remaining": days_rem,
                }
    except Exception as exc:
        live_error = exc
        # 2. If unreachable over the local socket, check registered EC2 asset inventory metadata dynamically
        ec2_host = aws_service.ec2_find_by_ip(validated)
        if ec2_host:
            open_ports = [] if ec2_host.get("state") == "quarantined" else ec2_host.get("open_ports", [])
            has_tls_port = any(
                p.get("port") == port or ("tls" in str(p.get("banner", "")).lower()) or ("https" in str(p.get("service", "")).lower())
                for p in open_ports
            )
            profile = ec2_host.get("tls_profile")
            if ec2_host.get("state") == "quarantined":
                result = {
                    "host": validated,
                    "port": port,
                    "mode": "asset-metadata-audit",
                    "reachable": False,
                    "tls_version": "ISOLATED",
                    "cipher_suite": "N/A",
                    "grade": "N/A",
                    "findings": [f"EC2 instance {ec2_host['name']} is isolated in sg-quarantine-isolated."],
                    "recommendations": ["Host is quarantined; release before re-auditing network services."],
                    "cert_days_remaining": None,
                }
            elif not has_tls_port or not profile:
                result = {
                    "host": validated,
                    "port": port,
                    "mode": "asset-metadata-audit",
                    "reachable": False,
                    "tls_version": "NONE",
                    "cipher_suite": "N/A",
                    "grade": "F",
                    "findings": [f"No TLS listener or profile configured on {ec2_host['name']} ({validated}:{port})."],
                    "recommendations": ["Enable TLS 1.3 termination or restrict plaintext ports via Security Group."],
                    "cert_days_remaining": None,
                }
            else:
                tls_ver = str(profile.get("tls_version", "TLSv1.2"))
                cipher_suite = str(profile.get("cipher_suite", "Unknown"))
                days_rem = profile.get("cert_days_remaining")
                grade, findings, recommendations = _grade_tls_profile(tls_ver, cipher_suite, days_rem)
                result = {
                    "host": validated,
                    "port": port,
                    "mode": "asset-metadata-audit",
                    "reachable": True,
                    "tls_version": tls_ver,
                    "cipher_suite": cipher_suite,
                    "grade": grade,
                    "findings": findings,
                    "recommendations": recommendations,
                    "cert_days_remaining": days_rem,
                }
        else:
            result = {
                "host": validated,
                "port": port,
                "mode": "live-tls-handshake",
                "reachable": False,
                "tls_version": "N/A",
                "cipher_suite": "N/A",
                "grade": "N/A",
                "findings": [f"Could not complete TLS handshake to {validated}:{port} ({live_error})."],
                "recommendations": ["Confirm service is listening on the requested port."],
                "cert_days_remaining": None,
            }

    log_event(
        source="openssl",
        event_type="tls_audit",
        severity="HIGH" if result["grade"] in ("C", "D", "F") else "INFO",
        message=f"TLS audit on {validated}:{port} -> Grade {result['grade']} ({result['tls_version']})",
        dst_ip=validated,
        actor=actor,
        metadata=result,
    )
    return result


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 120_000, dklen=32)


def encrypt_aes_gcm(
    plaintext: str,
    passphrase: str,
    aad: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    if not passphrase or len(passphrase) < 8:
        raise HTTPException(status_code=400, detail="Passphrase must be at least 8 characters.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(passphrase, salt)
    aad_bytes = aad.encode("utf-8") if aad else None
    data = plaintext.encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, data, aad_bytes)

    bundle = {
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256-120000",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "aad": aad,
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "sha256_plaintext": hashlib.sha256(data).hexdigest(),
        "hmac_sha256": hmac.new(key, ct, hashlib.sha256).hexdigest(),
    }
    log_event(
        source="openssl",
        event_type="aes_gcm_encrypt",
        severity="INFO",
        message=f"Encrypted {len(data)} bytes using AES-256-GCM with PBKDF2-SHA256 key derivation",
        actor=actor,
        metadata={"bytes": len(data), "sha256": bundle["sha256_plaintext"]},
    )
    return bundle


def decrypt_aes_gcm(
    ciphertext_b64: str,
    salt_b64: str,
    nonce_b64: str,
    passphrase: str,
    aad: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    try:
        salt = base64.b64decode(salt_b64)
        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(ciphertext_b64)
        key = _derive_key(passphrase, salt)
        aad_bytes = aad.encode("utf-8") if aad else None
        pt = AESGCM(key).decrypt(nonce, ct, aad_bytes)
        text = pt.decode("utf-8")
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Decryption failed: invalid passphrase, corrupted ciphertext, or mismatched AAD/nonce.",
        ) from exc

    log_event(
        source="openssl",
        event_type="aes_gcm_decrypt",
        severity="INFO",
        message=f"Decrypted and authenticated {len(pt)} bytes using AES-256-GCM",
        actor=actor,
        metadata={"bytes": len(pt)},
    )
    return {
        "plaintext": text,
        "verified": True,
        "sha256_plaintext": hashlib.sha256(pt).hexdigest(),
    }


AEGIS_FILE_MAGIC = b"AEGISGCM"
AEGIS_FILE_AAD = b"aegisops-file-v1"


def encrypt_file_aes_gcm(
    raw_bytes: bytes,
    passphrase: str,
    filename: str = "file.bin",
    actor: str = "system",
) -> bytes:
    if not passphrase or len(passphrase) < 8:
        raise HTTPException(status_code=400, detail="Passphrase must be at least 8 characters.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, raw_bytes, AEGIS_FILE_AAD)
    envelope = AEGIS_FILE_MAGIC + salt + nonce + ct
    log_event(
        source="openssl",
        event_type="file_aes_gcm_encrypt",
        severity="INFO",
        message=f"Encrypted file '{filename}' ({len(raw_bytes)} bytes → {len(envelope)} bytes) with AES-256-GCM",
        actor=actor,
        metadata={"filename": filename, "input_bytes": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()},
    )
    return envelope


def decrypt_file_aes_gcm(
    encrypted_bytes: bytes,
    passphrase: str,
    filename: str = "file.aegis",
    actor: str = "system",
) -> bytes:
    min_len = len(AEGIS_FILE_MAGIC) + 16 + 12 + 16
    if len(encrypted_bytes) < min_len or not encrypted_bytes.startswith(AEGIS_FILE_MAGIC):
        raise HTTPException(status_code=400, detail="Invalid encrypted file format (missing AEGISGCM header).")
    offset = len(AEGIS_FILE_MAGIC)
    salt = encrypted_bytes[offset : offset + 16]
    nonce = encrypted_bytes[offset + 16 : offset + 28]
    ct = encrypted_bytes[offset + 28 :]
    try:
        key = _derive_key(passphrase, salt)
        pt = AESGCM(key).decrypt(nonce, ct, AEGIS_FILE_AAD)
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="File decryption failed: invalid passphrase or tampered ciphertext.",
        ) from exc
    log_event(
        source="openssl",
        event_type="file_aes_gcm_decrypt",
        severity="INFO",
        message=f"Decrypted and authenticated file '{filename}' ({len(pt)} bytes)",
        actor=actor,
        metadata={"filename": filename, "output_bytes": len(pt)},
    )
    return pt
