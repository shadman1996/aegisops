from __future__ import annotations

import importlib.util
import os
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", str(BACKEND_DIR / "data")))
PCAP_DIR = DATA_DIR / "pcaps"
S3_DIR = DATA_DIR / "s3_bucket"
DB_PATH = DATA_DIR / "aegis_aws.db"
KMS_KEY_PATH = DATA_DIR / "local_kms.key"
SECRET_KEY_PATH = DATA_DIR / "jwt_secret.key"

DATA_DIR.mkdir(parents=True, exist_ok=True)
PCAP_DIR.mkdir(parents=True, exist_ok=True)
S3_DIR.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret() -> str:
    env_secret = os.getenv("AEGIS_SECRET_KEY")
    if env_secret:
        return env_secret
    if SECRET_KEY_PATH.exists():
        val = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    generated = secrets.token_hex(32)
    SECRET_KEY_PATH.write_text(generated, encoding="utf-8")
    return generated


AEGIS_SECRET_KEY: str = _load_or_create_secret()
JWT_EXPIRE_MINUTES: int = int(os.getenv("AEGIS_JWT_EXPIRE_MINUTES", "720"))
AWS_MODE: str = os.getenv("AWS_MODE", "emulator").lower()  # emulator | localstack | aws
AWS_ENDPOINT_URL: str | None = os.getenv("AWS_ENDPOINT_URL") or None
AWS_REGION: str = os.getenv("AWS_REGION", "us-east-1")
S3_BUCKET_NAME: str = os.getenv("AEGIS_S3_BUCKET", "aegis-forensic-evidence")
AEGIS_DEMO_MODE: bool = os.getenv("AEGIS_DEMO_MODE", "true").lower() == "true"
AEGIS_SEED_SAMPLE_DATA: bool = os.getenv("AEGIS_SEED_SAMPLE_DATA", "true").lower() == "true"
AEGIS_ADMIN_PASSWORD: str | None = os.getenv("AEGIS_ADMIN_PASSWORD") or ("Admin@Aegis2026!" if AEGIS_DEMO_MODE else None)
AEGIS_ANALYST_PASSWORD: str | None = os.getenv("AEGIS_ANALYST_PASSWORD") or ("Analyst@Aegis2026!" if AEGIS_DEMO_MODE else None)
AEGIS_AUDITOR_PASSWORD: str | None = os.getenv("AEGIS_AUDITOR_PASSWORD") or ("Auditor@Aegis2026!" if AEGIS_DEMO_MODE else None)
MSF_RPC_HOST: str | None = os.getenv("MSF_RPC_HOST") or None
MSF_RPC_PORT: int = int(os.getenv("MSF_RPC_PORT", "55552"))
MSF_RPC_USER: str = os.getenv("MSF_RPC_USER", "msf")
MSF_RPC_PASS: str = os.getenv("MSF_RPC_PASS", "")
OPENSEARCH_URL: str | None = os.getenv("OPENSEARCH_URL") or None

DEFAULT_ALLOWLIST: list[str] = [
    "127.0.0.1/32",
    "10.10.0.0/24",
    "192.168.0.0/16",
    "172.16.0.0/12",
    "localhost",
]

GIT_OPENSSL_CANDIDATES = [
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
]


def find_openssl_path() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in GIT_OPENSSL_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    return None


def _get_version(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:120] if out else None
    except Exception:
        return None


_cached_capabilities: dict[str, Any] | None = None


def detect_capabilities(refresh: bool = False) -> dict[str, Any]:
    global _cached_capabilities
    if _cached_capabilities is not None and not refresh:
        return _cached_capabilities

    openssl_path = find_openssl_path()
    nmap_path = shutil.which("nmap")
    tshark_path = shutil.which("tshark")
    suricata_path = shutil.which("suricata")
    snort_path = shutil.which("snort")
    setkey_path = shutil.which("setkey")
    msfrpcd_path = shutil.which("msfrpcd")
    boto3_installed = importlib.util.find_spec("boto3") is not None
    cryptography_installed = importlib.util.find_spec("cryptography") is not None

    caps = {
        "aws_mode": AWS_MODE,
        "aws_region": AWS_REGION,
        "aws_endpoint_url": AWS_ENDPOINT_URL,
        "opensearch_url": OPENSEARCH_URL,
        "tools": {
            "openssl": {
                "available": bool(openssl_path),
                "mode": "native+cryptography" if openssl_path else "cryptography-engine",
                "path": openssl_path,
                "version": _get_version([openssl_path, "version"]) if openssl_path else "Python cryptography library",
            },
            "nmap": {
                "available": bool(nmap_path),
                "mode": "native" if nmap_path else "hybrid-tcp+vpc-engine",
                "path": nmap_path,
                "version": _get_version([nmap_path, "--version"]) if nmap_path else "Built-in async TCP + VPC lab engine",
            },
            "tshark": {
                "available": bool(tshark_path),
                "mode": "native" if tshark_path else "builtin-libpcap-dissector",
                "path": tshark_path,
                "version": _get_version([tshark_path, "--version"]) if tshark_path else "Built-in binary PCAP dissector",
            },
            "suricata": {
                "available": bool(suricata_path),
                "mode": "native" if suricata_path else "builtin-rule-engine",
                "path": suricata_path,
                "version": _get_version([suricata_path, "-V"]) if suricata_path else "Built-in Suricata EVE-JSON rule engine",
            },
            "snort": {
                "available": bool(snort_path),
                "mode": "native" if snort_path else "builtin-rule-engine",
                "path": snort_path,
                "version": _get_version([snort_path, "-V"]) if snort_path else "Built-in Snort rule matcher",
            },
            "msfrpcd": {
                "available": bool(msfrpcd_path or MSF_RPC_HOST),
                "mode": "rpc" if MSF_RPC_HOST else "lab-approval-engine",
                "path": MSF_RPC_HOST or msfrpcd_path,
                "version": f"RPC {MSF_RPC_HOST}:{MSF_RPC_PORT}" if MSF_RPC_HOST else "Built-in approval-gated BAS simulator",
            },
            "setkey": {
                "available": bool(setkey_path),
                "mode": "native" if setkey_path else "policy-linter+generator",
                "path": setkey_path,
                "version": "Native setkey binary" if setkey_path else "Built-in setkey & ip xfrm linter/generator",
            },
            "kibana_siem": {
                "available": bool(OPENSEARCH_URL),
                "mode": "opensearch" if OPENSEARCH_URL else "builtin-dynamodb-siem",
                "path": OPENSEARCH_URL,
                "version": f"OpenSearch ({OPENSEARCH_URL})" if OPENSEARCH_URL else "Built-in Lucene-style SIEM engine",
            },
            "boto3": {
                "available": boto3_installed,
                "mode": AWS_MODE,
                "path": None,
                "version": "boto3 installed" if boto3_installed else "missing",
            },
            "cryptography": {
                "available": cryptography_installed,
                "mode": "native-openssl-backed",
                "path": None,
                "version": "Installed",
            },
        },
    }
    _cached_capabilities = caps
    return caps
