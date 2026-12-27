from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, status

from app.config import AEGIS_SEED_SAMPLE_DATA, DB_PATH, KMS_KEY_PATH, S3_BUCKET_NAME, S3_DIR


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_or_create_kms_key() -> bytes:
    if KMS_KEY_PATH.exists():
        raw = KMS_KEY_PATH.read_bytes()
        if len(raw) == 32:
            return raw
    key = AESGCM.generate_key(bit_length=256)
    KMS_KEY_PATH.write_bytes(key)
    return key


SEEDED_EC2_INSTANCES: list[dict[str, Any]] = [
    {
        "instance_id": "i-0a1b2c3d4e5f0001",
        "name": "web-prod-01",
        "private_ip": "10.10.0.10",
        "public_ip": None,
        "instance_type": "t3.medium",
        "vpc_id": "vpc-0aegis1001",
        "subnet_id": "subnet-public-1a",
        "state": "running",
        "os": "Ubuntu 24.04 LTS",
        "security_groups": ["sg-web-dmz", "sg-internal-mgmt"],
        "original_security_groups": ["sg-web-dmz", "sg-internal-mgmt"],
        "open_ports": [
            {"port": 22, "proto": "tcp", "service": "ssh", "banner": "OpenSSH 9.6p1 Ubuntu"},
            {"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.24.0"},
            {"port": 443, "proto": "tcp", "service": "https", "banner": "nginx/1.24.0 TLSv1.3"},
        ],
        "tags": {"Environment": "production", "Tier": "web", "Owner": "secops"},
        "cves": ["CVE-2024-6387"],
        "tls_profile": {
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "cert_days_remaining": 247,
        },
    },
    {
        "instance_id": "i-0a1b2c3d4e5f0002",
        "name": "api-app-01",
        "private_ip": "10.10.0.20",
        "public_ip": None,
        "instance_type": "t3.large",
        "vpc_id": "vpc-0aegis1001",
        "subnet_id": "subnet-private-1a",
        "state": "running",
        "os": "Amazon Linux 2023",
        "security_groups": ["sg-api-internal", "sg-internal-mgmt"],
        "original_security_groups": ["sg-api-internal", "sg-internal-mgmt"],
        "open_ports": [
            {"port": 22, "proto": "tcp", "service": "ssh", "banner": "OpenSSH 9.3p1"},
            {"port": 8080, "proto": "tcp", "service": "http-proxy", "banner": "uvicorn/0.32.0 FastAPI"},
            {"port": 8443, "proto": "tcp", "service": "https-alt", "banner": "Envoy/1.30 TLSv1.2"},
        ],
        "tags": {"Environment": "production", "Tier": "app", "Owner": "platform"},
        "cves": ["CVE-2024-21626"],
        "tls_profile": {
            "tls_version": "TLSv1.2",
            "cipher_suite": "ECDHE-RSA-AES128-CBC-SHA",
            "cert_days_remaining": 18,
        },
    },
    {
        "instance_id": "i-0a1b2c3d4e5f0003",
        "name": "db-core-01",
        "private_ip": "10.10.0.30",
        "public_ip": None,
        "instance_type": "r6g.large",
        "vpc_id": "vpc-0aegis1001",
        "subnet_id": "subnet-data-1b",
        "state": "running",
        "os": "Ubuntu 24.04 LTS",
        "security_groups": ["sg-db-restricted"],
        "original_security_groups": ["sg-db-restricted"],
        "open_ports": [
            {"port": 5432, "proto": "tcp", "service": "postgresql", "banner": "PostgreSQL 16.4"},
            {"port": 9200, "proto": "tcp", "service": "opensearch", "banner": "OpenSearch 2.15.0"},
        ],
        "tags": {"Environment": "production", "Tier": "database", "Compliance": "SOC2"},
        "cves": [],
    },
    {
        "instance_id": "i-0a1b2c3d4e5f0004",
        "name": "ids-sensor-01",
        "private_ip": "10.10.0.5",
        "public_ip": None,
        "instance_type": "c6i.large",
        "vpc_id": "vpc-0aegis1001",
        "subnet_id": "subnet-mgmt-1a",
        "state": "running",
        "os": "Security Linux (Suricata/Snort)",
        "security_groups": ["sg-ids-mirror", "sg-internal-mgmt"],
        "original_security_groups": ["sg-ids-mirror", "sg-internal-mgmt"],
        "open_ports": [
            {"port": 22, "proto": "tcp", "service": "ssh", "banner": "OpenSSH 9.6p1"},
            {"port": 514, "proto": "udp", "service": "syslog", "banner": "rsyslogd 8.2312"},
            {"port": 5601, "proto": "tcp", "service": "kibana", "banner": "OpenSearch Dashboards"},
        ],
        "tags": {"Environment": "security", "Tier": "nsm-sensor", "Owner": "secops"},
        "cves": [],
    },
]

LAMBDA_REGISTRY: list[dict[str, Any]] = [
    {
        "function_name": "alert_enricher",
        "runtime": "python3.13",
        "memory_mb": 256,
        "timeout_s": 30,
        "role": "arn:aws:iam::123456789012:role/aegis-lambda-enricher",
        "description": "Enriches Suricata/Snort alerts from SQS, deduplicates in DynamoDB, and correlates EC2 host context.",
    },
    {
        "function_name": "ec2_quarantine_handler",
        "runtime": "python3.13",
        "memory_mb": 256,
        "timeout_s": 60,
        "role": "arn:aws:iam::123456789012:role/aegis-lambda-quarantine",
        "description": "Swaps compromised EC2 instance Security Groups to sg-quarantine-isolated with immutable audit trail.",
    },
    {
        "function_name": "tls_compliance_auditor",
        "runtime": "python3.13",
        "memory_mb": 512,
        "timeout_s": 90,
        "role": "arn:aws:iam::123456789012:role/aegis-lambda-crypto-audit",
        "description": "Runs OpenSSL TLS/cipher/expiry compliance audits and archives signed reports to encrypted S3.",
    },
    {
        "function_name": "pcap_forensic_archiver",
        "runtime": "python3.13",
        "memory_mb": 512,
        "timeout_s": 120,
        "role": "arn:aws:iam::123456789012:role/aegis-lambda-forensics",
        "description": "Evaluates PCAP evidence with IDS rules and writes AES-256-GCM WORM artifacts to S3 Evidence Locker.",
    },
]


class LocalAWSEmulator:
    """Faithful local SQLite + AES-256-GCM filesystem emulator for AWS DynamoDB, S3, SQS, EC2, and Lambda."""

    def __init__(self, db_path: Path = DB_PATH, s3_dir: Path = S3_DIR) -> None:
        self.db_path = db_path
        self.s3_dir = s3_dir
        self.s3_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._kms_key = _load_or_create_kms_key()
        self._kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/aegis-local-cmk"
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_ec2_if_empty()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS ddb_items (
                    table_name TEXT NOT NULL,
                    pk TEXT NOT NULL,
                    data TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (table_name, pk)
                );
                CREATE INDEX IF NOT EXISTS idx_ddb_table_created
                    ON ddb_items(table_name, created_at DESC);

                CREATE TABLE IF NOT EXISTS s3_objects (
                    bucket TEXT NOT NULL,
                    object_key TEXT NOT NULL,
                    local_filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    kms_key_id TEXT NOT NULL,
                    object_lock_worm INTEGER NOT NULL DEFAULT 1,
                    metadata TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (bucket, object_key)
                );

                CREATE TABLE IF NOT EXISTS sqs_messages (
                    message_id TEXT PRIMARY KEY,
                    queue_name TEXT NOT NULL,
                    body TEXT NOT NULL,
                    status TEXT NOT NULL,
                    receive_count INTEGER NOT NULL DEFAULT 0,
                    error_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ec2_instances (
                    instance_id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS lambda_invocations (
                    invocation_id TEXT PRIMARY KEY,
                    function_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    input_summary TEXT NOT NULL,
                    output_summary TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _seed_ec2_if_empty(self) -> None:
        if not AEGIS_SEED_SAMPLE_DATA:
            return
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM ec2_instances").fetchone()[0]
            if count == 0:
                now = utc_now()
                for inst in SEEDED_EC2_INSTANCES:
                    self._conn.execute(
                        "INSERT INTO ec2_instances (instance_id, data, updated_at) VALUES (?, ?, ?)",
                        (inst["instance_id"], json.dumps(inst), now),
                    )
                self._conn.commit()

    # ------------------------------------------------------------------
    # DynamoDB operations
    # ------------------------------------------------------------------
    def ddb_put(self, table_name: str, pk: str, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        payload = dict(item)
        payload.setdefault("created_at", now)
        payload["updated_at"] = now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ddb_items (table_name, pk, data, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(table_name, pk) DO UPDATE SET
                    data = excluded.data,
                    updated_at = excluded.updated_at
                """,
                (table_name, pk, json.dumps(payload), payload["created_at"], now),
            )
            self._conn.commit()
        return payload

    def ddb_get(self, table_name: str, pk: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM ddb_items WHERE table_name = ? AND pk = ?",
                (table_name, pk),
            ).fetchone()
        return json.loads(row["data"]) if row else None

    def ddb_delete(self, table_name: str, pk: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM ddb_items WHERE table_name = ? AND pk = ?",
                (table_name, pk),
            )
            self._conn.commit()
        return cur.rowcount > 0

    def ddb_scan(self, table_name: str, limit: int = 500, ascending: bool = False) -> list[dict[str, Any]]:
        order = "ASC" if ascending else "DESC"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT data FROM ddb_items WHERE table_name = ? ORDER BY created_at {order} LIMIT ?",
                (table_name, limit),
            ).fetchall()
        return [json.loads(r["data"]) for r in rows]

    def ddb_list_tables(self) -> list[dict[str, Any]]:
        known_tables = [
            "aegis_alerts",
            "aegis_jobs",
            "aegis_audit_log",
            "aegis_approvals",
            "aegis_siem_logs",
            "aegis_ipsec_policies",
            "aegis_settings",
            "aegis_rules",
            "aegis_pcaps",
            "aegis_scans",
            "aegis_msf_jobs",
            "aegis_users",
            "aegis_revoked_tokens",
            "aegis_playbooks",
        ]
        with self._lock:
            rows = self._conn.execute(
                "SELECT table_name, COUNT(*) AS cnt FROM ddb_items GROUP BY table_name"
            ).fetchall()
        counts = {r["table_name"]: r["cnt"] for r in rows}
        all_names = sorted(set(known_tables) | set(counts.keys()))
        return [{"table_name": name, "item_count": counts.get(name, 0)} for name in all_names]

    # ------------------------------------------------------------------
    # S3 (AES-256-GCM KMS Envelope Encrypted)
    # ------------------------------------------------------------------
    def _safe_s3_filename(self, object_key: str) -> str:
        digest = hashlib.sha256(object_key.encode("utf-8")).hexdigest()[:24]
        return f"{digest}.enc"

    def s3_put_object(
        self,
        object_key: str,
        content: bytes,
        content_type: str = "application/octet-stream",
        metadata: dict[str, Any] | None = None,
        bucket: str = S3_BUCKET_NAME,
        worm_lock: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            existing = self._conn.execute(
                "SELECT object_lock_worm, sha256 FROM s3_objects WHERE bucket = ? AND object_key = ?",
                (bucket, object_key),
            ).fetchone()
            if existing and int(existing["object_lock_worm"]) == 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"S3 Object Lock (WORM) violation: '{object_key}' is immutable and cannot be overwritten.",
                )

        sha256_hex = hashlib.sha256(content).hexdigest()
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(self._kms_key)
        aad = f"{bucket}/{object_key}".encode("utf-8")
        ciphertext = aesgcm.encrypt(nonce, content, aad)
        envelope = nonce + ciphertext

        filename = self._safe_s3_filename(object_key)
        target = self.s3_dir / filename
        target.write_bytes(envelope)

        now = utc_now()
        meta_json = json.dumps(metadata or {})
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO s3_objects (
                    bucket, object_key, local_filename, content_type,
                    size_bytes, sha256, kms_key_id, object_lock_worm, metadata, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bucket, object_key) DO UPDATE SET
                    local_filename = excluded.local_filename,
                    content_type = excluded.content_type,
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    metadata = excluded.metadata,
                    created_at = excluded.created_at
                """,
                (
                    bucket,
                    object_key,
                    filename,
                    content_type,
                    len(content),
                    sha256_hex,
                    self._kms_key_id,
                    1 if worm_lock else 0,
                    meta_json,
                    now,
                ),
            )
            self._conn.commit()

        return {
            "bucket": bucket,
            "object_key": object_key,
            "content_type": content_type,
            "size_bytes": len(content),
            "sha256": sha256_hex,
            "kms_key_id": self._kms_key_id,
            "encryption": "SSE-KMS (AES-256-GCM)",
            "object_lock_worm": worm_lock,
            "metadata": metadata or {},
            "created_at": now,
        }

    def s3_get_object(self, object_key: str, bucket: str = S3_BUCKET_NAME) -> tuple[bytes, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM s3_objects WHERE bucket = ? AND object_key = ?",
                (bucket, object_key),
            ).fetchone()
        if not row:
            return None
        path = self.s3_dir / row["local_filename"]
        if not path.exists():
            return None
        envelope = path.read_bytes()
        nonce, ciphertext = envelope[:12], envelope[12:]
        aad = f"{bucket}/{object_key}".encode("utf-8")
        plaintext = AESGCM(self._kms_key).decrypt(nonce, ciphertext, aad)
        meta = {
            "bucket": row["bucket"],
            "object_key": row["object_key"],
            "content_type": row["content_type"],
            "size_bytes": row["size_bytes"],
            "sha256": row["sha256"],
            "kms_key_id": row["kms_key_id"],
            "encryption": "SSE-KMS (AES-256-GCM)",
            "object_lock_worm": bool(row["object_lock_worm"]),
            "metadata": json.loads(row["metadata"]),
            "created_at": row["created_at"],
        }
        return plaintext, meta

    def s3_list_objects(self, bucket: str = S3_BUCKET_NAME, prefix: str = "") -> list[dict[str, Any]]:
        with self._lock:
            if prefix:
                rows = self._conn.execute(
                    "SELECT * FROM s3_objects WHERE bucket = ? AND object_key LIKE ? ORDER BY created_at DESC",
                    (bucket, f"{prefix}%"),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM s3_objects WHERE bucket = ? ORDER BY created_at DESC",
                    (bucket,),
                ).fetchall()
        return [
            {
                "bucket": r["bucket"],
                "object_key": r["object_key"],
                "content_type": r["content_type"],
                "size_bytes": r["size_bytes"],
                "sha256": r["sha256"],
                "kms_key_id": r["kms_key_id"],
                "encryption": "SSE-KMS (AES-256-GCM)",
                "object_lock_worm": bool(r["object_lock_worm"]),
                "metadata": json.loads(r["metadata"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # SQS (+ DLQ)
    # ------------------------------------------------------------------
    def sqs_send_message(self, queue_name: str, body: dict[str, Any]) -> dict[str, Any]:
        msg_id = f"msg-{uuid.uuid4().hex[:16]}"
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sqs_messages (message_id, queue_name, body, status, receive_count, created_at, updated_at)
                VALUES (?, ?, ?, 'visible', 0, ?, ?)
                """,
                (msg_id, queue_name, json.dumps(body), now, now),
            )
            self._conn.commit()
        return {"message_id": msg_id, "queue_name": queue_name, "body": body, "status": "visible", "created_at": now}

    def sqs_receive_and_process(self, message_id: str, success: bool = True, error_reason: str | None = None) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock:
            row = self._conn.execute("SELECT * FROM sqs_messages WHERE message_id = ?", (message_id,)).fetchone()
            if not row:
                return None
            rc = row["receive_count"] + 1
            if success:
                self._conn.execute(
                    "UPDATE sqs_messages SET status = 'processed', receive_count = ?, updated_at = ? WHERE message_id = ?",
                    (rc, now, message_id),
                )
                status = "processed"
            else:
                self._conn.execute(
                    """
                    UPDATE sqs_messages
                    SET queue_name = 'aegis-security-dlq', status = 'dlq', receive_count = ?,
                        error_reason = ?, updated_at = ?
                    WHERE message_id = ?
                    """,
                    (rc, error_reason or "Processing failed", now, message_id),
                )
                status = "dlq"
            self._conn.commit()
        return {"message_id": message_id, "status": status, "receive_count": rc, "error_reason": error_reason}

    def sqs_redrive_dlq(self) -> int:
        now = utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE sqs_messages
                SET queue_name = 'aegis-security-events', status = 'processed',
                    error_reason = NULL, updated_at = ?
                WHERE queue_name = 'aegis-security-dlq' AND status = 'dlq'
                """,
                (now,),
            )
            self._conn.commit()
        return cur.rowcount

    def sqs_stats(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT queue_name, status, COUNT(*) AS cnt FROM sqs_messages GROUP BY queue_name, status"
            ).fetchall()
            recent = self._conn.execute(
                "SELECT * FROM sqs_messages ORDER BY created_at DESC LIMIT 30"
            ).fetchall()

        summary: dict[str, dict[str, int]] = {
            "aegis-security-events": {"visible": 0, "processed": 0, "dlq": 0},
            "aegis-security-dlq": {"visible": 0, "processed": 0, "dlq": 0},
        }
        for r in rows:
            q = summary.setdefault(r["queue_name"], {"visible": 0, "processed": 0, "dlq": 0})
            q[r["status"]] = r["cnt"]

        messages = [
            {
                "message_id": r["message_id"],
                "queue_name": r["queue_name"],
                "body": json.loads(r["body"]),
                "status": r["status"],
                "receive_count": r["receive_count"],
                "error_reason": r["error_reason"],
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
            for r in recent
        ]
        return {"queues": summary, "recent_messages": messages}

    # ------------------------------------------------------------------
    # EC2 Lab Fleet
    # ------------------------------------------------------------------
    def ec2_list_instances(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM ec2_instances ORDER BY instance_id").fetchall()
        return [json.loads(r["data"]) for r in rows]

    def ec2_get_instance(self, instance_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM ec2_instances WHERE instance_id = ?",
                (instance_id,),
            ).fetchone()
        return json.loads(row["data"]) if row else None

    def ec2_find_by_ip(self, ip: str) -> dict[str, Any] | None:
        for inst in self.ec2_list_instances():
            if inst.get("private_ip") == ip or inst.get("public_ip") == ip:
                return inst
        return None

    def ec2_create_instance(
        self,
        name: str,
        private_ip: str,
        instance_type: str = "t3.medium",
        os_name: str = "Ubuntu 24.04 LTS",
        security_groups: list[str] | None = None,
        open_ports: list[dict[str, Any]] | None = None,
        tags: dict[str, str] | None = None,
        cves: list[str] | None = None,
        tls_profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        instance_id = f"i-{uuid.uuid4().hex[:16]}"
        sgs = [s.strip() for s in (security_groups or ["sg-internal-mgmt"]) if s.strip()]
        inst: dict[str, Any] = {
            "instance_id": instance_id,
            "name": name.strip(),
            "private_ip": private_ip.strip(),
            "public_ip": None,
            "instance_type": instance_type.strip() or "t3.medium",
            "vpc_id": "vpc-aegis-dynamic",
            "subnet_id": "subnet-private-1a",
            "state": "running",
            "os": os_name.strip() or "Linux",
            "security_groups": sgs,
            "original_security_groups": list(sgs),
            "open_ports": open_ports or [],
            "tags": tags or {"ManagedBy": "AegisOps"},
            "cves": cves or [],
            "tls_profile": tls_profile,
        }
        with self._lock:
            self._conn.execute(
                "INSERT INTO ec2_instances (instance_id, data, updated_at) VALUES (?, ?, ?)",
                (instance_id, json.dumps(inst), utc_now()),
            )
            self._conn.commit()
        return inst

    def ec2_delete_instance(self, instance_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM ec2_instances WHERE instance_id = ?", (instance_id,))
            self._conn.commit()
        return cur.rowcount > 0

    def ec2_quarantine(self, instance_id: str, reason: str, actor: str) -> dict[str, Any] | None:
        inst = self.ec2_get_instance(instance_id)
        if not inst:
            return None
        before_sgs = list(inst.get("security_groups", []))
        if inst["state"] != "quarantined":
            inst["original_security_groups"] = before_sgs
        inst["security_groups"] = ["sg-quarantine-isolated"]
        inst["state"] = "quarantined"
        inst["quarantine_reason"] = reason
        inst["quarantined_by"] = actor
        inst["quarantined_at"] = utc_now()
        with self._lock:
            self._conn.execute(
                "UPDATE ec2_instances SET data = ?, updated_at = ? WHERE instance_id = ?",
                (json.dumps(inst), utc_now(), instance_id),
            )
            self._conn.commit()
        return {"instance": inst, "before_security_groups": before_sgs, "after_security_groups": inst["security_groups"]}

    def ec2_release(self, instance_id: str, actor: str) -> dict[str, Any] | None:
        inst = self.ec2_get_instance(instance_id)
        if not inst:
            return None
        before_sgs = list(inst.get("security_groups", []))
        restored = list(inst.get("original_security_groups") or ["sg-internal-mgmt"])
        inst["security_groups"] = restored
        inst["state"] = "running"
        inst["quarantine_reason"] = None
        inst["released_by"] = actor
        inst["released_at"] = utc_now()
        with self._lock:
            self._conn.execute(
                "UPDATE ec2_instances SET data = ?, updated_at = ? WHERE instance_id = ?",
                (json.dumps(inst), utc_now(), instance_id),
            )
            self._conn.commit()
        return {"instance": inst, "before_security_groups": before_sgs, "after_security_groups": restored}

    # ------------------------------------------------------------------
    # Lambda Registry & Invocation Log
    # ------------------------------------------------------------------
    def lambda_list_functions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT function_name, COUNT(*) AS cnt, MAX(created_at) AS last_run FROM lambda_invocations GROUP BY function_name"
            ).fetchall()
        stats = {r["function_name"]: {"count": r["cnt"], "last_run": r["last_run"]} for r in rows}
        out = []
        for fn in LAMBDA_REGISTRY:
            st = stats.get(fn["function_name"], {"count": 0, "last_run": None})
            out.append({**fn, "invocations": st["count"], "last_invoked_at": st["last_run"]})
        return out

    def lambda_record_invocation(
        self,
        function_name: str,
        status: str,
        duration_ms: int,
        input_summary: dict[str, Any],
        output_summary: dict[str, Any],
    ) -> dict[str, Any]:
        inv_id = f"inv-{uuid.uuid4().hex[:14]}"
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO lambda_invocations (invocation_id, function_name, status, duration_ms, input_summary, output_summary, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (inv_id, function_name, status, duration_ms, json.dumps(input_summary), json.dumps(output_summary), now),
            )
            self._conn.commit()
        return {
            "invocation_id": inv_id,
            "function_name": function_name,
            "status": status,
            "duration_ms": duration_ms,
            "input_summary": input_summary,
            "output_summary": output_summary,
            "created_at": now,
        }

    def lambda_list_invocations(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM lambda_invocations ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "invocation_id": r["invocation_id"],
                "function_name": r["function_name"],
                "status": r["status"],
                "duration_ms": r["duration_ms"],
                "input_summary": json.loads(r["input_summary"]),
                "output_summary": json.loads(r["output_summary"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]
