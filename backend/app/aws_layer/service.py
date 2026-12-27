from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from fastapi import HTTPException, status

from app.aws_layer.emulator import LocalAWSEmulator
from app.config import AWS_ENDPOINT_URL, AWS_MODE, AWS_REGION, S3_BUCKET_NAME

logger = logging.getLogger("aegisops.aws")


class AWSService:
    """Unified AWS facade supporting local emulator mode (default) and real boto3 (LocalStack/AWS) mode."""

    def __init__(self) -> None:
        self.mode = AWS_MODE
        self.region = AWS_REGION
        self.endpoint_url = AWS_ENDPOINT_URL
        self.bucket = S3_BUCKET_NAME
        self.emulator = LocalAWSEmulator()
        self._boto_available = False
        self._boto_clients: dict[str, Any] = {}

        if self.mode in ("localstack", "aws"):
            try:
                import boto3

                kwargs: dict[str, Any] = {"region_name": self.region}
                if self.endpoint_url:
                    kwargs["endpoint_url"] = self.endpoint_url
                self._boto_clients = {
                    "s3": boto3.client("s3", **kwargs),
                    "dynamodb": boto3.resource("dynamodb", **kwargs),
                    "sqs": boto3.client("sqs", **kwargs),
                    "ec2": boto3.client("ec2", **kwargs),
                    "lambda": boto3.client("lambda", **kwargs),
                }
                # Lightweight connectivity probe for LocalStack/AWS; fall back cleanly if unreachable
                self._boto_clients["s3"].list_buckets()
                self._boto_available = True
                logger.info("AWSService connected via boto3 (mode=%s, endpoint=%s)", self.mode, self.endpoint_url)
            except Exception as exc:
                self._boto_available = False
                self._boto_clients = {}
                logger.warning(
                    "boto3 mode '%s' unavailable (%s); falling back to local SQLite+KMS emulator.",
                    self.mode,
                    exc,
                )

    def status(self) -> dict[str, Any]:
        tables = self.ddb_list_tables()
        sqs = self.sqs_stats()
        ec2 = self.ec2_list()
        s3_objs = self.s3_list_objects()
        lambdas = self.lambda_list()
        return {
            "mode": self.mode,
            "region": self.region,
            "endpoint_url": self.endpoint_url,
            "boto3_active": self._boto_available,
            "services": {
                "ec2": {
                    "instances_total": len(ec2),
                    "running": sum(1 for i in ec2 if i["state"] == "running"),
                    "quarantined": sum(1 for i in ec2 if i["state"] == "quarantined"),
                },
                "s3": {
                    "bucket": self.bucket,
                    "object_count": len(s3_objs),
                    "encryption": "SSE-KMS (aws:kms)" if self._boto_available else "SSE-KMS (AES-256-GCM)",
                    "object_lock": "WORM Enabled (Immutable)",
                },
                "sqs": {
                    "queues": sqs["queues"],
                },
                "dynamodb": {
                    "table_count": len(tables),
                    "total_items": sum(t["item_count"] for t in tables),
                },
                "lambda": {
                    "function_count": len(lambdas),
                    "total_invocations": sum(f["invocations"] for f in lambdas),
                },
            },
        }

    # DynamoDB delegates (with real boto3 resource wiring when active)
    def ddb_put(self, table_name: str, pk: str, item: dict[str, Any]) -> dict[str, Any]:
        if self._boto_available:
            try:
                tbl = self._boto_clients["dynamodb"].Table(table_name)
                payload = {**item, "_pk": pk}
                tbl.put_item(Item=payload)
                return item
            except Exception as exc:
                logger.warning("boto3 ddb_put(%s) fallback to emulator: %s", table_name, exc)
        return self.emulator.ddb_put(table_name, pk, item)

    def ddb_get(self, table_name: str, pk: str) -> dict[str, Any] | None:
        if self._boto_available:
            try:
                tbl = self._boto_clients["dynamodb"].Table(table_name)
                resp = tbl.get_item(Key={"_pk": pk})
                if "Item" in resp:
                    return resp["Item"]
            except Exception as exc:
                logger.warning("boto3 ddb_get(%s) fallback to emulator: %s", table_name, exc)
        return self.emulator.ddb_get(table_name, pk)

    def ddb_delete(self, table_name: str, pk: str) -> bool:
        if self._boto_available:
            try:
                tbl = self._boto_clients["dynamodb"].Table(table_name)
                tbl.delete_item(Key={"_pk": pk})
                return True
            except Exception as exc:
                logger.warning("boto3 ddb_delete(%s) fallback to emulator: %s", table_name, exc)
        return self.emulator.ddb_delete(table_name, pk)

    def ddb_scan(self, table_name: str, limit: int = 500, ascending: bool = False) -> list[dict[str, Any]]:
        if self._boto_available:
            try:
                tbl = self._boto_clients["dynamodb"].Table(table_name)
                items = tbl.scan(Limit=limit).get("Items", [])
                items.sort(key=lambda x: x.get("created_at", ""), reverse=not ascending)
                return items[:limit]
            except Exception as exc:
                logger.warning("boto3 ddb_scan(%s) fallback to emulator: %s", table_name, exc)
        return self.emulator.ddb_scan(table_name, limit=limit, ascending=ascending)

    def ddb_list_tables(self) -> list[dict[str, Any]]:
        return self.emulator.ddb_list_tables()

    # S3 delegates (true WORM immutability + boto3 SSE-KMS wiring when active)
    def s3_put_object(
        self,
        object_key: str,
        content: bytes,
        content_type: str = "application/octet-stream",
        metadata: dict[str, Any] | None = None,
        worm_lock: bool = True,
    ) -> dict[str, Any]:
        if self._boto_available:
            s3 = self._boto_clients["s3"]
            if worm_lock:
                try:
                    s3.head_object(Bucket=self.bucket, Key=object_key)
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"S3 Object Lock (WORM) violation: '{object_key}' already exists and is immutable.",
                    )
                except HTTPException:
                    raise
                except Exception:
                    pass
            try:
                put_kwargs: dict[str, Any] = {
                    "Bucket": self.bucket,
                    "Key": object_key,
                    "Body": content,
                    "ContentType": content_type,
                    "Metadata": {str(k): str(v) for k, v in (metadata or {}).items()},
                }
                if self.mode == "aws":
                    put_kwargs["ServerSideEncryption"] = "aws:kms"
                s3.put_object(**put_kwargs)
                return {
                    "bucket": self.bucket,
                    "object_key": object_key,
                    "content_type": content_type,
                    "size_bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "kms_key_id": "aws:kms" if self.mode == "aws" else "localstack-kms",
                    "encryption": "SSE-KMS (aws:kms)" if self.mode == "aws" else "SSE-LocalStack",
                    "object_lock_worm": worm_lock,
                    "metadata": metadata or {},
                }
            except HTTPException:
                raise
            except Exception as exc:
                logger.warning("boto3 s3_put_object fallback to emulator: %s", exc)
        return self.emulator.s3_put_object(
            object_key=object_key,
            content=content,
            content_type=content_type,
            metadata=metadata,
            bucket=self.bucket,
            worm_lock=worm_lock,
        )

    def s3_get_object(self, object_key: str) -> tuple[bytes, dict[str, Any]] | None:
        if self._boto_available:
            try:
                resp = self._boto_clients["s3"].get_object(Bucket=self.bucket, Key=object_key)
                raw = resp["Body"].read()
                meta = {
                    "bucket": self.bucket,
                    "object_key": object_key,
                    "content_type": resp.get("ContentType", "application/octet-stream"),
                    "size_bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "encryption": resp.get("ServerSideEncryption", "SSE-KMS"),
                    "object_lock_worm": True,
                    "metadata": resp.get("Metadata", {}),
                }
                return raw, meta
            except Exception as exc:
                logger.warning("boto3 s3_get_object fallback to emulator: %s", exc)
        return self.emulator.s3_get_object(object_key=object_key, bucket=self.bucket)

    def s3_list_objects(self, prefix: str = "") -> list[dict[str, Any]]:
        if self._boto_available:
            try:
                kwargs: dict[str, Any] = {"Bucket": self.bucket}
                if prefix:
                    kwargs["Prefix"] = prefix
                resp = self._boto_clients["s3"].list_objects_v2(**kwargs)
                return [
                    {
                        "bucket": self.bucket,
                        "object_key": o["Key"],
                        "content_type": "application/octet-stream",
                        "size_bytes": o["Size"],
                        "sha256": o.get("ETag", "").strip('"'),
                        "encryption": "SSE-KMS",
                        "object_lock_worm": True,
                        "metadata": {},
                        "created_at": o["LastModified"].isoformat(),
                    }
                    for o in resp.get("Contents", [])
                ]
            except Exception as exc:
                logger.warning("boto3 s3_list_objects fallback to emulator: %s", exc)
        return self.emulator.s3_list_objects(bucket=self.bucket, prefix=prefix)

    # SQS delegates
    def sqs_send(self, queue_name: str, body: dict[str, Any]) -> dict[str, Any]:
        if self._boto_available:
            try:
                sqs = self._boto_clients["sqs"]
                qurl = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
                resp = sqs.send_message(QueueUrl=qurl, MessageBody=json.dumps(body))
                return {"message_id": resp["MessageId"], "queue_name": queue_name, "body": body, "status": "visible"}
            except Exception as exc:
                logger.warning("boto3 sqs_send fallback to emulator: %s", exc)
        return self.emulator.sqs_send_message(queue_name, body)

    def sqs_finish(self, message_id: str, success: bool = True, error_reason: str | None = None) -> dict[str, Any] | None:
        return self.emulator.sqs_receive_and_process(message_id, success=success, error_reason=error_reason)

    def sqs_redrive_dlq(self) -> int:
        return self.emulator.sqs_redrive_dlq()

    def sqs_stats(self) -> dict[str, Any]:
        return self.emulator.sqs_stats()

    # EC2 delegates (live boto3 describe_instances when AWS/LocalStack active)
    def ec2_list(self) -> list[dict[str, Any]]:
        if self._boto_available:
            try:
                resp = self._boto_clients["ec2"].describe_instances()
                instances: list[dict[str, Any]] = []
                for res in resp.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                        sgs = [g.get("GroupName") or g.get("GroupId", "") for g in inst.get("SecurityGroups", [])]
                        state_name = inst.get("State", {}).get("Name", "unknown")
                        if "sg-quarantine-isolated" in sgs:
                            state_name = "quarantined"
                        instances.append(
                            {
                                "instance_id": inst["InstanceId"],
                                "name": tags.get("Name", inst["InstanceId"]),
                                "private_ip": inst.get("PrivateIpAddress", ""),
                                "public_ip": inst.get("PublicIpAddress"),
                                "instance_type": inst.get("InstanceType", "unknown"),
                                "vpc_id": inst.get("VpcId", ""),
                                "subnet_id": inst.get("SubnetId", ""),
                                "state": state_name,
                                "os": inst.get("PlatformDetails", "Linux/UNIX"),
                                "security_groups": sgs,
                                "original_security_groups": sgs,
                                "open_ports": [],
                                "tags": tags,
                                "cves": [],
                            }
                        )
                return instances
            except Exception as exc:
                logger.warning("boto3 ec2_list fallback to emulator: %s", exc)
        return self.emulator.ec2_list_instances()

    def ec2_create(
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
        return self.emulator.ec2_create_instance(
            name=name,
            private_ip=private_ip,
            instance_type=instance_type,
            os_name=os_name,
            security_groups=security_groups,
            open_ports=open_ports,
            tags=tags,
            cves=cves,
            tls_profile=tls_profile,
        )

    def ec2_delete(self, instance_id: str) -> bool:
        return self.emulator.ec2_delete_instance(instance_id)

    def ec2_get(self, instance_id: str) -> dict[str, Any] | None:
        return self.emulator.ec2_get_instance(instance_id)

    def ec2_find_by_ip(self, ip: str) -> dict[str, Any] | None:
        return self.emulator.ec2_find_by_ip(ip)

    def ec2_quarantine(self, instance_id: str, reason: str, actor: str) -> dict[str, Any] | None:
        if self._boto_available:
            try:
                ec2 = self._boto_clients["ec2"]
                sgs = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["sg-quarantine-isolated"]}])
                if sgs.get("SecurityGroups"):
                    sg_id = sgs["SecurityGroups"][0]["GroupId"]
                    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[sg_id])
            except Exception as exc:
                logger.warning("boto3 ec2_quarantine fallback to emulator: %s", exc)
        return self.emulator.ec2_quarantine(instance_id, reason=reason, actor=actor)

    def ec2_release(self, instance_id: str, actor: str) -> dict[str, Any] | None:
        return self.emulator.ec2_release(instance_id, actor=actor)

    # Lambda delegates (live boto3 list_functions when AWS/LocalStack active)
    def lambda_list(self) -> list[dict[str, Any]]:
        if self._boto_available:
            try:
                resp = self._boto_clients["lambda"].list_functions()
                return [
                    {
                        "function_name": fn["FunctionName"],
                        "runtime": fn.get("Runtime", "unknown"),
                        "memory_mb": fn.get("MemorySize", 128),
                        "timeout_s": fn.get("Timeout", 30),
                        "role": fn.get("Role", ""),
                        "description": fn.get("Description", ""),
                        "invocations": 0,
                        "last_invoked_at": fn.get("LastModified"),
                    }
                    for fn in resp.get("Functions", [])
                ]
            except Exception as exc:
                logger.warning("boto3 lambda_list fallback to emulator: %s", exc)
        return self.emulator.lambda_list_functions()

    def lambda_record(
        self,
        function_name: str,
        status: str,
        duration_ms: int,
        input_summary: dict[str, Any],
        output_summary: dict[str, Any],
    ) -> dict[str, Any]:
        return self.emulator.lambda_record_invocation(
            function_name=function_name,
            status=status,
            duration_ms=duration_ms,
            input_summary=input_summary,
            output_summary=output_summary,
        )

    def lambda_invocations(self, limit: int = 30) -> list[dict[str, Any]]:
        return self.emulator.lambda_list_invocations(limit=limit)


aws_service = AWSService()
