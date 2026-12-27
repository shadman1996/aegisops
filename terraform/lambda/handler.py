"""AWS Lambda SQS consumer for AegisOps automated SOAR containment and evidence archival."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

import boto3

S3_BUCKET = os.environ.get("AEGIS_S3_BUCKET", "")
AWS_REGION = os.environ.get("AEGIS_REGION", "us-east-1")
QUARANTINE_SG = os.environ.get("QUARANTINE_SG", "")

s3_client = boto3.client("s3", region_name=AWS_REGION)
ec2_client = boto3.client("ec2", region_name=AWS_REGION)


def _archive_event(message_id: str, payload: dict[str, Any]) -> str | None:
    if not S3_BUCKET:
        return None
    key = f"lambda-events/{datetime.now(timezone.utc).strftime('%Y/%m/%d')}/{message_id}.json"
    body = json.dumps(
        {
            "message_id": message_id,
            "processed_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        },
        indent=2,
    ).encode("utf-8")
    s3_client.put_object(
        Bucket=S3_BUCKET,
        Key=key,
        Body=body,
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
    )
    return key


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    processed: list[dict[str, Any]] = []
    batch_item_failures: list[dict[str, str]] = []

    for record in event.get("Records", []):
        msg_id = record.get("messageId", "unknown")
        try:
            payload = json.loads(record.get("body", "{}"))
            s3_key = _archive_event(msg_id, payload)

            action_taken = "archived"
            instance_id = payload.get("instance_id")
            if payload.get("playbook") == "contain_compromised_host" and instance_id and QUARANTINE_SG:
                ec2_client.modify_instance_attribute(InstanceId=instance_id, Groups=[QUARANTINE_SG])
                action_taken = f"quarantined:{instance_id}"

            processed.append({"message_id": msg_id, "s3_key": s3_key, "action": action_taken})
        except Exception:
            batch_item_failures.append({"itemIdentifier": msg_id})

    return {
        "processed": processed,
        "batchItemFailures": batch_item_failures,
    }
