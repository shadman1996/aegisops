from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.realtime import event_bus
from app.tools.crypto_openssl import audit_tls_endpoint
from app.tools.ids_suricata_snort import ALERTS_TABLE, evaluate_pcap_with_rules
from app.tools.ipsec_setkey import apply_ipsec_policy, list_ipsec_policies
from app.tools.pcap_wireshark import archive_pcap_to_s3, list_pcaps
from app.tools.scanner_nmap import run_nmap_scan
from app.tools.siem_kibana import log_event

JOBS_TABLE = "aegis_jobs"
PLAYBOOKS_TABLE = "aegis_playbooks"

STEP_ACTION_CATALOG: list[dict[str, str]] = [
    {"action": "sqs_enqueue", "label": "Enqueue Event in SQS", "service": "SQS"},
    {"action": "lambda_enrich", "label": "Lambda Enrich & Deduplicate", "service": "Lambda + DynamoDB"},
    {"action": "nmap_scan", "label": "Nmap Exposure Verification", "service": "Nmap Worker"},
    {"action": "tls_audit", "label": "OpenSSL TLS Compliance Audit", "service": "Lambda + OpenSSL"},
    {"action": "ids_evaluate", "label": "Evaluate Suricata & Snort Rules", "service": "Lambda + IDS"},
    {"action": "archive_pcap_s3", "label": "Archive PCAP to S3 WORM", "service": "S3 (SSE-KMS WORM)"},
    {"action": "apply_ipsec", "label": "Push Setkey IPsec Policy", "service": "EC2 + S3"},
    {"action": "ec2_quarantine", "label": "Quarantine EC2 Instance SG", "service": "EC2 + Lambda"},
    {"action": "archive_report_s3", "label": "Archive Incident JSON to S3", "service": "S3 (SSE-KMS WORM)"},
]

VALID_ACTIONS = {item["action"] for item in STEP_ACTION_CATALOG}

DEFAULT_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "playbook_id": "contain_compromised_host",
        "name": "Contain Compromised EC2 Host",
        "description": "SQS → Lambda Enrich → Nmap Verify → Archive PCAP/Report to S3 (WORM) → Quarantine EC2 SG.",
        "builtin": True,
        "steps": [
            {"action": "sqs_enqueue", "label": "Enqueue Containment Event"},
            {"action": "lambda_enrich", "label": "Lambda Enrich & Deduplicate"},
            {"action": "nmap_scan", "label": "Verify Port Exposure"},
            {"action": "archive_pcap_s3", "label": "Archive PCAP Evidence"},
            {"action": "archive_report_s3", "label": "Archive Forensic Bundle"},
            {"action": "ec2_quarantine", "label": "Quarantine EC2 Instance"},
        ],
    },
    {
        "playbook_id": "tls_crypto_audit",
        "name": "Fleet TLS & Certificate Audit",
        "description": "SQS → Lambda OpenSSL Audit across registered TLS-enabled EC2 endpoints → Archive Report to S3.",
        "builtin": True,
        "steps": [
            {"action": "sqs_enqueue", "label": "Enqueue TLS Audit Targets"},
            {"action": "tls_audit", "label": "Run OpenSSL TLS Compliance Audit"},
            {"action": "archive_report_s3", "label": "Archive Compliance Report"},
        ],
    },
    {
        "playbook_id": "ids_pcap_hunt",
        "name": "Automated IDS PCAP Hunt",
        "description": "SQS → Lambda runs all Suricata & Snort rules against capture → Generates Sguil Alerts → Seals PCAP in S3.",
        "builtin": True,
        "steps": [
            {"action": "sqs_enqueue", "label": "Enqueue PCAP Hunt Job"},
            {"action": "ids_evaluate", "label": "Evaluate Suricata & Snort Rules"},
            {"action": "archive_pcap_s3", "label": "Seal PCAP in S3 Evidence Locker"},
        ],
    },
    {
        "playbook_id": "ipsec_harden_tunnel",
        "name": "Harden IPsec Tunnel Policy",
        "description": "SQS → Pushes validated setkey/ip-xfrm policy to selected EC2 host and archives config to S3.",
        "builtin": True,
        "steps": [
            {"action": "sqs_enqueue", "label": "Enqueue IPsec Deployment"},
            {"action": "apply_ipsec", "label": "Push Setkey Policy & Archive"},
        ],
    },
]


def seed_default_playbooks() -> None:
    for pb in DEFAULT_PLAYBOOKS:
        if not aws_service.ddb_get(PLAYBOOKS_TABLE, pb["playbook_id"]):
            aws_service.ddb_put(
                PLAYBOOKS_TABLE,
                pb["playbook_id"],
                {
                    **pb,
                    "created_by": "system",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            )


def list_playbook_definitions() -> list[dict[str, Any]]:
    defs = aws_service.ddb_scan(PLAYBOOKS_TABLE, limit=100, ascending=True)
    # Alias `id` alongside `playbook_id` for UI compatibility
    return [{**d, "id": d["playbook_id"]} for d in defs]


def create_playbook_definition(
    name: str,
    description: str,
    steps: list[dict[str, str]],
    actor: str = "system",
) -> dict[str, Any]:
    clean_name = (name or "").strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Playbook name is required.")
    if not steps:
        raise HTTPException(status_code=400, detail="Playbook must contain at least one step.")

    validated_steps: list[dict[str, str]] = []
    for st in steps:
        action = str(st.get("action", "")).strip()
        if action not in VALID_ACTIONS:
            raise HTTPException(status_code=400, detail=f"Unsupported step action '{action}'. Allowed: {sorted(VALID_ACTIONS)}")
        meta = next(a for a in STEP_ACTION_CATALOG if a["action"] == action)
        validated_steps.append({"action": action, "label": (st.get("label") or meta["label"]).strip()})

    slug = re.sub(r"[^a-z0-9]+", "_", clean_name.lower()).strip("_")[:32] or "custom"
    playbook_id = f"pbdef_{slug}_{uuid.uuid4().hex[:6]}"
    doc = {
        "playbook_id": playbook_id,
        "id": playbook_id,
        "name": clean_name,
        "description": (description or "Custom SOAR workflow").strip(),
        "builtin": False,
        "steps": validated_steps,
        "created_by": actor,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    aws_service.ddb_put(PLAYBOOKS_TABLE, playbook_id, doc)
    log_event(
        source="aws_soar",
        event_type="playbook_created",
        severity="INFO",
        message=f"Created custom SOAR playbook '{clean_name}' ({len(validated_steps)} steps)",
        actor=actor,
        metadata={"playbook_id": playbook_id},
    )
    return doc


def delete_playbook_definition(playbook_id: str) -> bool:
    doc = aws_service.ddb_get(PLAYBOOKS_TABLE, playbook_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Playbook '{playbook_id}' not found.")
    return aws_service.ddb_delete(PLAYBOOKS_TABLE, playbook_id)


def _step_record(name: str, service: str, status: str, detail: str, started: float) -> dict[str, Any]:
    return {
        "step": name,
        "aws_service": service,
        "status": status,
        "detail": detail,
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _resolve_target_instance(params: dict[str, Any], alert: dict[str, Any] | None) -> dict[str, Any] | None:
    instance_id = params.get("instance_id")
    if not instance_id and alert:
        instance_id = alert.get("target_instance_id")
    if instance_id:
        inst = aws_service.ec2_get(instance_id)
        if not inst:
            raise HTTPException(status_code=404, detail=f"EC2 instance '{instance_id}' not found.")
        return inst
    fleet = aws_service.ec2_list()
    running = [i for i in fleet if i.get("state") == "running"]
    return running[0] if running else (fleet[0] if fleet else None)


def _resolve_tls_targets(params: dict[str, Any], inst: dict[str, Any] | None) -> list[tuple[str, int]]:
    explicit = params.get("targets")
    if explicit and isinstance(explicit, list):
        out: list[tuple[str, int]] = []
        for entry in explicit:
            if isinstance(entry, str) and ":" in entry:
                h, p_str = entry.rsplit(":", 1)
                out.append((h, int(p_str)))
            else:
                h_str = str(entry)
                matched = aws_service.ec2_find_by_ip(h_str)
                port = 443
                if matched:
                    tls_p = next((p["port"] for p in matched.get("open_ports", []) if p.get("port") in (443, 8443)), None)
                    if tls_p:
                        port = tls_p
                out.append((h_str, port))
        return out

    targets: list[tuple[str, int]] = []
    candidates = aws_service.ec2_list()
    if params.get("instance_id") and inst:
        candidates = [inst]
    for host in candidates:
        tls_port = next(
            (p["port"] for p in host.get("open_ports", []) if p.get("port") in (443, 8443) or "https" in str(p.get("service", "")).lower()),
            None,
        )
        if tls_port:
            targets.append((host["private_ip"], int(tls_port)))
    if not targets and inst:
        targets.append((inst["private_ip"], 443))
    return targets


def run_playbook(playbook_name: str, params: dict[str, Any], actor: str = "system") -> dict[str, Any]:
    pb_id = playbook_name.strip()
    pb_def = aws_service.ddb_get(PLAYBOOKS_TABLE, pb_id)
    if not pb_def:
        raise HTTPException(status_code=404, detail=f"Playbook '{pb_id}' not found in aegis_playbooks.")

    job_id = f"pb-{uuid.uuid4().hex[:10]}"
    alert_id = params.get("alert_id")
    alert = aws_service.ddb_get(ALERTS_TABLE, alert_id) if alert_id else None
    inst = _resolve_target_instance(params, alert)

    steps_trace: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {"s3_keys": []}
    sqs_msg_id: str | None = None
    last_scan: dict[str, Any] | None = None

    for step_spec in pb_def.get("steps", []):
        action = step_spec["action"]
        label = step_spec.get("label", action)
        t0 = time.perf_counter()

        if action == "sqs_enqueue":
            msg = aws_service.sqs_send(
                "aegis-security-events",
                {
                    "playbook": pb_id,
                    "job_id": job_id,
                    "instance_id": inst["instance_id"] if inst else None,
                    "alert_id": alert_id,
                    "actor": actor,
                },
            )
            sqs_msg_id = msg["message_id"]
            steps_trace.append(_step_record(label, "SQS", "OK", f"Queued {sqs_msg_id} in aegis-security-events", t0))

        elif action == "lambda_enrich":
            if not inst:
                steps_trace.append(_step_record(label, "Lambda + DynamoDB", "SKIPPED", "No registered EC2 host available", t0))
                continue
            already_q = inst.get("state") == "quarantined"
            aws_service.lambda_record(
                "alert_enricher",
                "SUCCESS",
                max(5, int((time.perf_counter() - t0) * 1000)),
                {"instance_id": inst["instance_id"], "alert_id": alert_id},
                {"host": inst["name"], "ip": inst["private_ip"], "already_quarantined": already_q},
            )
            steps_trace.append(
                _step_record(label, "Lambda + DynamoDB", "OK", f"Correlated {inst['name']} ({inst['private_ip']}); prior_state={inst['state']}", t0)
            )

        elif action == "nmap_scan":
            if not inst:
                raise HTTPException(status_code=400, detail="No registered EC2 host available to scan.")
            scan = run_nmap_scan(f"{inst['private_ip']}/32", profile="quick", actor=f"soar:{actor}")
            last_scan = scan
            artifacts["scan_id"] = scan["scan_id"]
            steps_trace.append(_step_record(label, "Nmap Worker", "OK", f"Scan {scan['scan_id']} observed {scan['total_open_ports']} open port(s)", t0))

        elif action == "tls_audit":
            targets = _resolve_tls_targets(params, inst)
            if not targets:
                steps_trace.append(_step_record(label, "Lambda + OpenSSL", "SKIPPED", "No TLS targets found in fleet", t0))
                continue
            reports = [audit_tls_endpoint(host, port=port, actor=f"soar:{actor}") for host, port in targets]
            aws_service.lambda_record(
                "tls_compliance_auditor",
                "SUCCESS",
                max(10, int((time.perf_counter() - t0) * 1000)),
                {"targets": [f"{h}:{p}" for h, p in targets]},
                {"grades": {f"{r['host']}:{r['port']}": r["grade"] for r in reports}},
            )
            artifacts["tls_reports"] = reports
            summary = ", ".join(f"{r['host']}:{r['port']}={r['grade']}" for r in reports)
            steps_trace.append(_step_record(label, "Lambda + OpenSSL", "OK", f"Grades: {summary}", t0))

        elif action == "ids_evaluate":
            pcap_id = params.get("pcap_id") or (alert.get("pcap_id") if alert else None)
            if not pcap_id:
                all_p = list_pcaps()
                if not all_p:
                    raise HTTPException(status_code=400, detail="No PCAP available to hunt.")
                pcap_id = all_p[0]["pcap_id"]
            res = evaluate_pcap_with_rules(pcap_id, actor=f"soar:{actor}")
            artifacts["ids_result"] = res
            aws_service.lambda_record(
                "pcap_forensic_archiver",
                "SUCCESS",
                max(10, int((time.perf_counter() - t0) * 1000)),
                {"pcap_id": pcap_id},
                {"alerts_generated": res["alerts_generated"], "deduplicated": res.get("deduplicated", 0)},
            )
            steps_trace.append(
                _step_record(label, "Lambda + IDS", "OK", f"Inspected {res['packets_inspected']} pkts → {res['alerts_generated']} new, {res.get('deduplicated', 0)} dedup", t0)
            )

        elif action == "archive_pcap_s3":
            pcap_id = params.get("pcap_id") or (alert.get("pcap_id") if alert else None)
            if not pcap_id:
                all_p = list_pcaps()
                pcap_id = all_p[0]["pcap_id"] if all_p else None
            if pcap_id:
                s3_meta = archive_pcap_to_s3(pcap_id, actor=f"soar:{actor}")
                artifacts["s3_keys"].append(s3_meta["object_key"])
                steps_trace.append(_step_record(label, "S3 (SSE-KMS WORM)", "OK", f"Sealed {s3_meta['object_key']}", t0))
            else:
                steps_trace.append(_step_record(label, "S3 (SSE-KMS WORM)", "SKIPPED", "No PCAP linked to archive", t0))

        elif action == "apply_ipsec":
            if not inst:
                raise HTTPException(status_code=400, detail="No registered EC2 host available for IPsec policy.")
            policy_id = params.get("policy_id")
            if not policy_id:
                pols = list_ipsec_policies()
                if not pols:
                    raise HTTPException(status_code=400, detail="No IPsec policy found.")
                policy_id = pols[0]["policy_id"]
            applied = apply_ipsec_policy(policy_id, inst["instance_id"], actor=f"soar:{actor}")
            artifacts["s3_keys"].append(applied["s3_evidence_key"])
            steps_trace.append(_step_record(label, "EC2 + S3", "OK", f"Applied {policy_id} to {applied['instance']['name']}", t0))

        elif action == "ec2_quarantine":
            if not inst:
                raise HTTPException(status_code=400, detail="No registered EC2 host available to quarantine.")
            qres = aws_service.ec2_quarantine(
                inst["instance_id"],
                reason=f"SOAR Playbook {job_id}" + (f" (Alert {alert_id})" if alert_id else ""),
                actor=actor,
            )
            inst = qres["instance"]
            aws_service.lambda_record(
                "ec2_quarantine_handler",
                "SUCCESS",
                max(8, int((time.perf_counter() - t0) * 1000)),
                {"instance_id": inst["instance_id"]},
                {"before": qres["before_security_groups"], "after": qres["after_security_groups"]},
            )
            steps_trace.append(
                _step_record(label, "EC2 + Lambda", "OK", f"SG swapped {qres['before_security_groups']} → {qres['after_security_groups']}", t0)
            )
            if alert:
                alert["status"] = "RESOLVED"
                alert.setdefault("notes", []).append(
                    {"author": f"soar:{actor}", "text": f"Automated containment executed ({job_id}).", "timestamp": datetime.now(timezone.utc).isoformat()}
                )
                aws_service.ddb_put(ALERTS_TABLE, alert["alert_id"], alert)

        elif action == "archive_report_s3":
            target_label = inst["name"] if inst else "fleet"
            report_key = f"incidents/{job_id}_{pb_id}_{target_label}.json"
            payload = {
                "job_id": job_id,
                "playbook": pb_id,
                "instance": inst,
                "alert": alert,
                "scan": last_scan,
                "tls_reports": artifacts.get("tls_reports"),
                "ids_result": artifacts.get("ids_result"),
            }
            aws_service.s3_put_object(
                report_key,
                json.dumps(payload, indent=2).encode("utf-8"),
                content_type="application/json",
                metadata={"playbook": pb_id, "job_id": job_id},
                worm_lock=True,
            )
            artifacts["s3_keys"].append(report_key)
            aws_service.lambda_record(
                "pcap_forensic_archiver",
                "SUCCESS",
                max(6, int((time.perf_counter() - t0) * 1000)),
                {"job_id": job_id},
                {"s3_key": report_key},
            )
            steps_trace.append(_step_record(label, "S3 (SSE-KMS WORM)", "OK", f"Saved {report_key}", t0))

    if sqs_msg_id:
        aws_service.sqs_finish(sqs_msg_id, success=True)

    job_doc = {
        "job_id": job_id,
        "playbook": pb_id,
        "playbook_name": pb_def.get("name", pb_id),
        "status": "COMPLETED",
        "executed_by": actor,
        "target_instance_id": inst["instance_id"] if inst else None,
        "steps": steps_trace,
        "artifacts": artifacts,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    aws_service.ddb_put(JOBS_TABLE, job_id, job_doc)
    event_bus.publish("soar", {"job_id": job_id, "playbook": pb_id, "status": "COMPLETED", "steps": len(steps_trace)})
    log_event(
        source="aws_soar",
        event_type="playbook_completed",
        severity="INFO",
        message=f"SOAR Playbook '{pb_def.get('name', pb_id)}' completed ({len(steps_trace)} steps) [{job_id}]",
        actor=actor,
        metadata={"job_id": job_id, "playbook": pb_id},
    )
    return job_doc


def list_playbook_jobs() -> list[dict[str, Any]]:
    return aws_service.ddb_scan(JOBS_TABLE, limit=40, ascending=False)
