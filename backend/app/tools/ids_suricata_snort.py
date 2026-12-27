from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.realtime import event_bus
from app.security.guardrails import audit_logger
from app.tools.pcap_wireshark import get_pcap_path, parse_pcap_file
from app.tools.siem_kibana import log_event

RULES_TABLE = "aegis_rules"
ALERTS_TABLE = "aegis_alerts"

RULE_RE = re.compile(
    r"^(?P<action>alert|drop|pass|log)\s+(?P<proto>\w+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s*->\s*(?P<dst>\S+)\s+(?P<dport>\S+)\s*\((?P<opts>.*)\)\s*$",
    re.IGNORECASE,
)

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "rule-100001",
        "engine": "suricata",
        "enabled": True,
        "severity": "CRITICAL",
        "raw": 'alert tcp any any -> any 80 (msg:"ET WEB_SERVER SQL Injection UNION SELECT Probe"; content:"UNION SELECT"; classtype:web-application-attack; sid:1000001; rev:1;)',
    },
    {
        "rule_id": "rule-100002",
        "engine": "snort",
        "enabled": True,
        "severity": "HIGH",
        "raw": 'alert tcp any any -> any any (msg:"SCAN Nmap SYN Stealth Probe Detected"; flags:S; classtype:attempted-recon; sid:1000002; rev:1;)',
    },
    {
        "rule_id": "rule-100003",
        "engine": "suricata",
        "enabled": True,
        "severity": "HIGH",
        "raw": 'alert tcp any any -> any 22 (msg:"ET SCAN SSH Brute Force Auth Failure"; content:"AUTH_FAIL"; classtype:attempted-admin; sid:1000003; rev:1;)',
    },
    {
        "rule_id": "rule-100004",
        "engine": "suricata",
        "enabled": True,
        "severity": "HIGH",
        "raw": 'alert udp any any -> any 53 (msg:"POLICY Suspected DNS Tunneling Exfil Domain"; content:"exfil"; classtype:policy-violation; sid:1000004; rev:1;)',
    },
    {
        "rule_id": "rule-100005",
        "engine": "snort",
        "enabled": True,
        "severity": "MEDIUM",
        "raw": 'alert tcp any any -> any 8080 (msg:"POLICY Cleartext HTTP Basic Authorization Header"; content:"Authorization: Basic"; classtype:policy-violation; sid:1000005; rev:1;)',
    },
    {
        "rule_id": "rule-100006",
        "engine": "suricata",
        "enabled": True,
        "severity": "CRITICAL",
        "raw": 'alert tcp any any -> any any (msg:"MALWARE Metasploit Meterpreter Reverse Shell Signature"; content:"METERPRETER"; classtype:trojan-activity; sid:1000006; rev:1;)',
    },
]


def parse_ids_rule(raw: str) -> dict[str, Any]:
    m = RULE_RE.match(raw.strip())
    if not m:
        raise HTTPException(
            status_code=400,
            detail="Invalid Suricata/Snort rule syntax. Expected: action proto src sport -> dst dport (msg:\"...\"; sid:...;)",
        )
    opts_str = m.group("opts")
    opts: dict[str, Any] = {"contents": [], "pcres": []}
    for kv in re.finditer(r'(\w+)\s*:\s*("([^"]*)"|[^;]+)', opts_str):
        k = kv.group(1).lower()
        v = kv.group(3) if kv.group(3) is not None else kv.group(2).strip()
        if k == "content":
            opts["contents"].append(v)
        elif k == "pcre":
            pattern, rx_flags = _parse_pcre_expr(v)
            try:
                re.compile(pattern, rx_flags)
            except re.error as exc:
                raise HTTPException(status_code=400, detail=f"Invalid PCRE regex '{v}': {exc}") from exc
            opts["pcres"].append(v)
        else:
            opts[k] = v

    if "msg" not in opts or "sid" not in opts:
        raise HTTPException(status_code=400, detail="Rule must include both msg and sid options.")

    return {
        "action": m.group("action").lower(),
        "proto": m.group("proto").lower(),
        "src": m.group("src"),
        "sport": m.group("sport"),
        "dst": m.group("dst"),
        "dport": m.group("dport"),
        "msg": opts.get("msg", "IDS Alert"),
        "sid": str(opts.get("sid", "0")),
        "rev": str(opts.get("rev", "1")),
        "classtype": opts.get("classtype", "misc-activity"),
        "flags": opts.get("flags", "").upper(),
        "contents": opts["contents"],
        "pcres": opts["pcres"],
    }


def _parse_pcre_expr(raw_pcre: str) -> tuple[str, int]:
    expr = raw_pcre.strip()
    flags = 0
    if expr.startswith("/") and expr.rfind("/") > 0:
        last_slash = expr.rfind("/")
        pattern = expr[1:last_slash]
        flag_str = expr[last_slash + 1 :]
        if "i" in flag_str:
            flags |= re.IGNORECASE
        if "s" in flag_str:
            flags |= re.DOTALL
        if "m" in flag_str:
            flags |= re.MULTILINE
        return pattern, flags
    return expr, flags


def _ip_matches(rule_ip: str, pkt_ip: str) -> bool:
    r = (rule_ip or "any").strip()
    if r.lower() in ("any", "$home_net", "$external_net"):
        return True
    negate = r.startswith("!")
    if negate:
        r = r[1:].strip()
    try:
        net = ipaddress.ip_network(r, strict=False)
        addr = ipaddress.ip_address(pkt_ip)
        matched = addr in net
    except ValueError:
        matched = pkt_ip == r
    return (not matched) if negate else matched


def seed_default_rules() -> None:
    if aws_service.ddb_scan(RULES_TABLE, limit=1):
        return
    for r in DEFAULT_RULES:
        parsed = parse_ids_rule(r["raw"])
        aws_service.ddb_put(
            RULES_TABLE,
            r["rule_id"],
            {
                **r,
                "parsed": parsed,
                "msg": parsed["msg"],
                "sid": parsed["sid"],
                "proto": parsed["proto"],
                "classtype": parsed["classtype"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        )


def list_rules(engine: str | None = None) -> list[dict[str, Any]]:
    rules = aws_service.ddb_scan(RULES_TABLE, limit=200, ascending=True)
    if engine and engine.lower() != "all":
        rules = [r for r in rules if r.get("engine") == engine.lower()]
    return rules


def create_rule(raw: str, engine: str = "suricata", severity: str = "HIGH", actor: str = "system") -> dict[str, Any]:
    eng = engine.lower()
    if eng not in ("suricata", "snort"):
        raise HTTPException(status_code=400, detail="Engine must be 'suricata' or 'snort'.")
    parsed = parse_ids_rule(raw)
    rule_id = f"rule-{uuid.uuid4().hex[:8]}"
    doc = {
        "rule_id": rule_id,
        "engine": eng,
        "enabled": True,
        "severity": severity.upper(),
        "raw": raw.strip(),
        "parsed": parsed,
        "msg": parsed["msg"],
        "sid": parsed["sid"],
        "proto": parsed["proto"],
        "classtype": parsed["classtype"],
        "created_by": actor,
    }
    aws_service.ddb_put(RULES_TABLE, rule_id, doc)
    log_event(
        source=eng,
        event_type="rule_created",
        severity="INFO",
        message=f"Added {eng} rule SID {parsed['sid']}: {parsed['msg']}",
        actor=actor,
        metadata={"rule_id": rule_id},
    )
    return doc


def toggle_rule(rule_id: str, enabled: bool, actor: str = "system") -> dict[str, Any]:
    rule = aws_service.ddb_get(RULES_TABLE, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    rule["enabled"] = enabled
    aws_service.ddb_put(RULES_TABLE, rule_id, rule)
    log_event(
        source=rule["engine"],
        event_type="rule_toggled",
        severity="INFO",
        message=f"Rule SID {rule['sid']} set to {'ENABLED' if enabled else 'DISABLED'}",
        actor=actor,
    )
    return rule


def _port_matches(rule_port: str, pkt_port: int | None) -> bool:
    if rule_port.lower() == "any":
        return True
    if pkt_port is None:
        return False
    return str(pkt_port) == rule_port


def _proto_matches(rule_proto: str, pkt_proto: str) -> bool:
    rp = rule_proto.lower()
    pp = pkt_proto.lower()
    if rp == "any" or rp == "ip":
        return True
    if rp == "tcp" and pp in ("tcp", "http", "ssh", "tlsv1.3"):
        return True
    if rp == "udp" and pp in ("udp", "dns"):
        return True
    return rp == pp


def evaluate_pcap_with_rules(pcap_id: str, actor: str = "system") -> dict[str, Any]:
    path, pcap_rec = get_pcap_path(pcap_id)
    packets = parse_pcap_file(path)
    rules = [r for r in list_rules() if r.get("enabled")]
    existing_alerts = aws_service.ddb_scan(ALERTS_TABLE, limit=500, ascending=False)
    existing_by_key = {(a.get("pcap_id"), a.get("rule_id")): a for a in existing_alerts}
    generated_alerts: list[dict[str, Any]] = []
    deduplicated_count = 0

    for rule in rules:
        parsed = rule.get("parsed") or parse_ids_rule(rule["raw"])
        matched_packets: list[dict[str, Any]] = []

        for pkt in packets:
            if not _proto_matches(parsed["proto"], pkt["protocol"]):
                continue
            if not _ip_matches(parsed.get("src", "any"), pkt["src_ip"]):
                continue
            if not _ip_matches(parsed.get("dst", "any"), pkt["dst_ip"]):
                continue
            if not _port_matches(parsed.get("sport", "any"), pkt.get("src_port")):
                continue
            if not _port_matches(parsed["dport"], pkt.get("dst_port")) and not _port_matches(parsed["dport"], pkt.get("src_port")):
                continue
            if parsed.get("flags"):
                if parsed["flags"] == "S":
                    if "SYN" not in pkt.get("tcp_flags", "") or "ACK" in pkt.get("tcp_flags", ""):
                        continue
                elif parsed["flags"] not in pkt.get("tcp_flags", ""):
                    continue
            contents = parsed.get("contents", [])
            haystack_raw = pkt.get("payload_text", "") + " " + pkt.get("info", "")
            if contents:
                haystack_low = haystack_raw.lower()
                if not all(c.lower() in haystack_low for c in contents):
                    continue
            pcres = parsed.get("pcres", [])
            if pcres:
                pcre_ok = True
                for expr in pcres:
                    pat, rx_flags = _parse_pcre_expr(expr)
                    if not re.search(pat, haystack_raw, rx_flags):
                        pcre_ok = False
                        break
                if not pcre_ok:
                    continue
            matched_packets.append(pkt)

        if matched_packets:
            dedup_key = (pcap_id, rule["rule_id"])
            if dedup_key in existing_by_key:
                existing_alert = existing_by_key[dedup_key]
                merged_nos = sorted(set(existing_alert.get("matched_packet_nos", [])) | {p["no"] for p in matched_packets})
                existing_alert["matched_packet_nos"] = merged_nos
                existing_alert["match_count"] = len(merged_nos)
                aws_service.ddb_put(ALERTS_TABLE, existing_alert["alert_id"], existing_alert)
                deduplicated_count += 1
                continue

            first = matched_packets[0]
            alert_id = f"alt-{uuid.uuid4().hex[:10]}"
            ec2_target = aws_service.ec2_find_by_ip(first["dst_ip"]) or aws_service.ec2_find_by_ip(first["src_ip"])
            eve = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "alert",
                "src_ip": first["src_ip"],
                "src_port": first.get("src_port"),
                "dest_ip": first["dst_ip"],
                "dest_port": first.get("dst_port"),
                "proto": first["protocol"],
                "alert": {
                    "action": "allowed",
                    "signature_id": int(parsed["sid"]) if str(parsed["sid"]).isdigit() else parsed["sid"],
                    "signature": parsed["msg"],
                    "category": parsed.get("classtype", "misc-activity"),
                    "severity": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}.get(rule.get("severity", "HIGH"), 2),
                },
            }
            alert_doc = {
                "alert_id": alert_id,
                "engine": rule["engine"],
                "rule_id": rule["rule_id"],
                "sid": parsed["sid"],
                "signature": parsed["msg"],
                "classtype": parsed.get("classtype", "misc-activity"),
                "severity": rule.get("severity", "HIGH"),
                "status": "NEW",
                "src_ip": first["src_ip"],
                "dst_ip": first["dst_ip"],
                "dst_port": first.get("dst_port"),
                "protocol": first["protocol"],
                "pcap_id": pcap_id,
                "pcap_filename": pcap_rec["filename"],
                "matched_packet_nos": [p["no"] for p in matched_packets],
                "match_count": len(matched_packets),
                "target_instance_id": ec2_target["instance_id"] if ec2_target else None,
                "target_instance_name": ec2_target["name"] if ec2_target else None,
                "notes": [],
                "eve_json": eve,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            aws_service.ddb_put(ALERTS_TABLE, alert_id, alert_doc)
            existing_by_key[dedup_key] = alert_doc
            generated_alerts.append(alert_doc)
            event_bus.publish("alerts", {"action": "new_alert", "alert_id": alert_id, "severity": alert_doc["severity"], "signature": alert_doc["signature"]})
            log_event(
                source=rule["engine"],
                event_type="ids_alert",
                severity=rule.get("severity", "HIGH"),
                message=f"[SID {parsed['sid']}] {parsed['msg']} ({first['src_ip']} → {first['dst_ip']}, {len(matched_packets)} pkt(s))",
                src_ip=first["src_ip"],
                dst_ip=first["dst_ip"],
                actor=actor,
                metadata={"alert_id": alert_id, "pcap_id": pcap_id, "sid": parsed["sid"]},
            )

    return {
        "pcap_id": pcap_id,
        "pcap_filename": pcap_rec["filename"],
        "packets_inspected": len(packets),
        "rules_evaluated": len(rules),
        "alerts_generated": len(generated_alerts),
        "deduplicated": deduplicated_count,
        "alerts": generated_alerts,
    }


def build_incident_report(alert_id: str) -> dict[str, Any]:
    alert = aws_service.ddb_get(ALERTS_TABLE, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")

    matched_packets: list[dict[str, Any]] = []
    if alert.get("pcap_id"):
        try:
            path, _ = get_pcap_path(alert["pcap_id"])
            all_pkts = parse_pcap_file(path)
            wanted = set(alert.get("matched_packet_nos", []))
            matched_packets = [
                {
                    "no": p["no"],
                    "relative_time": p["relative_time"],
                    "src_ip": p["src_ip"],
                    "dst_ip": p["dst_ip"],
                    "protocol": p["protocol"],
                    "length": p["length"],
                    "info": p["info"],
                }
                for p in all_pkts
                if p["no"] in wanted
            ]
        except Exception:
            matched_packets = []

    target_ec2 = aws_service.ec2_get(alert["target_instance_id"]) if alert.get("target_instance_id") else None
    s3_evidence = [
        o for o in aws_service.s3_list_objects()
        if alert_id in o.get("object_key", "")
        or (alert.get("pcap_id") and alert["pcap_id"] in o.get("object_key", ""))
        or (target_ec2 and target_ec2["name"] in o.get("object_key", ""))
    ]
    chain = audit_logger.verify_chain()
    generated_at = datetime.now(timezone.utc).isoformat()

    report_json = {
        "report_type": "AegisOps Forensic Incident Report",
        "generated_at": generated_at,
        "alert": alert,
        "matched_packets": matched_packets,
        "target_ec2": target_ec2,
        "s3_evidence_artifacts": s3_evidence,
        "audit_chain_integrity": chain,
    }

    pkt_rows = "\n".join(
        f"| {p['no']} | {p['relative_time']:.4f}s | `{p['src_ip']}` | `{p['dst_ip']}` | {p['protocol']} | {p['info']} |"
        for p in matched_packets
    ) or "| - | - | - | - | - | No packet records available |"

    notes_md = "\n".join(
        f"- **{n['author']}** ({n['timestamp']}): {n['text']}" for n in alert.get("notes", [])
    ) or "- None recorded."

    s3_md = "\n".join(
        f"- `{o['object_key']}` — SHA-256: `{o['sha256']}` ({o['encryption']}, WORM={o['object_lock_worm']})"
        for o in s3_evidence
    ) or "- No S3 WORM evidence artifacts linked yet."

    md = (
        f"# Forensic Incident Report — {alert['alert_id']}\n\n"
        f"- **Generated (UTC):** {generated_at}\n"
        f"- **Engine / SID:** `{alert['engine'].upper()}` / SID `{alert['sid']}`\n"
        f"- **Signature:** {alert['signature']}\n"
        f"- **Severity:** `{alert['severity']}` | **Status:** `{alert['status']}`\n"
        f"- **Flow:** `{alert['src_ip']}` → `{alert['dst_ip']}` ({alert['protocol']})\n"
        f"- **Source Capture:** `{alert.get('pcap_filename')}` (`{alert.get('pcap_id')}`)\n"
        f"- **Target EC2:** `{target_ec2['name']} ({target_ec2['instance_id']}) — state={target_ec2['state']}`\n\n" if target_ec2 else
        f"# Forensic Incident Report — {alert['alert_id']}\n\n"
        f"- **Generated (UTC):** {generated_at}\n"
        f"- **Engine / SID:** `{alert['engine'].upper()}` / SID `{alert['sid']}`\n"
        f"- **Signature:** {alert['signature']}\n"
        f"- **Severity:** `{alert['severity']}` | **Status:** `{alert['status']}`\n"
        f"- **Flow:** `{alert['src_ip']}` → `{alert['dst_ip']}` ({alert['protocol']})\n"
        f"- **Source Capture:** `{alert.get('pcap_filename')}` (`{alert.get('pcap_id')}`)\n\n"
    )
    md += (
        f"## Matched Packet Summary\n\n"
        f"| No. | Time | Source | Dest | Proto | Info |\n"
        f"| ---: | ---: | :--- | :--- | :--- | :--- |\n"
        f"{pkt_rows}\n\n"
        f"## Analyst Notes\n\n{notes_md}\n\n"
        f"## S3 WORM Evidence Artifacts\n\n{s3_md}\n\n"
        f"## Audit Chain Verification\n\n"
        f"- **Valid:** `{chain['valid']}` ({chain['checked_entries']} entries)\n"
        f"- **Latest SHA-256:** `{chain['latest_hash']}`\n\n"
        f"## Suricata EVE-JSON\n\n```json\n{json.dumps(alert['eve_json'], indent=2)}\n```\n"
    )
    return {"json": report_json, "markdown": md}


def list_alerts(status_filter: str | None = None, engine: str | None = None) -> list[dict[str, Any]]:
    alerts = aws_service.ddb_scan(ALERTS_TABLE, limit=300, ascending=False)
    if status_filter and status_filter.upper() != "ALL":
        alerts = [a for a in alerts if a.get("status") == status_filter.upper()]
    if engine and engine.lower() != "all":
        alerts = [a for a in alerts if a.get("engine") == engine.lower()]
    return alerts


def triage_alert(alert_id: str, new_status: str, note: str = "", actor: str = "system") -> dict[str, Any]:
    allowed = {"NEW", "IN_PROGRESS", "ESCALATED", "FALSE_POSITIVE", "RESOLVED"}
    st = new_status.upper().strip()
    if st not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid triage status. Choose from {sorted(allowed)}.")
    alert = aws_service.ddb_get(ALERTS_TABLE, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    old_status = alert.get("status")
    alert["status"] = st
    if note.strip():
        alert.setdefault("notes", []).append(
            {"author": actor, "text": note.strip(), "timestamp": datetime.now(timezone.utc).isoformat()}
        )
    aws_service.ddb_put(ALERTS_TABLE, alert_id, alert)
    log_event(
        source="sguil",
        event_type="alert_triage",
        severity="INFO",
        message=f"Sguil triage {alert_id}: {old_status} → {st}" + (f" ({note.strip()})" if note.strip() else ""),
        actor=actor,
        metadata={"alert_id": alert_id, "old_status": old_status, "new_status": st},
    )
    return alert
