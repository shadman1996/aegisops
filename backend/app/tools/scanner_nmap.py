from __future__ import annotations

import asyncio
import ipaddress
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.security.guardrails import validate_target_scope
from app.tools.siem_kibana import log_event

SCANS_TABLE = "aegis_scans"

SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {"label": "Quick Discovery", "ports": [22, 80, 443, 5432, 8080, 8443, 9200], "nmap_args": ["-sT", "-T4", "--top-ports", "100"]},
    "service_version": {"label": "Service & Banner Version", "ports": [21, 22, 53, 80, 443, 514, 5432, 5601, 8000, 8080, 8443, 9200], "nmap_args": ["-sT", "-sV", "-T4", "-p", "21,22,53,80,443,514,5432,5601,8000,8080,8443,9200"]},
    "vuln_scripts": {"label": "Vulnerability Audit (NSE)", "ports": [22, 80, 443, 5432, 8080, 8443, 9200], "nmap_args": ["-sT", "-sV", "--script", "vuln"]},
    "full_lab": {"label": "Full VPC Lab Audit", "ports": [21, 22, 23, 25, 53, 80, 443, 445, 514, 3306, 5432, 5601, 8000, 8080, 8443, 9200], "nmap_args": ["-sT", "-sV", "-T4"]},
}


def _parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    hosts: list[dict[str, Any]] = []
    root = ET.fromstring(xml_text)
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        ip = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"
        ports: list[dict[str, Any]] = []
        for p_el in host_el.findall("./ports/port"):
            state_el = p_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            svc_el = p_el.find("service")
            ports.append(
                {
                    "port": int(p_el.attrib.get("portid", 0)),
                    "proto": p_el.attrib.get("protocol", "tcp"),
                    "service": svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown",
                    "banner": (svc_el.attrib.get("product", "") + " " + svc_el.attrib.get("version", "")).strip()
                    if svc_el is not None
                    else "",
                }
            )
        hosts.append({"ip": ip, "hostname": ip, "state": "up", "open_ports": ports, "cves": []})
    return hosts


async def _tcp_probe_ports(ip: str, ports: list[int], timeout: float = 0.25) -> list[dict[str, Any]]:
    open_ports: list[dict[str, Any]] = []

    async def probe(port: int) -> None:
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            open_ports.append({"port": port, "proto": "tcp", "service": f"tcp/{port}", "banner": "live-tcp-open"})
        except Exception:
            pass

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(open_ports, key=lambda x: x["port"])


def _run_tcp_probe_sync(ip: str, ports: list[int]) -> list[dict[str, Any]]:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_tcp_probe_ports(ip, ports))
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _tcp_probe_ports(ip, ports)).result(timeout=15)


def _compute_diff(previous: dict[str, Any] | None, current_hosts: list[dict[str, Any]]) -> list[str]:
    if not previous:
        return ["Baseline scan recorded — no previous scan for diff."]
    old_ports = {
        (h["ip"], p["port"])
        for h in previous.get("hosts", [])
        for p in h.get("open_ports", [])
    }
    new_ports = {
        (h["ip"], p["port"])
        for h in current_hosts
        for p in h.get("open_ports", [])
    }
    added = sorted(new_ports - old_ports)
    removed = sorted(old_ports - new_ports)
    changes: list[str] = []
    for ip, port in added:
        changes.append(f"+ NEW OPEN PORT: {ip}:{port}/tcp")
    for ip, port in removed:
        changes.append(f"- CLOSED / ISOLATED: {ip}:{port}/tcp")
    return changes or ["No port surface changes detected since previous scan."]


def run_nmap_scan(target: str, profile: str = "service_version", actor: str = "system") -> dict[str, Any]:
    validated = validate_target_scope(target)
    if profile not in SCAN_PROFILES:
        raise HTTPException(status_code=400, detail=f"Unknown profile. Choose from {list(SCAN_PROFILES.keys())}")
    prof = SCAN_PROFILES[profile]
    nmap_bin = shutil.which("nmap")
    hosts: list[dict[str, Any]] = []
    engine_used = "builtin-vpc+tcp-scanner"

    # Dynamically match against any registered EC2 asset whose IP falls inside the target CIDR
    try:
        net = ipaddress.ip_network(validated, strict=False)
    except ValueError:
        net = None

    if net is not None:
        matched_instances = []
        for inst in aws_service.ec2_list():
            try:
                inst_ip = ipaddress.ip_address(inst["private_ip"])
            except ValueError:
                continue
            if inst_ip.version == net.version and inst_ip in net:
                matched_instances.append(inst)

        if matched_instances:
            for inst in matched_instances:
                is_quarantined = inst.get("state") == "quarantined"
                hosts.append(
                    {
                        "ip": inst["private_ip"],
                        "hostname": inst["name"],
                        "instance_id": inst["instance_id"],
                        "state": "quarantined" if is_quarantined else "up",
                        "os": inst.get("os", "Linux"),
                        "security_groups": inst.get("security_groups", []),
                        "open_ports": [] if is_quarantined else inst.get("open_ports", []),
                        "cves": inst.get("cves", []) if profile in ("vuln_scripts", "full_lab") else [],
                    }
                )
            engine_used = "asset-fleet-discovery-engine"

    if not hosts and nmap_bin:
        try:
            argv = [nmap_bin, "-oX", "-", *prof["nmap_args"], validated]
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, shell=False)
            if proc.returncode == 0 and proc.stdout.strip().startswith("<?xml"):
                hosts = _parse_nmap_xml(proc.stdout)
                engine_used = "native-nmap"
        except Exception:
            hosts = []

    if not hosts and validated in ("127.0.0.1", "127.0.0.1/32", "localhost"):
        target_ip = "127.0.0.1"
        open_ports = _run_tcp_probe_sync(target_ip, prof["ports"])
        hosts = [
            {
                "ip": target_ip,
                "hostname": "localhost",
                "state": "up",
                "os": "Local Host",
                "open_ports": open_ports,
                "cves": [],
            }
        ]
        engine_used = "live-python-tcp-probe"

    # Find previous scan on same target for diff
    prev_scans = [s for s in aws_service.ddb_scan(SCANS_TABLE, limit=50, ascending=False) if s.get("target") == validated]
    prev = prev_scans[0] if prev_scans else None
    diff_lines = _compute_diff(prev, hosts)

    scan_id = f"scan-{uuid.uuid4().hex[:10]}"
    total_open = sum(len(h.get("open_ports", [])) for h in hosts)
    record = {
        "scan_id": scan_id,
        "target": validated,
        "profile": profile,
        "profile_label": prof["label"],
        "engine": engine_used,
        "host_count": len(hosts),
        "total_open_ports": total_open,
        "hosts": hosts,
        "diff": diff_lines,
        "executed_by": actor,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    aws_service.ddb_put(SCANS_TABLE, scan_id, record)
    log_event(
        source="nmap",
        event_type="port_scan",
        severity="INFO",
        message=f"Nmap ({profile}) on {validated}: {len(hosts)} host(s), {total_open} open port(s) [{engine_used}]",
        dst_ip=validated,
        actor=actor,
        metadata={"scan_id": scan_id, "profile": profile, "open_ports": total_open},
    )
    return record


def list_scans() -> list[dict[str, Any]]:
    return aws_service.ddb_scan(SCANS_TABLE, limit=50, ascending=False)


def get_topology() -> dict[str, Any]:
    instances = aws_service.ec2_list()
    nodes: list[dict[str, Any]] = [
        {"id": "gw-vpc", "label": "VPC Router / IG", "ip": "gateway", "type": "gateway", "state": "running", "x": 400, "y": 50}
    ]
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str]] = set()
    by_ip: dict[str, dict[str, Any]] = {}

    count = len(instances)
    row_capacity = 5
    for idx, inst in enumerate(instances):
        row = idx // row_capacity
        col = idx % row_capacity
        items_in_row = min(row_capacity, count - row * row_capacity)
        if items_in_row == 1:
            x = 400
        else:
            margin = 105
            span = 800 - (2 * margin)
            x = int(margin + (col * span) / (items_in_row - 1))
        y = 175 + row * 95
        nodes.append(
            {
                "id": inst["instance_id"],
                "label": inst["name"],
                "ip": inst["private_ip"],
                "type": inst.get("tags", {}).get("Tier", "compute"),
                "state": inst["state"],
                "open_ports": len(inst.get("open_ports", [])) if inst["state"] != "quarantined" else 0,
                "security_groups": inst.get("security_groups", []),
                "cves": inst.get("cves", []),
                "x": x,
                "y": y,
            }
        )
        by_ip[inst["private_ip"]] = inst
        edges.append({"source": "gw-vpc", "target": inst["instance_id"], "label": "VPC"})

    # Dynamically discover inter-host edges from actual stored PCAP flows
    try:
        from app.tools.pcap_wireshark import get_pcap_path, list_pcaps, parse_pcap_file

        for p_rec in list_pcaps()[:10]:
            path, _ = get_pcap_path(p_rec["pcap_id"])
            for pkt in parse_pcap_file(path, max_packets=100):
                s_inst = by_ip.get(pkt["src_ip"])
                d_inst = by_ip.get(pkt["dst_ip"])
                if s_inst and d_inst and s_inst["instance_id"] != d_inst["instance_id"]:
                    pair = tuple(sorted((s_inst["instance_id"], d_inst["instance_id"])))
                    if pair not in edge_keys:
                        edge_keys.add(pair)
                        port_lbl = f":{pkt['dst_port']}" if pkt.get("dst_port") else ""
                        edges.append(
                            {
                                "source": s_inst["instance_id"],
                                "target": d_inst["instance_id"],
                                "label": f"{pkt['protocol']}{port_lbl}",
                            }
                        )
    except Exception:
        pass

    # Dynamically discover IPsec tunnel edges from saved Setkey policies
    try:
        from app.tools.ipsec_setkey import list_ipsec_policies

        for pol in list_ipsec_policies():
            s_net = ipaddress.ip_network(pol["src_subnet"], strict=False)
            d_net = ipaddress.ip_network(pol["dst_subnet"], strict=False)
            s_match = next((i for i in instances if ipaddress.ip_address(i["private_ip"]) in s_net), None)
            d_match = next((i for i in instances if ipaddress.ip_address(i["private_ip"]) in d_net), None)
            if s_match and d_match and s_match["instance_id"] != d_match["instance_id"]:
                pair = tuple(sorted((s_match["instance_id"], d_match["instance_id"])))
                if pair not in edge_keys:
                    edge_keys.add(pair)
                    edges.append(
                        {
                            "source": s_match["instance_id"],
                            "target": d_match["instance_id"],
                            "label": "IPsec ESP",
                        }
                    )
    except Exception:
        pass

    return {"nodes": nodes, "edges": edges}
