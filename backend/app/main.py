from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import AEGIS_SEED_SAMPLE_DATA
from app.realtime import event_bus
from app.routers import (
    auth_router,
    aws_soar_router,
    crypto_router,
    ids_router,
    overview_router,
    pcap_router,
    scanner_router,
    siem_router,
)
from app.security.auth import seed_default_users
from app.security.guardrails import audit_logger, get_allowlist
from app.tools.ids_suricata_snort import evaluate_pcap_with_rules, list_alerts, seed_default_rules
from app.tools.ipsec_setkey import build_ipsec_policy, list_ipsec_policies
from app.tools.pcap_wireshark import generate_scenario_pcap, list_pcaps
from app.tools.scanner_nmap import list_scans, run_nmap_scan
from app.tools.siem_kibana import log_event
from app.tools.soar_playbooks import seed_default_playbooks


def seed_initial_workspace() -> None:
    seed_default_users()
    get_allowlist()
    seed_default_rules()
    seed_default_playbooks()

    if AEGIS_SEED_SAMPLE_DATA:
        if not list_pcaps():
            p1 = generate_scenario_pcap("http_sqli_attack", name="dmz_sqli_incident.pcap", actor="system-seed")
            generate_scenario_pcap("port_scan_syn", name="nmap_syn_sweep.pcap", actor="system-seed")
            generate_scenario_pcap("dns_tunneling", name="dns_exfil_capture.pcap", actor="system-seed")
            if not list_alerts():
                evaluate_pcap_with_rules(p1["pcap_id"], actor="ids-sensor-01")

        if not list_scans():
            run_nmap_scan("10.10.0.0/24", profile="vuln_scripts", actor="system-seed")

        if not list_ipsec_policies():
            build_ipsec_policy(
                name="vpc-web-to-db-esp-gcm",
                src_subnet="10.10.0.10/32",
                dst_subnet="10.10.0.30/32",
                enc_algo="aes-gcm-16",
                auth_algo="hmac-sha256",
                mode="tunnel",
                actor="system-seed",
            )

    if not audit_logger.list_entries(limit=1):
        audit_logger.record(
            actor="system",
            role="system",
            action="BOOTSTRAP_PLATFORM",
            resource="aegisops-control-plane",
            outcome="SUCCESS",
            details={"note": "Seeded initial RBAC users, IDS rules, PCAPs, VPC baseline scan, and IPsec policy."},
        )
        log_event(
            source="aws_soar",
            event_type="platform_ready",
            severity="INFO",
            message="AegisOps Unified SecOps & SOAR Control Plane initialized.",
            actor="system",
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    event_bus.set_loop(asyncio.get_running_loop())
    seed_initial_workspace()
    yield


app = FastAPI(
    title="AegisOps — Unified SecOps & AWS SOAR Control Plane",
    description="Single-pane-of-glass API integrating Wireshark/PCAP, Suricata, Snort, Sguil triage, Kibana-style SIEM, Nmap, Metasploit BAS, OpenSSL, Setkey IPsec, and AWS EC2/Lambda/S3/DynamoDB/SQS.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(overview_router.router)
app.include_router(auth_router.router)
app.include_router(ids_router.router)
app.include_router(pcap_router.router)
app.include_router(scanner_router.router)
app.include_router(crypto_router.router)
app.include_router(siem_router.router)
app.include_router(aws_soar_router.router)
