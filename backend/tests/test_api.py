from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Isolate test data directory before importing app modules
_tmp = tempfile.mkdtemp(prefix="aegisops_test_")
os.environ["AEGIS_DATA_DIR"] = _tmp
os.environ["AWS_MODE"] = "emulator"

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_capabilities(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["aws_mode"] == "emulator"
    assert "openssl" in data["capabilities"]["tools"]
    assert "suricata" in data["capabilities"]["tools"]


def test_rbac_auth_and_overview(client: TestClient):
    # Unauthenticated blocked
    assert client.get("/api/overview").status_code == 401

    auditor = _login(client, "auditor", "Auditor@Aegis2026!")
    ov = client.get("/api/overview", headers=auditor)
    assert ov.status_code == 200
    assert ov.json()["metrics"]["total_rules"] >= 6

    # Auditor cannot mutate rules or run scans
    assert (
        client.post(
            "/api/ids/rules",
            headers=auditor,
            json={
                "engine": "suricata",
                "severity": "HIGH",
                "raw": 'alert tcp any any -> any 80 (msg:"Test"; content:"abc"; sid:999001; rev:1;)',
            },
        ).status_code
        == 403
    )
    assert (
        client.post("/api/scanner/nmap", headers=auditor, json={"target": "10.10.0.10/32", "profile": "quick"}).status_code
        == 403
    )


def test_target_scope_allowlist_guardrail(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    # External IP outside allowlist must be blocked with 403
    r = client.post("/api/scanner/nmap", headers=analyst, json={"target": "8.8.8.8/32", "profile": "quick"})
    assert r.status_code == 403
    assert "allowlist" in r.json()["detail"].lower()

    # Shell metacharacters must be rejected with 400
    r2 = client.post("/api/scanner/nmap", headers=analyst, json={"target": "10.10.0.10; id", "profile": "quick"})
    assert r2.status_code == 400


def test_openssl_cert_and_aes_gcm_roundtrip(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    cert_resp = client.post(
        "/api/crypto/cert/generate",
        headers=analyst,
        json={"common_name": "api.aegis.local", "key_algorithm": "ec-p256", "days_valid": 180},
    )
    assert cert_resp.status_code == 200, cert_resp.text
    bundle = cert_resp.json()
    assert "BEGIN CERTIFICATE" in bundle["certificate_pem"]
    assert "BEGIN CERTIFICATE REQUEST" in bundle["csr_pem"]

    insp = client.post("/api/crypto/cert/inspect", headers=analyst, json={"certificate_pem": bundle["certificate_pem"]})
    assert insp.status_code == 200
    assert insp.json()["grade"] == "A"
    assert insp.json()["expired"] is False

    enc = client.post(
        "/api/crypto/encrypt",
        headers=analyst,
        json={"plaintext": "TopSecretEvidencePayload!", "passphrase": "StrongPassword#2026", "aad": "case-42"},
    )
    assert enc.status_code == 200
    enc_data = enc.json()

    dec = client.post(
        "/api/crypto/decrypt",
        headers=analyst,
        json={
            "ciphertext": enc_data["ciphertext"],
            "salt": enc_data["salt"],
            "nonce": enc_data["nonce"],
            "passphrase": "StrongPassword#2026",
            "aad": "case-42",
        },
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "TopSecretEvidencePayload!"
    assert dec.json()["verified"] is True

    # Wrong AAD fails authentication tag
    bad_dec = client.post(
        "/api/crypto/decrypt",
        headers=analyst,
        json={
            "ciphertext": enc_data["ciphertext"],
            "salt": enc_data["salt"],
            "nonce": enc_data["nonce"],
            "passphrase": "StrongPassword#2026",
            "aad": "wrong-aad",
        },
    )
    assert bad_dec.status_code == 400


def test_pcap_wireshark_and_s3_archive(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    gen = client.post("/api/pcap/generate", headers=analyst, json={"scenario": "http_sqli_attack"})
    assert gen.status_code == 200
    pcap_id = gen.json()["pcap"]["pcap_id"]

    pkts = client.get(f"/api/pcap/{pcap_id}/packets?display_filter=http", headers=analyst)
    assert pkts.status_code == 200
    assert pkts.json()["matched_packets"] >= 1
    assert len(pkts.json()["packets"][0]["hex_dump"]) >= 1

    dl = client.get(f"/api/pcap/{pcap_id}/download", headers=analyst)
    assert dl.status_code == 200
    assert len(dl.content) > 24

    arch = client.post(f"/api/pcap/{pcap_id}/archive-s3", headers=analyst)
    assert arch.status_code == 200
    s3_key = arch.json()["s3_object"]["object_key"]
    assert arch.json()["s3_object"]["object_lock_worm"] is True

    s3_dl = client.get(f"/api/aws/s3/download/{s3_key}", headers=analyst)
    assert s3_dl.status_code == 200
    assert s3_dl.content == dl.content


def test_ids_suricata_snort_and_sguil_triage(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    rule_resp = client.post(
        "/api/ids/rules",
        headers=analyst,
        json={
            "engine": "suricata",
            "severity": "CRITICAL",
            "raw": 'alert tcp any any -> any 80 (msg:"CUSTOM Test SQLMap User Agent"; content:"sqlmap"; classtype:web-application-attack; sid:2000099; rev:1;)',
        },
    )
    assert rule_resp.status_code == 200

    pcaps = client.get("/api/pcap", headers=analyst).json()["pcaps"]
    sqli_pcap = next(p for p in pcaps if p["scenario"] == "http_sqli_attack")

    ev = client.post(f"/api/ids/evaluate/{sqli_pcap['pcap_id']}", headers=analyst)
    assert ev.status_code == 200
    assert ev.json()["alerts_generated"] >= 1
    alert_id = ev.json()["alerts"][0]["alert_id"]

    tr = client.patch(
        f"/api/ids/alerts/{alert_id}/triage",
        headers=analyst,
        json={"status": "ESCALATED", "note": "Confirmed exploit attempt in PCAP"},
    )
    assert tr.status_code == 200
    assert tr.json()["alert"]["status"] == "ESCALATED"


def test_setkey_ipsec_linter(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    # Weak cipher must be blocked
    weak = client.post(
        "/api/crypto/ipsec/policies",
        headers=analyst,
        json={
            "name": "bad-des",
            "src_subnet": "10.10.0.10/32",
            "dst_subnet": "10.10.0.30/32",
            "enc_algo": "des-cbc",
            "auth_algo": "hmac-md5",
        },
    )
    assert weak.status_code == 400
    assert "weak" in weak.json()["detail"].lower()

    # Strong AES-GCM policy must succeed
    good = client.post(
        "/api/crypto/ipsec/policies",
        headers=analyst,
        json={
            "name": "api-to-db-strong",
            "src_subnet": "10.10.0.20/32",
            "dst_subnet": "10.10.0.30/32",
            "enc_algo": "aes-gcm-16",
            "auth_algo": "hmac-sha256",
            "mode": "tunnel",
        },
    )
    assert good.status_code == 200
    assert "spdadd" in good.json()["policy"]["setkey_config"]
    assert "ip xfrm state add" in good.json()["policy"]["ip_xfrm_config"]


def test_metasploit_approval_workflow_and_soar_playbook(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    admin = _login(client, "admin", "Admin@Aegis2026!")

    # Analyst submitting HIGH risk check must enter PENDING_APPROVAL
    sub = client.post(
        "/api/scanner/metasploit/jobs",
        headers=analyst,
        json={
            "module": "exploit/linux/ssh/openssh_regreSSHion_check",
            "target": "10.10.0.10",
            "justification": "Verify CVE-2024-6387 exposure",
        },
    )
    assert sub.status_code == 200
    job = sub.json()["job"]
    assert job["status"] == "PENDING_APPROVAL"
    approval_id = job["approval_id"]

    # Analyst cannot self-approve
    deny = client.post(f"/api/auth/approvals/{approval_id}/decide", headers=analyst, json={"decision": "approve"})
    assert deny.status_code == 403

    # Admin approves and executes
    apr = client.post(f"/api/auth/approvals/{approval_id}/decide", headers=admin, json={"decision": "approve"})
    assert apr.status_code == 200
    assert apr.json()["job"]["status"] == "COMPLETED"
    assert apr.json()["job"]["result"]["verdict"] == "VULNERABLE_CONFIRMED"

    # Run end-to-end AWS SOAR containment playbook
    pb = client.post(
        "/api/aws/playbooks/run",
        headers=admin,
        json={"playbook": "contain_compromised_host", "params": {"instance_id": "i-0a1b2c3d4e5f0001"}},
    )
    assert pb.status_code == 200
    assert pb.json()["job"]["status"] == "COMPLETED"
    assert len(pb.json()["job"]["steps"]) == 6

    ec2 = client.get("/api/aws/ec2", headers=admin).json()["instances"]
    web = next(i for i in ec2 if i["instance_id"] == "i-0a1b2c3d4e5f0001")
    assert web["state"] == "quarantined"
    assert web["security_groups"] == ["sg-quarantine-isolated"]

    # Release back to normal
    rel = client.post("/api/aws/ec2/i-0a1b2c3d4e5f0001/release", headers=admin)
    assert rel.status_code == 200
    assert rel.json()["instance"]["state"] == "running"


def test_siem_search_and_audit_chain_integrity(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    res = client.get("/api/siem/search?q=source:suricata", headers=admin)
    assert res.status_code == 200
    assert res.json()["total_matched"] >= 1

    aggs = client.get("/api/siem/aggregations", headers=admin)
    assert aggs.status_code == 200
    assert aggs.json()["total"] >= 1

    verify = client.get("/api/auth/audit/verify", headers=admin)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["checked_entries"] >= 5


def test_login_rate_limiting_and_jwt_revocation(client: TestClient):
    # 5 failed logins on dedicated username -> 6th returns 429
    for _ in range(5):
        bad = client.post("/api/auth/login", json={"username": "lockout_tester", "password": "wrong"})
        assert bad.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "lockout_tester", "password": "wrong"})
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers

    # Valid login -> logout revokes token -> reuse returns 401
    headers = _login(client, "auditor", "Auditor@Aegis2026!")
    assert client.get("/api/auth/me", headers=headers).status_code == 200
    out = client.post("/api/auth/logout", headers=headers)
    assert out.status_code == 200
    assert out.json()["token_revoked"] is True
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_s3_worm_overwrite_blocked():
    from fastapi import HTTPException
    from app.aws_layer.service import aws_service

    key = "worm_test/immutable_artifact.txt"
    aws_service.s3_put_object(key, b"initial-evidence", content_type="text/plain", worm_lock=True)
    with pytest.raises(HTTPException) as exc_info:
        aws_service.s3_put_object(key, b"tampered-evidence", content_type="text/plain", worm_lock=True)
    assert exc_info.value.status_code == 409


def test_allowlist_blocks_zero_cidr_and_supports_wildcards(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    bad = client.post("/api/auth/allowlist", headers=admin, json={"entries": ["0.0.0.0/0"]})
    assert bad.status_code == 400
    assert "/0" in bad.json()["detail"]

    ok = client.post(
        "/api/auth/allowlist",
        headers=admin,
        json={"entries": ["127.0.0.1/32", "10.10.0.0/24", "192.168.0.0/16", "172.16.0.0/12", "localhost", "*.internal.local"]},
    )
    assert ok.status_code == 200
    assert "*.internal.local" in ok.json()["entries"]

    from app.security.guardrails import validate_target_scope

    assert validate_target_scope("api.internal.local") == "api.internal.local"


def _build_synthetic_pcapng() -> bytes:
    import struct
    from app.tools.pcap_wireshark import _build_tcp_packet

    # Section Header Block (SHB): type 0x0a0d0d0a, len 28, BOM 0x1a2b3c4d, ver 1.0, section_len -1
    shb = struct.pack("<IIHHqI", 0x0A0D0D0A, 28, 1, 0, -1, 28)
    # Replace version/bom properly per pcapng spec
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    # Interface Description Block (IDB): type 1, len 20, linktype 1 (Ethernet), snaplen 65535
    idb = struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20)
    # Enhanced Packet Block (EPB)
    frame = _build_tcp_packet("10.10.0.77", "10.10.0.10", 54321, 80, flags=0x18, payload=b"GET /pcapng-test HTTP/1.1\r\nHost: web\r\n\r\n")
    pad_len = (4 - (len(frame) % 4)) % 4
    padded = frame + (b"\x00" * pad_len)
    epb_len = 32 + len(padded)
    epb = struct.pack("<IIIIIII", 0x00000006, epb_len, 0, 0, 1_000_000, len(frame), len(frame)) + padded + struct.pack("<I", epb_len)
    return shb + idb + epb


def test_pcapng_upload_and_dissection(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    data = _build_synthetic_pcapng()
    up = client.post(
        "/api/pcap/upload",
        headers=analyst,
        files={"file": ("modern_capture.pcapng", data, "application/octet-stream")},
    )
    assert up.status_code == 200, up.text
    pcap = up.json()["pcap"]
    assert pcap["format"] == "pcapng"
    assert pcap["packet_count"] == 1

    pkts = client.get(f"/api/pcap/{pcap['pcap_id']}/packets", headers=analyst)
    assert pkts.status_code == 200
    assert pkts.json()["packets"][0]["protocol"] == "HTTP"
    assert pkts.json()["packets"][0]["src_ip"] == "10.10.0.77"


def test_ids_cidr_pcre_dedup_and_incident_report(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    rule_resp = client.post(
        "/api/ids/rules",
        headers=analyst,
        json={
            "engine": "suricata",
            "severity": "HIGH",
            "raw": 'alert tcp 10.10.0.0/24 any -> 10.10.0.10 80 (msg:"PCRE Union Probe"; pcre:"/union\\s+select/i"; classtype:web-application-attack; sid:2000150; rev:1;)',
        },
    )
    assert rule_resp.status_code == 200, rule_resp.text

    pcaps = client.get("/api/pcap", headers=analyst).json()["pcaps"]
    sqli_pcap = next(p for p in pcaps if p["scenario"] == "http_sqli_attack")

    first = client.post(f"/api/ids/evaluate/{sqli_pcap['pcap_id']}", headers=analyst)
    assert first.status_code == 200
    assert first.json()["alerts_generated"] >= 1
    alert_id = first.json()["alerts"][0]["alert_id"]

    # Re-running evaluation on same PCAP must deduplicate instead of creating duplicate rows
    second = client.post(f"/api/ids/evaluate/{sqli_pcap['pcap_id']}", headers=analyst)
    assert second.status_code == 200
    assert second.json()["alerts_generated"] == 0
    assert second.json()["deduplicated"] >= 1

    # Export Markdown forensic report
    rep_md = client.get(f"/api/ids/alerts/{alert_id}/report?format=markdown", headers=analyst)
    assert rep_md.status_code == 200
    assert "Forensic Incident Report" in rep_md.text
    assert "Audit Chain Verification" in rep_md.text

    # Export JSON forensic report
    rep_json = client.get(f"/api/ids/alerts/{alert_id}/report?format=json", headers=analyst)
    assert rep_json.status_code == 200
    assert rep_json.json()["audit_chain_integrity"]["valid"] is True


def test_websocket_live_events(client: TestClient):
    from starlette.websockets import WebSocketDisconnect

    # Invalid token rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/ws/events?token=invalid-token") as ws:
            ws.receive_json()

    # Valid token receives connected frame and live SIEM event on action
    auth_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@Aegis2026!"})
    token = auth_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    with client.websocket_connect(f"/api/ws/events?token={token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        assert hello["user"] == "admin"

        # Trigger a SIEM log event
        client.post("/api/crypto/tls/audit", headers=headers, json={"host": "10.10.0.10", "port": 443})
        ev = ws.receive_json()
        assert ev["type"] == "event"
        assert ev["channel"] == "siem"


def test_dynamic_user_management_and_password_change(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    cfg = client.get("/api/auth/config")
    assert cfg.status_code == 200
    assert cfg.json()["demo_mode"] is True

    created = client.post(
        "/api/auth/users",
        headers=admin,
        json={"username": "ops_new", "password": "InitPassword#1", "role": "analyst", "full_name": "Ops New"},
    )
    assert created.status_code == 200, created.text
    assert created.json()["user"]["username"] == "ops_new"

    ops_hdr = _login(client, "ops_new", "InitPassword#1")
    chg = client.post(
        "/api/auth/password",
        headers=ops_hdr,
        json={"current_password": "InitPassword#1", "new_password": "NewPassword#2"},
    )
    assert chg.status_code == 200

    assert client.post("/api/auth/login", json={"username": "ops_new", "password": "InitPassword#1"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "ops_new", "password": "NewPassword#2"}).status_code == 200

    deleted = client.delete("/api/auth/users/ops_new", headers=admin)
    assert deleted.status_code == 200


def test_dynamic_ec2_crud_and_dynamic_topology(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    reg = client.post(
        "/api/aws/ec2",
        headers=admin,
        json={
            "name": "edge-gw-01",
            "private_ip": "10.10.0.77",
            "os": "Debian 12",
            "open_ports": [{"port": 443, "proto": "tcp", "service": "https", "banner": "TLSv1.3"}],
            "tls_profile": {"tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "cert_days_remaining": 120},
        },
    )
    assert reg.status_code == 200, reg.text
    inst_id = reg.json()["instance"]["instance_id"]

    topo = client.get("/api/scanner/topology", headers=admin).json()
    node = next((n for n in topo["nodes"] if n["id"] == inst_id), None)
    assert node is not None
    assert node["label"] == "edge-gw-01"

    tls = client.post("/api/crypto/tls/audit", headers=admin, json={"host": "10.10.0.77", "port": 443})
    assert tls.status_code == 200
    assert tls.json()["grade"] == "A"
    assert tls.json()["cert_days_remaining"] == 120

    rm = client.delete(f"/api/aws/ec2/{inst_id}", headers=admin)
    assert rm.status_code == 200


def test_dynamic_custom_playbook_execution(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    pb = client.post(
        "/api/aws/playbooks",
        headers=admin,
        json={
            "name": "Quick Verify and Archive",
            "description": "Custom 3-step workflow",
            "steps": [
                {"action": "sqs_enqueue"},
                {"action": "nmap_scan"},
                {"action": "archive_report_s3"},
            ],
        },
    )
    assert pb.status_code == 200, pb.text
    pb_id = pb.json()["playbook"]["playbook_id"]

    run = client.post(
        "/api/aws/playbooks/run",
        headers=admin,
        json={"playbook": pb_id, "params": {"instance_id": "i-0a1b2c3d4e5f0002"}},
    )
    assert run.status_code == 200, run.text
    job = run.json()["job"]
    assert job["status"] == "COMPLETED"
    assert len(job["steps"]) == 3
    assert len(job["artifacts"]["s3_keys"]) == 1

    rm = client.delete(f"/api/aws/playbooks/{pb_id}", headers=admin)
    assert rm.status_code == 200


def test_ipsec_xfrm_uses_selected_auth_algorithm(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    res = client.post(
        "/api/crypto/ipsec/policies",
        headers=analyst,
        json={
            "name": "cbc-sha384-test",
            "src_subnet": "10.10.0.10/32",
            "dst_subnet": "10.10.0.30/32",
            "enc_algo": "aes-cbc",
            "auth_algo": "hmac-sha384",
            "mode": "tunnel",
        },
    )
    assert res.status_code == 200, res.text
    xfrm = res.json()["policy"]["ip_xfrm_config"]
    assert "hmac(sha384)" in xfrm
    assert "hmac(sha256)" not in xfrm


def test_nmap_scans_custom_subnet_ec2_dynamically(client: TestClient):
    admin = _login(client, "admin", "Admin@Aegis2026!")
    reg = client.post(
        "/api/aws/ec2",
        headers=admin,
        json={
            "name": "branch-fw-01",
            "private_ip": "192.168.50.15",
            "os": "Linux",
            "open_ports": [{"port": 443, "proto": "tcp", "service": "https", "banner": "TLSv1.3"}],
        },
    )
    assert reg.status_code == 200, reg.text
    inst_id = reg.json()["instance"]["instance_id"]

    scan = client.post("/api/scanner/nmap", headers=admin, json={"target": "192.168.50.0/24", "profile": "quick"})
    assert scan.status_code == 200, scan.text
    assert scan.json()["scan"]["engine"] == "asset-fleet-discovery-engine"
    assert any(h["ip"] == "192.168.50.15" for h in scan.json()["scan"]["hosts"])

    assert client.delete(f"/api/aws/ec2/{inst_id}", headers=admin).status_code == 200


def test_binary_file_aes_gcm_roundtrip(client: TestClient):
    analyst = _login(client, "analyst", "Analyst@Aegis2026!")
    original = b"\x00\x01\x02AEGIS-BINARY-PAYLOAD\xff\xfe\xfd" * 50

    enc = client.post(
        "/api/crypto/file/encrypt",
        headers=analyst,
        files={"file": ("evidence.bin", original, "application/octet-stream")},
        data={"passphrase": "StrongFilePassword#99"},
    )
    assert enc.status_code == 200, enc.text
    assert enc.content.startswith(b"AEGISGCM")

    dec = client.post(
        "/api/crypto/file/decrypt",
        headers=analyst,
        files={"file": ("evidence.bin.aegis", enc.content, "application/octet-stream")},
        data={"passphrase": "StrongFilePassword#99"},
    )
    assert dec.status_code == 200, dec.text
    assert dec.content == original

    bad = client.post(
        "/api/crypto/file/decrypt",
        headers=analyst,
        files={"file": ("evidence.bin.aegis", enc.content, "application/octet-stream")},
        data={"passphrase": "WrongPassword#00"},
    )
    assert bad.status_code == 400



