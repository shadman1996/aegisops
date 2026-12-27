# AegisOps — Unified SecOps, NSM & AWS SOAR Control Plane

![Python 3.13](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20WebSocket-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)
![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-v4-06B6D4?logo=tailwindcss&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-EC2%20%7C%20Lambda%20%7C%20S3%20%7C%20DynamoDB%20%7C%20SQS-FF9900?logo=amazonaws&logoColor=white)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform&logoColor=white)
![Tests](https://img.shields.io/badge/pytest-21%20passing-10B981?logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue)

**AegisOps** is a single-pane-of-glass cybersecurity operations, network security monitoring (NSM), cryptography, and AWS event-driven SOAR platform. Instead of switching between separate terminals, GUIs, and cloud consoles, analysts and engineers operate the entire defensive lifecycle inside one RBAC-protected web interface.

---

## Why AegisOps?

- **One Unified Control Plane:** Consolidates packet forensics, IDS signatures, alert triage, SIEM log hunting, attack-surface discovery, controlled validation, PKI/encryption, IPsec policy engineering, and AWS automated containment.
- **Hybrid Native + Zero-Setup Local Mode:** Automatically detects installed native binaries/services (`OpenSSL`, `nmap`, `tshark`, `suricata`, `snort`, `setkey`, `msfrpcd`, OpenSearch, LocalStack/AWS via `boto3`) and falls back seamlessly to built-in local engines so the full stack runs immediately on Windows/macOS/Linux with **\$0 cloud cost**.
- **Security-By-Design:** Built around strict allowlist guardrails, Separation-of-Duties approvals, server-side JWT revocation, login rate-limiting, immutable S3 WORM evidence storage, and a SHA-256 hash-chained audit trail.

---

## Architecture Overview

```mermaid
flowchart TB
    UI["Unified Web UI (React + TypeScript + Tailwind)\nCommand Center | IDS/Sguil | PCAP | SIEM | Nmap/MSF | Crypto/IPsec | AWS SOAR | Audit"]
    API["FastAPI Control Plane\nPBKDF2-SHA256 | HS256 JWT + jti Revocation | Rate Limiter | CIDR Allowlist | Hash-Chained Audit"]
    WS["Live Telemetry Bus (WebSocket /api/ws/events)"]

    subgraph Tools["Hybrid Security Tool Engines"]
        PCAP["Wireshark / PCAP & PCAPNG Dissector"]
        IDS["Suricata & Snort Engine + Sguil Triage"]
        SIEM["Kibana-Style SIEM / OpenSearch"]
        SCAN["Nmap Discovery + Dynamic Topology"]
        MSF["Approval-Gated Metasploit BAS / Probes"]
        CRYPTO["OpenSSL X.509 / TLS + AES-256-GCM Vault"]
        IPSEC["Setkey / ip xfrm Policy Linter"]
    end

    subgraph AWS["AWS Event-Driven SOAR Layer (Emulator or boto3 / LocalStack)"]
        SQS["Amazon SQS (+ DLQ & Redrive)"]
        LMB["AWS Lambda Playbook Workers"]
        DDB["Amazon DynamoDB (13 Tables)"]
        EC2["Amazon EC2 Fleet (SG Quarantine/Release)"]
        S3["Amazon S3 (SSE-KMS WORM Evidence Locker)"]
    end

    UI <-->|"REST + Bearer JWT"| API
    UI <-->|"Live Events"| WS
    API --> WS
    API --> Tools
    API --> AWS
    SQS --> LMB
    LMB --> DDB
    LMB --> EC2
    LMB --> S3
    Tools --> SIEM
```

---

## Capabilities & Security Domain Coverage

| Capability | Implementation Highlights |
| :--- | :--- |
| **Wireshark / PCAP Lab** | Pure-Python binary **`.pcap` & `.pcapng`** parser (SHB/IDB/EPB), 25 MB chunked upload cap, display filters (`http`, `dns`, `ip==`, `port==`), expandable protocol tree, hex/ASCII dump, `.pcap` export, and S3 WORM archival. |
| **Suricata & Snort IDS** | Rule validator/editor/toggle supporting `src`/`dst` CIDR (with `!` negation), `sport`/`dport`, TCP flags, `content`, and `pcre:"/pattern/flags"` regexes; emits `eve.json` alerts with automatic `(pcap_id, rule_id)` deduplication. |
| **Sguil Alert Triage** | Case status workflow (`NEW → IN_PROGRESS → ESCALATED → FALSE_POSITIVE → RESOLVED`), analyst notes, one-click pivot to PCAP with **auto-highlighted matched packets**, and downloadable **Markdown/JSON Forensic Incident Reports**. |
| **Kibana-Style SIEM** | Lucene/KQL `field:value` query engine, time-bucketed event histogram, severity/source aggregations, raw JSON viewer, plus live **OpenSearch** indexing & search when `OPENSEARCH_URL` is configured. |
| **Nmap & Dynamic Topology** | Allowlist-guarded native `nmap -oX -`, dynamic multi-subnet asset discovery, live async TCP port probing, scan-over-scan port diffing, and auto-laid-out SVG network topology built from fleet assets, PCAP flows, and IPsec tunnels. |
| **Metasploit BAS Console** | `msfrpcd` JSON-RPC bridge, live HTTP security-header & SSH banner probes, and **mandatory Admin approval gates** for high-risk exploit checks (`PENDING_APPROVAL` → Admin approve/reject → S3 evidence archival). |
| **OpenSSL & Encryption** | Real X.509 RSA (2048/4096) & ECDSA (P-256/P-384) certificate/CSR generation, PEM inspector, live-first TLS endpoint grader (`A–F`), and **AES-256-GCM + PBKDF2-SHA256** encryption for both text payloads and binary files (`.aegis`). |
| **Setkey / IPsec Policy** | Generates valid `/etc/ipsec-tools.conf` (`setkey`) and Linux `ip xfrm` configs (dynamic `sha256`/`sha384`/`sha512`), blocks weak ciphers (`des-cbc`, `3des-cbc`, `hmac-md5`), and tracks EC2 deployment + S3 archival. |
| **AWS SOAR & Custom Playbooks** | Full **EC2** CRUD & Security Group quarantine/release, **Lambda** registry, **SQS** + DLQ redrive, immutable **S3 WORM** locker (`409` on overwrite), **DynamoDB** inspector, and a **UI Custom Playbook Builder** (9 composable actions). |

### Alignment with All 6 Security Domains
1. **Access-Control Systems:** RBAC (`admin`/`analyst`/`auditor`), PBKDF2-SHA256 + HS256 JWT revocation, login lockout (`429`), Separation-of-Duties approvals, tag-scoped IAM Terraform policies.
2. **Network Security:** Suricata/Snort IDS, Sguil triage, `.pcap`/`.pcapng` forensics, Nmap diffing, dynamic topology, Setkey/`ip xfrm` IPsec.
3. **App & System Security:** Strict `ipaddress` CIDR allowlists (`/0` blocked, `*.domain` wildcards), chunked 25 MB upload caps (`413`), zero `shell=True`, GitHub Actions CI (`pytest`, `bandit`, `npm audit`).
4. **Security Architecture:** Event-driven hub-and-spoke SOAR (`SQS → Lambda → DynamoDB → EC2 → S3 WORM`) with live WebSocket telemetry streaming.
5. **Cryptography:** X.509/CSR PKI, TLS grading, AES-256-GCM text & binary file vault, SSE-KMS S3 encryption, `O(1)` SHA-256 hash-chained audit logs.
6. **Operations Security:** Automated containment playbooks, downloadable Forensic Incident Reports, Sguil case notes, tamper-evident audit verification, SQS DLQ redrive.

---

## Quick Start (Windows — Zero External Setup)

```powershell
.\start-dev.ps1
```

Then open **http://localhost:5173** (interactive OpenAPI docs at **http://127.0.0.1:8000/docs**).

### Demo RBAC Accounts (when `AEGIS_DEMO_MODE=true`)
The login screen dynamically loads demo quick-fill buttons from `GET /api/auth/config` — no credentials are hardcoded in the frontend bundle.

| Role | Capabilities |
| :--- | :--- |
| **Admin** | Full control: EC2 asset CRUD & quarantine, custom SOAR playbooks, user management, allowlist edits, Metasploit approvals |
| **Analyst** | Run scans, manage IDS rules & Sguil triage, PCAP forensics, OpenSSL/AES/IPsec, submit high-risk checks for approval |
| **Auditor** | Read-only access across dashboards, SIEM, S3 evidence metadata, and SHA-256 audit chain verification |

---

## Docker Compose (LocalStack + OpenSearch/Kibana + Suricata)

```bash
docker compose up --build
```
Starts FastAPI backend (`:8000`), React UI (`:5173`), LocalStack (`:4566` for EC2/Lambda/S3/DynamoDB/SQS/KMS), OpenSearch (`:9200`), and OpenSearch Dashboards/Kibana (`:5601`). Add `--profile sensors` to include the optional Suricata container.

## AWS Deployment (Terraform)

Infrastructure-as-code in [`terraform/`](terraform/) provisions:
- Customer-managed **KMS CMK** with automatic key rotation.
- Account-scoped **S3 Forensic Evidence Bucket** (SSE-KMS, versioning, public access block, **Object Lock `GOVERNANCE` 30-day retention**).
- **DynamoDB** tables (`alerts`, `audit_log` with PITR + KMS).
- **SQS** event queue + **Dead-Letter Queue** (`maxReceiveCount = 3`).
- **`sg-quarantine-isolated`** Security Group + tag-scoped least-privilege **IAM** role (`aws:ResourceTag/ManagedBy = AegisOps`).
- **AWS Lambda** SQS consumer (`terraform/lambda/handler.py`) + event-source mapping.

## Configuration & Production Hardening

Copy [`.env.example`](.env.example) to `.env`. For production deployments, set `AEGIS_DEMO_MODE=false`, `AEGIS_SEED_SAMPLE_DATA=false`, a strong `AEGIS_SECRET_KEY`, and `AEGIS_ADMIN_PASSWORD`. See [`SECURITY.md`](SECURITY.md) for full details.

---

## Verification & CI

```powershell
# Backend integration tests (21 end-to-end tests)
& "backend\.venv\Scripts\python.exe" -m pytest backend\tests\test_api.py -v

# Frontend TypeScript check & production build
npm --prefix frontend run build
```

Automated CI (`.github/workflows/ci.yml`) executes `pytest`, `bandit` SAST, frontend TypeScript/production build, and `npm audit --audit-level=high` on every push and pull request.

## License

Released under the [MIT License](LICENSE).
