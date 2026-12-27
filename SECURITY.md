# Security Policy — AegisOps

## Authorized Use Scope

AegisOps is designed **exclusively for defensive security operations, education, and authorized testing** against infrastructure, networks, websites, and applications that you own or have explicit written permission to assess.

All active modules (Nmap scanning, TLS endpoint auditing, IPsec policy generation, and Metasploit validation) enforce a strict **Target Scope Allowlist** (`backend/app/security/guardrails.py`) using Python's `ipaddress` module:
- Rejects shell metacharacters and arbitrary CLI interpolation (zero `shell=True` subprocess execution).
- Blocks overly broad `/0` CIDRs (`0.0.0.0/0`, `::/0`) with HTTP `400`.
- Blocks out-of-scope IPs, CIDRs, and hostnames with HTTP `403`.
- Supports wildcard internal allowlist entries (e.g., `*.internal.local`).

## Built-In Security Controls

- **Authentication & Access Control (RBAC):**
  - Password hashing via `PBKDF2-HMAC-SHA256` (120,000 iterations, per-user random salt).
  - Signed `HS256` JWTs with unique `jti` claims and server-side revocation on `/api/auth/logout`.
  - Sliding-window login rate limiting (`429 Too Many Requests` + `Retry-After`) after 5 failed attempts.
  - Three RBAC tiers (`admin`, `analyst`, `auditor`) with **Separation-of-Duties approval gates** before high-risk validation checks execute.
- **Cryptography & Evidence Integrity:**
  - Real X.509 certificate & CSR generation (RSA 2048/4096, ECDSA P-256/P-384) via `cryptography` / OpenSSL 3.x.
  - AES-256-GCM authenticated encryption for both text payloads and binary file uploads (`.aegis` format, 25 MB chunked upload cap).
  - S3 Evidence Locker enforces `SSE-KMS` envelope encryption and **immutable WORM Object Lock** (`409 Conflict` on overwrite).
  - `O(1)` SHA-256 hash-chained immutable audit log with tamper-detection verification (`GET /api/auth/audit/verify`).
- **Cloud & DevSecOps Hardening:**
  - Terraform provisions customer-managed KMS keys with rotation, S3 Object Lock (`GOVERNANCE`, 30-day retention), public access blocking, and tag-scoped `ec2:ModifyInstanceAttribute` IAM permissions.
  - GitHub Actions CI runs `pytest`, `bandit` SAST, TypeScript/Vite build, and `npm audit --audit-level=high`.

## Production Deployment Checklist

Before deploying outside a local lab:
1. Set `AEGIS_DEMO_MODE=false` and `AEGIS_SEED_SAMPLE_DATA=false` in `.env` (see `.env.example`).
2. Generate a strong secret for `AEGIS_SECRET_KEY` (`python -c "import secrets; print(secrets.token_hex(32))"`).
3. Supply a strong `AEGIS_ADMIN_PASSWORD` and rotate it after first sign-in.
4. Restrict CORS origins in `backend/app/main.py` and terminate TLS at a reverse proxy / ALB.
5. Never commit `backend/data/`, `*.key`, `*.db`, `*.pem`, or `.env` files.

## Reporting Vulnerabilities

If you discover a security issue in AegisOps, please open a private security advisory on GitHub or contact the repository maintainer before public disclosure.
