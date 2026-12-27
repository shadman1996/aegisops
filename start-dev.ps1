# AegisOps Local Development Launcher (Windows PowerShell)
Write-Host "Starting AegisOps Backend (FastAPI on http://127.0.0.1:8000)..." -ForegroundColor Cyan
$backend = Start-Process -FilePath "c:\Users\shadm\cyber\backend\.venv\Scripts\uvicorn.exe" `
    -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--reload" `
    -WorkingDirectory "c:\Users\shadm\cyber\backend" `
    -PassThru

Write-Host "Starting AegisOps Frontend (Vite on http://localhost:5173)..." -ForegroundColor Green
$frontend = Start-Process -FilePath "C:\Program Files\nodejs\npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory "c:\Users\shadm\cyber\frontend" `
    -PassThru

Write-Host ""
Write-Host "AegisOps is launching!" -ForegroundColor Yellow
Write-Host "  Web UI  : http://localhost:5173"
Write-Host "  API Docs: http://127.0.0.1:8000/docs"
Write-Host "  Backend PID : $($backend.Id)"
Write-Host "  Frontend PID: $($frontend.Id)"
Write-Host ""
Write-Host "Demo Accounts:" -ForegroundColor Cyan
Write-Host "  admin   / Admin@Aegis2026!   (Full access, EC2 quarantine, approvals)"
Write-Host "  analyst / Analyst@Aegis2026! (Scans, IDS triage, PCAP, OpenSSL, IPsec)"
Write-Host "  auditor / Auditor@Aegis2026! (Read-only + Audit chain verification)"
Write-Host ""
Write-Host "Press Ctrl+C or close this window, then stop PIDs above if still running."
