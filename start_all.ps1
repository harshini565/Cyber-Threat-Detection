$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pgScript = Join-Path $root "start_postgres.ps1"
$backendDir = Join-Path $root "backend"
$pythonExe = Join-Path $backendDir ".venv\Scripts\python.exe"
$frontendScript = Join-Path $root "start_frontend.ps1"

& $pgScript
if ($LASTEXITCODE -ne 0) {
    Write-Error "PostgreSQL failed to start."
    exit 1
}

Write-Host "Starting FastAPI Backend on http://127.0.0.1:8000 ..."
$backendProc = Start-Process -FilePath $pythonExe `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $backendDir `
    -PassThru `
    -WindowStyle Minimized

Start-Sleep -Seconds 2
Write-Host "Backend running (PID $($backendProc.Id)). Starting React Frontend on http://localhost:3000 ..."

try {
    & $frontendScript
} finally {
    if ($backendProc -and !$backendProc.HasExited) {
        Write-Host "Stopping FastAPI Backend (PID $($backendProc.Id))..."
        Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
    }
}
