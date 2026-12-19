$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pgBin = Join-Path $root ".postgres\pgsql\bin"
$pgData = Join-Path $root "postgres_data"
$pgLog = Join-Path $pgData "pg.log"

if (!(Test-Path $pgBin)) {
    Write-Error "Portable PostgreSQL binaries not found at $pgBin"
    exit 1
}

if (!(Test-Path $pgData)) {
    & "$pgBin\initdb.exe" -D $pgData -U postgres -A trust -E UTF8
}

$status = & "$pgBin\pg_ctl.exe" -D $pgData status 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Host "PostgreSQL is already running on localhost:5432"
    exit 0
}

& "$pgBin\pg_ctl.exe" -D $pgData -l $pgLog -o "-p 5432" start
if ($LASTEXITCODE -eq 0) {
    Write-Host "PostgreSQL started on localhost:5432"
}
