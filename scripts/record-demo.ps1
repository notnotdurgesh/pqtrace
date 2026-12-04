<#
.SYNOPSIS
    Runs a clean, 3-act (~20s) terminal demonstration of pqtrace for OBS launch recording.

.PARAMETER Fast
    Reduces inter-act pauses for quick verification runs.
#>
[CmdletBinding()]
param(
    [switch]$Fast
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseBin = Join-Path $repoRoot "target\release\pqtrace.exe"
$debugBin = Join-Path $repoRoot "target\debug\pqtrace.exe"

if (Test-Path $releaseBin) {
    $pqtrace = $releaseBin
} elseif (Test-Path $debugBin) {
    $pqtrace = $debugBin
} else {
    throw "pqtrace binary not found. Run 'cargo build --release -p pqtrace-cli' first."
}

$pauseMs = if ($Fast) { 250 } else { 1800 }
$shortPauseMs = if ($Fast) { 150 } else { 900 }

function Show-Banner {
    param([string]$Title)
    Write-Host ""
    Write-Host ("=" * 76) -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 76) -ForegroundColor DarkCyan
}

function Show-Cmd {
    param([string]$Text)
    Write-Host "`n$ $Text" -ForegroundColor Yellow
    Start-Sleep -Milliseconds $shortPauseMs
}

$demoDir = Join-Path $env:TEMP ("pqtrace-launch-demo-" + [guid]::NewGuid().ToString("N").Substring(0, 8))

try {
    if (-not $Fast) { Clear-Host }

    # -----------------------------------------------------------------------
    # ACT 1: Detect a Silent Post-Quantum Downgrade in a Running Container
    # -----------------------------------------------------------------------
    Show-Banner "ACT 1/3 — Detect Silent Container PQC Downgrade (node:20-slim -> api.openai.com)"
    Show-Cmd "pqtrace docker-audit node:20-slim --target api.openai.com:443"
    & $pqtrace docker-audit "node:20-slim" --target "api.openai.com:443"
    Start-Sleep -Milliseconds $pauseMs

    # -----------------------------------------------------------------------
    # ACT 2: Auto-Fix the Dockerfile & Verify Quantum-Safe X25519MLKEM768
    # -----------------------------------------------------------------------
    Show-Banner "ACT 2/3 — Auto-Fix Dockerfile & Verify X25519MLKEM768 (node:22.20-slim)"
    New-Item -ItemType Directory -Force -Path $demoDir | Out-Null
    $sampleDockerfile = @"
FROM node:20-slim
WORKDIR /app
COPY package*.json ./
CMD ["node", "index.js"]
"@
    [System.IO.File]::WriteAllText((Join-Path $demoDir "Dockerfile"), $sampleDockerfile, [System.Text.UTF8Encoding]::new($false))

    Show-Cmd "pqtrace fix-repo $demoDir --diff --apply"
    & $pqtrace fix-repo $demoDir --diff --apply
    Start-Sleep -Milliseconds $shortPauseMs

    Show-Cmd "pqtrace docker-audit node:22.20-slim --target api.openai.com:443"
    & $pqtrace docker-audit "node:22.20-slim" --target "api.openai.com:443"
    Start-Sleep -Milliseconds $pauseMs

    # -----------------------------------------------------------------------
    # ACT 3: Export CycloneDX 1.6 CBOM & Control Plane Dashboard URL
    # -----------------------------------------------------------------------
    Show-Banner "ACT 3/3 — Export CycloneDX 1.6 CBOM & Launch Control Plane"
    Show-Cmd "pqtrace demo --format cyclonedx"
    $cbomLines = & $pqtrace demo --format cyclonedx
    $cbomLines | Select-Object -First 32 | ForEach-Object { Write-Host $_ }
    if ($cbomLines.Count -gt 32) {
        Write-Host "  ... ($($cbomLines.Count - 32) more CycloneDX 1.6 cryptoProperties lines)" -ForegroundColor DarkGray
    }
    Start-Sleep -Milliseconds $shortPauseMs

    Show-Cmd "pqtrace server --port 8080 --db pqtrace.db"
    Write-Host "  Control Plane Dashboard URL : http://127.0.0.1:8080" -ForegroundColor Green
    Write-Host "  API Endpoints               : POST /v1/telemetry  |  GET /v1/cbom  |  GET /v1/findings" -ForegroundColor DarkCyan
    Write-Host ""
}
finally {
    if (Test-Path $demoDir) {
        Remove-Item -Recurse -Force -Path $demoDir -ErrorAction SilentlyContinue
    }
}
