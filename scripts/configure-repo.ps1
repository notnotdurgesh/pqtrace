<#
.SYNOPSIS
    Configures all GitHub repository URLs, installer commands, container image registries,
    and Enterprise Pilot contact links in a single command before `git push`.

.EXAMPLE
    .\scripts\configure-repo.ps1 -Handle acme-sec -ContactEmail security@acme.dev
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Handle,

    [Parameter(Mandatory = $true)]
    [string]$ContactEmail
)

$ErrorActionPreference = "Stop"

$cleanHandle = $Handle.Trim().TrimStart("@")
if ($cleanHandle -notmatch "^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$") {
    throw "Invalid GitHub handle '$Handle'. Expected alphanumeric/hyphen username or org."
}

$cleanEmail = $ContactEmail.Trim()
if ($cleanEmail -notmatch "^[^@\s]+@[^@\s]+\.[^@\s]+$") {
    throw "Invalid contact email '$ContactEmail'."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$lowerHandle = $cleanHandle.ToLowerInvariant()
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

$targetFiles = @(
    "Cargo.toml",
    "README.md",
    "dist-workspace.toml",
    "action/action.yml",
    "sdks/ts-jwt-bridge/package.json",
    "sdks/py-pqtrace-jwt/pyproject.toml",
    "site/index.html",
    "charts/pqtrace-agent/Chart.yaml",
    "charts/pqtrace-agent/values.yaml",
    ".github/workflows/release.yml",
    "RELEASE_CHECKLIST.md",
    "LAUNCH.md"
)

$updatedCount = 0

foreach ($relPath in $targetFiles) {
    $fullPath = Join-Path $repoRoot $relPath
    if (-not (Test-Path $fullPath)) {
        continue
    }

    $content = [System.IO.File]::ReadAllText($fullPath, [System.Text.Encoding]::UTF8)
    $updated = $content.Replace("ghcr.io/YOUR_GITHUB_HANDLE/", "ghcr.io/$lowerHandle/")
    $updated = $updated.Replace("YOUR_GITHUB_HANDLE/pqtrace", "$cleanHandle/pqtrace")
    $updated = $updated.Replace("YOUR_CONTACT_EMAIL", $cleanEmail)

    if ($updated -ne $content) {
        [System.IO.File]::WriteAllText($fullPath, $updated, $utf8NoBom)
        Write-Host "Updated $relPath" -ForegroundColor Green
        $updatedCount++
    } else {
        Write-Host "No placeholder changes needed in $relPath" -ForegroundColor DarkGray
    }
}

Write-Host ""
Write-Host "Configured repository handle '$cleanHandle/pqtrace' and contact '$cleanEmail' across $updatedCount file(s)." -ForegroundColor Cyan
