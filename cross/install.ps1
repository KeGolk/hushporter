# Hushporter 1.0 Windows Installer (PowerShell)
$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:ProgramFiles "Hushporter"
$DataDir = Join-Path $env:LOCALAPPDATA "Hushporter"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$SrcDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Copy-Item (Join-Path $SrcDir "hushporter.exe") (Join-Path $InstallDir "hushporter.exe") -Force
Copy-Item (Join-Path $SrcDir "hushporter-gate.exe") (Join-Path $InstallDir "hushporter-gate.exe") -Force

$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($CurrentPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$InstallDir", "Machine")
}

Write-Host "Installed Hushporter 1.0 to $InstallDir"
Write-Host "Next steps:"
Write-Host "  1. Create a policy JSON and seal your vault: hushporter init --policy policy.json"
Write-Host "  2. Start the local Swap Point: hushporter serve"
