<#
 Build the LINxAI Windows console into dist\LINxAI-Console\ (no Python needed on the target PC).

 Needs, on the BUILD machine only: Python 3.11-3.13 with PySide6 6.10.0 (pip install -r packaging/windows/requirements-build.txt)
 and PyInstaller. Nothing is downloaded by this script; install the two packages yourself first.

   powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1 [-Python path\to\python.exe]

 The target PC needs the Windows "OpenSSH Client" feature (Settings > Apps > Optional features; it ships with
 Windows 10 1809+ and Windows 11) and an SSH private key for each server.
#>
param([string]$Python = "python")
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
& $Python -c "import PySide6, PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) { throw "Install PySide6 and PyInstaller first: $Python -m pip install -r packaging/windows/requirements-build.txt" }
& $Python -m PyInstaller --noconfirm --clean --distpath "$root\dist" --workpath "$root\build\console" "$root\packaging\windows\linxai-console.spec"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
$exe = Join-Path $root "dist\LINxAI-Console\LINxAI-Console.exe"
if (-not (Test-Path $exe)) { throw "Build finished but $exe is missing" }
Get-FileHash $exe -Algorithm SHA256 | Format-List
Write-Host "Built $exe"
Write-Host "Install: copy the folder dist\LINxAI-Console anywhere (for example C:\Users\<you>\LINxAI-Console) and run LINxAI-Console.exe."
