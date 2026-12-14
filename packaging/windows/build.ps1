<#
 Build the LINxAI Windows console into dist\LINxAI-Console\ and dist\LINxAI-Console-<version>-windows-x64.zip.
 Needs on the BUILD machine only: Python 3.11-3.13 (add -Python path\to\python.exe to choose one). The script
 makes its own build venv (build\console-venv) and installs PySide6 and PyInstaller there from
 packaging\windows\requirements-build.txt; nothing is installed into your project venv. It then starts the
 built exe twice (version file, display-less Qt start). The exe connects to nothing.

   powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1 [-Python path\to\python.exe] [-NoCheck]
#>
param([string]$Python = "python", [switch]$NoCheck)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root
$arguments = @()
if ($NoCheck) { $arguments += "--no-check" }
& $Python (Join-Path $PSScriptRoot "build.py") @arguments
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
