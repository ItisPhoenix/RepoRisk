$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
$env:UV_CACHE_DIR = Join-Path $projectRoot '.tools\uv-cache'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $projectRoot '.tools\python'
$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:OLLAMA_MODELS = Join-Path $projectRoot '.data\ollama-models'
if (!(Test-Path -LiteralPath '.venv\Scripts\reporisk.exe')) { throw 'Run scripts\Setup-RepoRisk.ps1 first' }
$running = $false
try { Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 | Out-Null; $running = $true } catch {}
if (!$running -and (Test-Path -LiteralPath '.tools\ollama\ollama.exe')) {
    Start-Process -FilePath (Join-Path $projectRoot '.tools\ollama\ollama.exe') -ArgumentList 'serve' -WorkingDirectory $projectRoot -WindowStyle Hidden -RedirectStandardOutput (Join-Path $projectRoot '.data\ollama-stdout.log') -RedirectStandardError (Join-Path $projectRoot '.data\ollama-stderr.log')
}
Write-Host 'RepoRisk: http://127.0.0.1:8765 - Ctrl+C to stop the dashboard'
& '.venv\Scripts\python.exe' -c 'from reporisk.cli import main; main()' serve
