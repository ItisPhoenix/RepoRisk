param([switch]$SkipOllama)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
New-Item -ItemType Directory -Path '.tools','.data' -Force | Out-Null
$env:UV_CACHE_DIR = Join-Path $projectRoot '.tools\uv-cache'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $projectRoot '.tools\python'
uv sync --locked --python 3.12
if ($LASTEXITCODE -ne 0) { throw 'Python dependency setup failed' }
if (!(Test-Path -LiteralPath '.env')) { Copy-Item -LiteralPath '.env.example' -Destination '.env' }
$releaseRoot = 'https://github.com/google/osv-scanner/releases/download/v2.6.0'
if (!(Test-Path -LiteralPath '.tools\osv-scanner.exe')) {
    Invoke-WebRequest "$releaseRoot/osv-scanner_windows_amd64.exe" -OutFile '.tools\osv-scanner.exe'
}
Invoke-WebRequest "$releaseRoot/osv-scanner_SHA256SUMS" -OutFile '.tools\osv-scanner_SHA256SUMS'
$expected = ((Get-Content '.tools\osv-scanner_SHA256SUMS' | Select-String 'osv-scanner_windows_amd64.exe').Line -split '\s+')[0]
$actual = (Get-FileHash '.tools\osv-scanner.exe' -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw 'OSV scanner checksum mismatch; do not execute this download' }
if (!$SkipOllama) {
    if (!(Test-Path -LiteralPath '.tools\ollama\ollama.exe')) {
        Invoke-WebRequest 'https://github.com/ollama/ollama/releases/download/v0.35.0/ollama-windows-amd64.zip' -OutFile '.tools\ollama-windows-amd64.zip'
        Expand-Archive -LiteralPath '.tools\ollama-windows-amd64.zip' -DestinationPath '.tools\ollama'
    }
    $env:OLLAMA_HOST = '127.0.0.1:11434'
    $env:OLLAMA_MODELS = Join-Path $projectRoot '.data\ollama-models'
    $running = $false
    try { Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3 | Out-Null; $running = $true } catch {}
    if (!$running) {
        Start-Process -FilePath (Join-Path $projectRoot '.tools\ollama\ollama.exe') -ArgumentList 'serve' -WorkingDirectory $projectRoot -WindowStyle Hidden -RedirectStandardOutput (Join-Path $projectRoot '.data\ollama-stdout.log') -RedirectStandardError (Join-Path $projectRoot '.data\ollama-stderr.log')
        Start-Sleep -Seconds 3
    }
    & '.tools\ollama\ollama.exe' pull qwen3:4b-instruct-2507-q4_K_M
    if ($LASTEXITCODE -ne 0) { throw 'Ollama model download failed' }
}
uv run reporisk doctor
if ($LASTEXITCODE -ne 0) { Write-Warning 'Readiness checks need attention. See doctor output and .env.' }
