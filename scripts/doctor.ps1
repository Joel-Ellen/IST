# 一键框架验证：自检 + 端到端演练 + 单元测试
# 注意：本文件必须以 UTF-8 BOM 保存，否则 Windows PowerShell 5.1 会按 ANSI 读取导致中文乱码
param([switch]$SkipTests)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }
$env:PYTHONIOENCODING = 'utf-8'

Write-Host '==> aegis doctor' -ForegroundColor Cyan
& $py -m campus_aegis.cli doctor
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '==> aegis demo (端到端演练)' -ForegroundColor Cyan
& $py -m campus_aegis.cli demo | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '==> scripts/scaffold_check.py' -ForegroundColor Cyan
& $py scripts/scaffold_check.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipTests) {
    Write-Host '==> pytest' -ForegroundColor Cyan
    & $py -m pytest -q
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host '==> 全部通过' -ForegroundColor Green