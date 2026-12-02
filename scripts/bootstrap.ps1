# CampusAegis 开发环境初始化（Windows PowerShell）
# 用法: .\scripts\bootstrap.ps1 [-InstallDev] [-Editable]
# 注意：本文件必须以 UTF-8 BOM 保存，否则 Windows PowerShell 5.1 会按 ANSI 读取导致中文乱码
param(
    [switch]$InstallDev,
    [switch]$Editable
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "==> 项目根目录: $root" -ForegroundColor Cyan

if (-not (Test-Path '.venv')) {
    Write-Host '==> 创建虚拟环境 .venv'
    python -m venv .venv
}

$py = Join-Path $root '.venv\Scripts\python.exe'
& $py -m pip install --upgrade pip --quiet

if ($InstallDev) {
    Write-Host '==> 安装开发依赖'
    & $py -m pip install -r requirements-dev.txt --quiet
} else {
    Write-Host '==> 安装运行时依赖'
    & $py -m pip install -r requirements.txt --quiet
}

if ($Editable) {
    Write-Host '==> 以可编辑模式安装 campus-aegis'
    & $py -m pip install -e . --no-deps --quiet
}

Write-Host '==> 框架自检'
& $py -m campus_aegis.cli doctor --quiet

Write-Host '==> 完成。可运行: .\.venv\Scripts\python.exe -m pytest -q' -ForegroundColor Green