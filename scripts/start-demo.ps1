#requires -Version 5.1
<#
.SYNOPSIS
  CampusAegis 校园模拟演示环境一键启动（模拟数据；非现场验收）。

.DESCRIPTION
  1) 在 var\demo 下建立隔离存储（不污染工作区主库）
  2) 创建 4 个演示账号（随机密码写入 var\demo\credentials.json）
  3) 灌入模拟校园数据（aegis scenario seed：楼宇/设备/识别历史/审批/审计/报告）
  4) 启动 API 与前端开发服务器，就绪后打开浏览器

.PARAMETER Stop
  停止上次启动的演示进程并退出。

.PARAMETER Reset
  删除 var\demo 后重新搭建（只会删除该演示目录）。

.EXAMPLE
  .\scripts\start-demo.ps1
  .\scripts\start-demo.ps1 -Devices 800 -ApiPort 18089 -WebPort 18090
  .\scripts\start-demo.ps1 -NoBrowser -Detach
  .\scripts\start-demo.ps1 -Stop
#>
param(
  [int]$Devices = 600,
  [int]$Seed = 42,
  [int]$ApiPort = 18089,
  [int]$WebPort = 18090,
  [switch]$Detach,
  [switch]$NoBrowser,
  [switch]$Reset,
  [switch]$Stop
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$demo = Join-Path $root 'var\demo'
$pidFile = Join-Path $demo 'pids.json'
$python = Join-Path $root '.venv\Scripts\python.exe'
$hasCurl = [bool](Get-Command curl.exe -ErrorAction SilentlyContinue)

function Stop-DemoProcesses {
  if (-not (Test-Path -LiteralPath $pidFile)) { return }
  try {
    $state = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
  } catch {
    Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
    return
  }
  foreach ($entry in @($state.api, $state.web)) {
    if (-not $entry) { continue }
    $procId = [int]$entry.procId
    $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($proc -and (@('python', 'node', 'cmd') -contains $proc.ProcessName)) {
      & taskkill.exe /PID $procId /T /F 2>$null | Out-Null
    }
  }
  Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
}

function Test-PortInUse([int]$port) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $client.Connect('127.0.0.1', $port)
    return $true
  } catch {
    return $false
  } finally {
    $client.Dispose()
  }
}

function Test-Url([string]$url) {
  if ($hasCurl) {
    & curl.exe --noproxy '*' -fsS -o NUL --max-time 2 $url 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
  }
  try {
    $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 -Uri $url
    return $true
  } catch {
    return $false
  }
}

function Wait-Url([string]$url, [int]$timeoutSeconds) {
  $deadline = (Get-Date).AddSeconds($timeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    if (Test-Url $url) { return $true }
    Start-Sleep -Milliseconds 500
  }
  return $false
}

function Show-LogTail([string[]]$paths, [int]$lines = 20) {
  foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) {
      Write-Host ('--- {0} ---' -f (Split-Path $path -Leaf))
      Get-Content -LiteralPath $path -Tail $lines -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
    }
  }
}

function Set-DemoEnvironment {
  $env:PYTHONPATH = (Join-Path $root 'src')
  $env:AEGIS__APP__RUNTIME_PROFILE = 'local'
  $env:AEGIS__API__AUTH_MODE = 'token'
  $env:AEGIS__API__SESSION_COOKIE_SECURE = 'false'
  $env:AEGIS__API__SESSION_DATABASE_PATH = (Join-Path $demo 'sessions.sqlite3')
  $env:AEGIS__API__SESSION_TTL_S = '28800'
  $env:AEGIS__EVIDENCE__DATABASE_PATH = (Join-Path $demo 'evidence.sqlite3')
  $env:AEGIS__GRAPH__BACKEND = 'sqlite'
  $env:AEGIS__GRAPH__SQLITE_PATH = (Join-Path $demo 'graph.sqlite3')
  $env:AEGIS__COMPLIANCE__AUDIT_BACKEND = 'database'
  $env:AEGIS__COMPLIANCE__AUDIT_DATABASE_PATH = (Join-Path $demo 'audit.sqlite3')
  $env:AEGIS__FINGERPRINT__IDENTIFICATION_STORE_PATH = (Join-Path $demo 'identifications.sqlite3')
  $env:AEGIS__ZEROTRUST__APPROVAL_DATABASE_PATH = (Join-Path $demo 'approvals.sqlite3')
  $env:AEGIS__JOBS__DATABASE_PATH = (Join-Path $demo 'jobs.sqlite3')
  # 隔离指标台账：模拟数据不能继承旧工作区的评测实测值（避免大屏把合成结果显示为达标）
  $env:AEGIS__OBSERVABILITY__METRICS_PERSIST_PATH = (Join-Path $demo 'metrics-actuals.json')
  $env:AEGIS__BUS__BACKEND = 'memory'
  $env:AEGIS__BUS__COMMAND_BACKEND = 'none'
  Remove-Item Env:AEGIS__STORAGE__BUSINESS_DATABASE_URL -ErrorAction SilentlyContinue
  Remove-Item Env:AEGIS_DEPLOYMENT_MODE -ErrorAction SilentlyContinue
}

if ($Stop) {
  Stop-DemoProcesses
  Write-Host '演示进程已停止。'
  exit 0
}

if ($Reset) {
  $expectedDemo = Join-Path $root 'var\demo'
  if (-not [string]::Equals($demo, $expectedDemo, [StringComparison]::OrdinalIgnoreCase)) {
    throw '演示目录校验失败，拒绝删除。'
  }
  if (Test-Path -LiteralPath $demo) {
    Remove-Item -LiteralPath $demo -Recurse -Force
  }
  Write-Host '已删除 var\demo，开始重新搭建。'
}

$originalLocation = Get-Location
Set-Location $root
$started = New-Object System.Collections.Generic.List[int]
$ok = $false
try {
  if (-not (Test-Path -LiteralPath $python)) { throw "未找到 Python 虚拟环境：$python（请先创建 .venv）" }
  $node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
  $vite = Join-Path $root 'frontend\node_modules\vite\bin\vite.js'
  if (-not $node) { throw '未找到 node.exe（请安装 Node.js）' }
  if (-not (Test-Path -LiteralPath $vite)) { throw '前端依赖未安装：请先在 frontend 目录执行 npm install' }

  foreach ($port in @($ApiPort, $WebPort)) {
    if (Test-PortInUse $port) {
      throw "端口 $port 已被占用：请先运行 .\scripts\start-demo.ps1 -Stop，或用 -ApiPort/-WebPort 指定其他端口。"
    }
  }

  New-Item -ItemType Directory -Force -Path $demo | Out-Null
  Set-DemoEnvironment

  # --- 演示账号（密码只写入本机演示目录，不进入仓库） ---
  $credFile = Join-Path $demo 'credentials.json'
  if (Test-Path -LiteralPath $credFile) {
    $creds = Get-Content -LiteralPath $credFile -Raw | ConvertFrom-Json
    $demoPassword = $creds.password
  } else {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 18
    $rng.GetBytes($bytes)
    $suffix = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $demoPassword = 'IstDemo-' + $suffix
    [pscustomobject]@{
      password = $demoPassword
      accounts = @(
        'demo-scout / scout',
        'demo-responder / responder',
        'demo-auditor / auditor',
        'demo-orchestrator / orchestrator'
      )
      notice   = '本机演示凭据；删除 var\demo 即可清除'
    } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $credFile -Encoding UTF8
  }
  $env:IST_DEMO_PASSWORD = $demoPassword
  & $python (Join-Path $PSScriptRoot 'create-demo-users.py') | ForEach-Object { Write-Host $_ }
  if ($LASTEXITCODE -ne 0) { throw '演示账号创建失败' }

  # --- 模拟校园数据（幂等；同 seed 不重复灌入） ---
  $marker = Join-Path $demo 'seeded.json'
  $needSeed = $true
  if (Test-Path -LiteralPath $marker) {
    $state = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
    if ([int]$state.devices -eq $Devices -and [int]$state.seed -eq $Seed) { $needSeed = $false }
  }
  if ($needSeed) {
    Write-Host ("灌入模拟校园数据：{0} 台设备（seed={1}）..." -f $Devices, $Seed)
    $seedLog = Join-Path $demo 'seed.log'
    & $python -m campus_aegis.cli scenario seed --devices $Devices --seed $Seed --identify-limit 24 2>&1 |
      Out-File -LiteralPath $seedLog -Encoding utf8
    if ($LASTEXITCODE -ne 0) {
      Show-LogTail @($seedLog) 30
      throw '模拟数据灌入失败'
    }
    [pscustomobject]@{
      devices   = $Devices
      seed      = $Seed
      seeded_at = (Get-Date -Format o)
      notice    = '模拟数据；不构成现场验收'
    } | ConvertTo-Json | Set-Content -LiteralPath $marker -Encoding UTF8
  } else {
    Write-Host '检测到同一 seed 的模拟数据，跳过重复灌入。'
  }

  # --- 启动 API ---
  $apiOut = Join-Path $demo 'api.log'
  $apiErr = Join-Path $demo 'api.err.log'
  $api = Start-Process -FilePath $python `
    -ArgumentList @('-m', 'campus_aegis.cli', 'serve', '--host', '127.0.0.1', '--port', "$ApiPort") `
    -WorkingDirectory $root -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $apiOut -RedirectStandardError $apiErr
  if (-not $api) { throw 'API 进程启动失败' }
  $started.Add($api.Id)

  if (-not (Wait-Url "http://127.0.0.1:$ApiPort/ready" 90)) {
    Show-LogTail @($apiOut, $apiErr) 30
    throw "API 在 90 秒内未就绪（端口 $ApiPort）"
  }

  # --- 启动前端（Vite 直连 node，避免 npm 包装进程） ---
  $env:AEGIS_DEV_API_TARGET = "http://127.0.0.1:$ApiPort"
  $webOut = Join-Path $demo 'web.log'
  $webErr = Join-Path $demo 'web.err.log'
  $web = Start-Process -FilePath $node `
    -ArgumentList @($vite, '--host', '127.0.0.1', '--port', "$WebPort", '--strictPort') `
    -WorkingDirectory (Join-Path $root 'frontend') -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $webOut -RedirectStandardError $webErr
  if (-not $web) { throw '前端进程启动失败' }
  $started.Add($web.Id)

  if (-not (Wait-Url "http://127.0.0.1:$WebPort/" 90)) {
    Show-LogTail @($webOut, $webErr) 30
    throw "前端在 90 秒内未就绪（端口 $WebPort）"
  }

  [pscustomobject]@{
    api       = @{ procId = $api.Id; url = "http://127.0.0.1:$ApiPort" }
    web       = @{ procId = $web.Id; url = "http://127.0.0.1:$WebPort" }
    started_at = (Get-Date -Format o)
  } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pidFile -Encoding UTF8

  $ok = $true
  Write-Host ''
  Write-Host '============================================================'
  Write-Host ' CampusAegis 校园模拟演示环境已启动（模拟数据，非现场验收）'
  Write-Host '------------------------------------------------------------'
  Write-Host (' 工作台   http://127.0.0.1:{0}' -f $WebPort)
  Write-Host (' API      http://127.0.0.1:{0}/ready' -f $ApiPort)
  Write-Host (' 演示密码 {0}' -f $demoPassword)
  Write-Host ' 账号（不同角色看到不同菜单，由 PDP 裁剪）：'
  Write-Host '   demo-scout         资产 / 大屏 / 图谱 / 证据 / 任务'
  Write-Host '   demo-responder     审批 / 证据 / 大屏'
  Write-Host '   demo-auditor       审计 / 审批 / 证据 / 大屏'
  Write-Host '   demo-orchestrator  任务 / 审批 / 证据 / 图谱 / 大屏'
  Write-Host (' 数据目录 {0}' -f $demo)
  Write-Host ' 停止     .\scripts\start-demo.ps1 -Stop'
  Write-Host '============================================================'

  if (-not $NoBrowser) {
    Start-Process ("http://127.0.0.1:{0}" -f $WebPort) | Out-Null
  }
  if (-not $Detach) {
    [void](Read-Host '演示运行中：按回车停止服务')
  }
} finally {
  Set-Location $originalLocation
  if (-not $ok) {
    foreach ($procId in $started) {
      & taskkill.exe /PID $procId /T /F 2>$null | Out-Null
    }
    Write-Host '启动失败，已清理本次启动的进程。'
  } elseif (-not $Detach) {
    Stop-DemoProcesses
    Write-Host '演示进程已停止。'
  }
}
