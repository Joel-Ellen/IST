$ErrorActionPreference = 'Stop'
$log = 'C:\Users\17873\Desktop\IST\var\local-lab\bootstrap\wsl-install.log'
Start-Transcript -Path $log -Append
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator session required' }
    & dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
    if ($LASTEXITCODE -notin 0,3010) { throw 'VirtualMachinePlatform enable failed' }
    & dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
    if ($LASTEXITCODE -notin 0,3010) { throw 'WSL feature enable failed' }
    & wsl.exe --install --no-distribution --web-download
    $result = $LASTEXITCODE
    @{phase='wsl-runtime';exit_code=$result;automatic_restart=$false;checked_at=(Get-Date -Format o)} | ConvertTo-Json | Set-Content 'C:\Users\17873\Desktop\IST\var\local-lab\bootstrap\status.json'
} finally { Stop-Transcript }
