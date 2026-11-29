# Benign-baseline logging setup for a disposable GitHub Actions Windows runner (PREREG.md section 6).
# Never run this on a personal machine: it changes audit policy and installs Sysmon.
param([string]$Out = "baseline-out")
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true  # a failing auditpol/reg/wevtutil stops the job
New-Item -ItemType Directory -Force $Out | Out-Null

# Audit policy: every subcategory, success + failure, except the two Filtering Platform
# subcategories (5152-5159), which are off for volume.
auditpol /set /category:* /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:disable | Out-Null
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:disable | Out-Null

# 4688 command lines, PowerShell script-block + module logging.
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v EnableModuleLogging /t REG_DWORD /d 1 /f | Out-Null
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" /v "*" /t REG_SZ /d "*" /f | Out-Null

# Sysmon (latest from Sysinternals; its hash and version are recorded in env.txt).
$zip = Join-Path $env:RUNNER_TEMP "Sysmon.zip"
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip
Expand-Archive $zip -DestinationPath (Join-Path $env:RUNNER_TEMP "sysmon") -Force
$sysmon = Join-Path $env:RUNNER_TEMP "sysmon\Sysmon64.exe"
& $sysmon -accepteula -i (Join-Path $PSScriptRoot "sysmon-config.xml")
if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed ($LASTEXITCODE)" }

# Log sizes (1 GB) so nothing rolls over during the run; enable the TaskScheduler operational log.
foreach ($ch in "Security", "System", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational") {
    wevtutil sl $ch /ms:1073741824
}
wevtutil sl "Microsoft-Windows-TaskScheduler/Operational" /e:true

@(
    "logging_enabled_utc=$((Get-Date).ToUniversalTime().ToString('o'))"
    "os=$((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
    "runner_image=$env:ImageOS $env:ImageVersion"
    "sysmon_version=$((Get-Item $sysmon).VersionInfo.FileVersion)"
    "sysmon_sha256=$((Get-FileHash $sysmon -Algorithm SHA256).Hash)"
) | Set-Content (Join-Path $Out "env.txt")
