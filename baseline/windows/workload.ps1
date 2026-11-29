# Scripted benign admin workload for the synthetic CI-runner baseline (PREREG.md section 6).
# Includes attack-like but legitimate admin actions on purpose, so rules are tested against them.
# Runs on a disposable GitHub Actions runner only. Every change is reverted except WinRM, which
# stays enabled for the localhost checks. Runs under Windows PowerShell 5.1 (shell: powershell).
param([int]$Minutes = 10, [string]$Out = "baseline-out")
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force $Out | Out-Null
$log = Join-Path $Out "workload.log"

function Step([string]$name, [scriptblock]$body) {
    $t = (Get-Date).ToUniversalTime().ToString("o")
    # Every error record raised in the step (terminating, non-terminating, or native stderr, which
    # 5.1 turns into error records) is counted and the first one logged, so workload.log never says
    # "ok" for an action that failed. $Error is cleared per step because it stops growing at 256.
    $global:LASTEXITCODE = 0
    $Error.Clear()
    try { & $body *> $null } catch { }
    $n = $Error.Count
    $r = if ($n -gt 0) { "$n stderr/error record(s), first: $($Error[$n - 1].ToString())" } else { "ok" }
    if ($LASTEXITCODE) { $r += "; last native exit code $LASTEXITCODE" }
    Add-Content $log "$t`t$name`t$r"
}

# One-off admin tasks (each is reverted in the same step).
Step "winrm enable" { Enable-PSRemoting -Force -SkipNetworkProfileCheck }
Step "local user create/delete (net)" {
    net user baseline_user /add /random /comment:"benign baseline"   # password generated, never on the command line
    net localgroup "Remote Desktop Users" baseline_user /add
    net localgroup "Remote Desktop Users" baseline_user /delete
    net user baseline_user /delete
}
Step "local user create/delete (powershell)" {
    $pw = ConvertTo-SecureString ([guid]::NewGuid().ToString() + "aA1!") -AsPlainText -Force
    New-LocalUser -Name baseline_user2 -Password $pw -Description "benign baseline" | Out-Null
    Remove-LocalUser -Name baseline_user2
}
Step "scheduled task create/run/delete" {
    schtasks /create /tn "BaselineBackup" /tr "cmd.exe /c echo backup > %TEMP%\baseline_backup.txt" /sc daily /st 03:00 /ru SYSTEM /f
    schtasks /run /tn "BaselineBackup"
    Start-Sleep 5
    schtasks /query /tn "BaselineBackup" /v /fo list
    schtasks /delete /tn "BaselineBackup" /f
}
Step "scheduled task (powershell)" {
    $a = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -Command Get-Date"
    Register-ScheduledTask -TaskName "BaselineReport" -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At 4am) | Out-Null
    Unregister-ScheduledTask -TaskName "BaselineReport" -Confirm:$false
}
Step "service create/delete (sc)" {
    sc.exe create BaselineSvc binPath= "C:\Windows\System32\svchost.exe -k netsvcs" start= demand DisplayName= "Baseline Service"
    sc.exe qc BaselineSvc
    sc.exe delete BaselineSvc
}
Step "service create/delete (powershell)" {
    New-Service -Name BaselineSvc2 -BinaryPathName "C:\Windows\System32\svchost.exe -k netsvcs" -StartupType Manual | Out-Null
    sc.exe delete BaselineSvc2
}
Step "run key add/remove" {
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v BaselineUpdater /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v BaselineUpdater /f
}
Step "defender exclusion add/remove" {
    Add-MpPreference -ExclusionPath "C:\BaselineBuild"
    Remove-MpPreference -ExclusionPath "C:\BaselineBuild"
}
Step "wmi process create" {
    Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "cmd.exe /c echo baseline" } | Out-Null
}

# Routine admin and "lateral" checks against localhost, repeated until the time is up.
$end = (Get-Date).AddMinutes($Minutes)
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Get-Date; Get-Service | Select-Object -First 5"))
while ((Get-Date) -lt $end) {
    Step "inventory (cmd)" { whoami /all; hostname; ipconfig /all; systeminfo; tasklist /v; netstat -ano; net user; net localgroup administrators; net share; net session }
    Step "inventory (powershell)" { Get-Process; Get-Service; Get-LocalUser; Get-LocalGroupMember Administrators; Get-HotFix; Get-NetTCPConnection }
    Step "wmic" { wmic os get caption,version; wmic process list brief; wmic /node:localhost service where "state='running'" get name }
    Step "cim" { Get-CimInstance Win32_OperatingSystem; Get-CimInstance Win32_Service; Get-CimInstance Win32_Process; Get-CimInstance -ClassName Win32_LogicalDisk -ComputerName localhost }
    Step "powershell encoded command" { powershell.exe -NoProfile -NonInteractive -EncodedCommand $enc }
    Step "event log queries" { Get-WinEvent -LogName System -MaxEvents 50; wevtutil qe Security /c:20 /rd:true /f:text; Get-WinEvent -ListLog * }
    Step "admin share access" { net use \\localhost\C$; Get-ChildItem \\127.0.0.1\ADMIN$ | Select-Object -First 5; net use \\localhost\C$ /delete /y }
    Step "remote SCM + schtasks on localhost" { sc.exe \\localhost query state= all; schtasks /query /s localhost /fo csv }
    Step "winrm to localhost" { Invoke-Command -ComputerName localhost -ScriptBlock { hostname; Get-Process | Select-Object -First 3 } }
    Step "port checks" { Test-NetConnection localhost -Port 445; Test-NetConnection localhost -Port 5985 }
    Step "defender status" { Get-MpComputerStatus; Get-MpPreference }
    Step "lsass process lookup" { Get-Process lsass | Select-Object Id, StartTime }
    Step "file maintenance" { $d = Join-Path $env:TEMP "baseline_files"; New-Item -ItemType Directory -Force $d; 1..20 | ForEach-Object { Set-Content (Join-Path $d "f$_.txt") "x" }; Compress-Archive "$d\*" "$d.zip" -Force; Remove-Item $d, "$d.zip" -Recurse -Force }
    Start-Sleep 20
}
Add-Content $log "$((Get-Date).ToUniversalTime().ToString('o'))`tworkload end`tok"
