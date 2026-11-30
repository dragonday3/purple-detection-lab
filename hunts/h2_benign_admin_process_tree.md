# Hunt H2: What does normal admin activity look like on a server?

| | |
|---|---|
| ATT&CK | T1059 Command and Scripting Interpreter, T1047 WMI, T1021.006 WinRM (baseline for them) |
| Data | benign set: the synthetic CI-runner baseline (10.7 min, scripted admin workload, `baseline/windows/runner-baseline-1.jsonl.gz`); Sysmon 1 for shells and admin tools; 396 events |
| Method | parent → child stacking of shells and admin tools: count, first and last seen |
| Evidence | [`evidence/h2_benign_admin_process_tree.csv`](evidence/h2_benign_admin_process_tree.csv) (12 rows), made by `py -3.10 scripts/hunt.py h2_benign_admin_process_tree` |

## Hypothesis

Admin scripts produce a narrow, repetitive set of parent → child pairs. Pairs outside that set,
especially shells started by service hosts (WmiPrvSE, svchost, wsmprovhost), are the ones worth an
analyst's time. They are also where our rules' benign false positives should come from.

## Query

Run offline by `scripts/hunt.py`:

```sql
SELECT <file name of ParentImage> AS parent, <file name of Image> AS child, count(*) AS events, min(_time), max(_time)
FROM logs  -- Sysmon EventID 1, child in {cmd, powershell, pwsh, wmic, net, net1, sc, schtasks, reg, whoami, rundll32, mshta, certutil}
GROUP BY 1, 2 ORDER BY events DESC
```

The same hunt in a SIEM, written by hand and **not run in a SIEM**:

```spl
index=wineventlog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval parent=lower(mvindex(split(ParentImage,"\\"),-1)), child=lower(mvindex(split(Image,"\\"),-1))
| search child IN ("cmd.exe","powershell.exe","pwsh.exe","wmic.exe","net.exe","net1.exe","sc.exe","schtasks.exe","reg.exe","whoami.exe","rundll32.exe","mshta.exe","certutil.exe")
| stats count min(_time) AS first max(_time) AS last BY parent child | sort - count
```

```kql
imProcessCreate
| extend parent = tolower(tostring(split(ParentProcessName, @"\")[-1])), child = tolower(tostring(split(TargetProcessName, @"\")[-1]))
| where child in ("cmd.exe","powershell.exe","pwsh.exe","wmic.exe","net.exe","net1.exe","sc.exe","schtasks.exe","reg.exe","whoami.exe","rundll32.exe","mshta.exe","certutil.exe")
| summarize events = count(), first = min(TimeGenerated), last = max(TimeGenerated) by parent, child
| order by events desc
```

## Evidence

| parent | child | events |
|---|---|---|
| powershell.exe | net.exe | 136 |
| net.exe | net1.exe | 92 |
| powershell.exe | wmic.exe | 66 |
| powershell.exe | sc.exe / schtasks.exe | 26 / 26 |
| powershell.exe | powershell.exe / whoami.exe | 22 / 22 |
| powershell.exe | reg.exe | 2 |
| runner.worker.exe | powershell.exe / pwsh.exe | 1 / 1 |
| **wmiprvse.exe** | **cmd.exe** | 1 |
| **svchost.exe** | **cmd.exe** | 1 |

## Findings

1. **About 99% of admin-tool launches come from one parent.** 394 of 396 events come from
   powershell.exe (the workload), net.exe, or the runner agent. On a managed server, "PowerShell
   started net/sc/schtasks" is everyday noise, not a lead on its own.
2. **The two outliers are the interesting ones, and both were admin actions here:**
   - `wmiprvse.exe → cmd.exe` is the workload's WMI `Win32_Process.Create`. It is the same shape
     as wmiexec and Impacket lateral movement. Our `wmiprvse_spawns_shell` fired on it (2 events,
     RESULTS.md).
   - `svchost.exe → cmd.exe` is the Task Scheduler service running the workload's `BaselineBackup`
     task. It is the same shape as atexec and schtasks persistence.
3. **WinRM children.** The workload's `Invoke-Command` against localhost starts `wsmprovhost.exe`,
   whose only child here is `HOSTNAME.EXE`. That is 22 Sysmon-1 and 22 Security-4688 events, the 44
   `winrm_remote_shell_child` matches in RESULTS.md. hostname.exe is not in this hunt's child list,
   so it does not show in the table above. Any child of wsmprovhost is a remote command; what makes
   it benign or not is who connected.

## Conclusion and follow-up

The hypothesis mostly holds. `wmiprvse → cmd` raised a benign alert (`wmiprvse_spawns_shell`).
`svchost → cmd` itself raised none; the alert for that activity came one step earlier, when
`scheduled_task_suspicious_action` matched the BaselineBackup task's creation (4698).
- **Triage.** For `wmiprvse → shell` and `svchost → shell`, check the parent of the logon session
  and the source host (4624 type 3 or WinRM) before escalating.
- **Detection idea, not applied.** On servers, keep an allow-list of (host group, parent, child)
  pairs from a 30-day baseline and alert on new pairs. Applying it changes the rules, which would
  make any new number "after tuning".
- **Limitation.** This baseline is 10.7 minutes of scripted activity on one runner, so real
  admin populations are wider.
