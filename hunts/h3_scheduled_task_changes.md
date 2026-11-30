# Hunt H3: Which scheduled tasks are created or changed, and by whom?

| | |
|---|---|
| ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task |
| Data | benign baseline and dev set; Security 4698 (task created) and 4702 (task updated); 109 events. Task XML is HTML-unescaped first (OTRF stores it escaped) |
| Method | group by data set, event, task name, the account that made the change, and the task's `<Command>` |
| Evidence | [`evidence/h3_scheduled_task_changes.csv`](evidence/h3_scheduled_task_changes.csv) (45 rows), made by `py -3.10 scripts/hunt.py h3_scheduled_task_changes` |

## Hypothesis

The registered run found that 6 of `scheduled_task_suspicious_action`'s 8 benign alerts were
Windows' own Defender maintenance tasks being updated (RESULTS.md). That suggests "suspicious
action path" is the wrong pivot. **Who changed the task** should separate noise from attacks
better.

## Query

Run offline by `scripts/hunt.py`:

```sql
SELECT data_set, EventID, TaskName, SubjectUserName AS changed_by,
       <text between <Command> and </Command> in TaskContent / TaskContentNew> AS command, count(*) AS events
FROM logs  -- Security 4698, 4702
GROUP BY 1, 2, 3, 4, 5 ORDER BY data_set, events DESC
```

The same hunt in a SIEM, written by hand and **not run in a SIEM**:

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode IN (4698, 4702)
| eval xml=coalesce(TaskContent, TaskContentNew)
| rex field=xml "<Command>(?<command>[^<]+)</Command>"
| eval machine_account=if(match(SubjectUserName, "\$$"), "yes", "no")
| stats count BY EventCode TaskName SubjectUserName machine_account command
```

```kql
SecurityEvent
| where EventID in (4698, 4702)
| extend xml = parse_xml(EventData)
| extend TaskName = tostring(xml.EventData.Data[3]["#text"])  // field position varies by event; adjust to your parser
| extend MachineAccount = SubjectUserName endswith "$"
| summarize count() by EventID, TaskName, SubjectUserName, MachineAccount
```

## Evidence (excerpt)

| set | event | task | changed by | command | reading |
|---|---|---|---|---|---|
| benign | 4702 | \Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance / Cleanup / Verification | `runnervmmklod$` (machine) | `C:\ProgramData\Microsoft\Windows Defender\Platform\…\MpCmdRun.exe` | platform update, noise |
| benign | 4698 | \BaselineBackup, \BaselineReport | runneradmin | cmd.exe / powershell.exe | workload (admin) |
| dev | 4702 | many \Microsoft\Windows\… tasks | `PEDRO01$`, `WORKSTATION5$`, `MORDORDC$`… (machine) | usoclient.exe, gpupdate.exe, compattelrunner.exe, devicecensus.exe, sc.exe, or no Exec action (COM handler) | OS maintenance, noise |
| dev | 4698 | \OneDrive Standalone Update Task-S-1-5-21-… | wardog, sbeavers (users) | `%localappdata%\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe` | per-user OneDrive updater, benign |
| dev | 4698 | \CYAlyNSS | Administrator | cmd.exe | random name + cmd: atexec-style remote execution |
| dev | 4698 | \FullPowersTask | LOCAL SERVICE | C:\Users\Public\Tools\TokenManip\FullPowers.exe | privilege-escalation tool from a public folder |
| dev | 4698 | \MordorElevated, \MordorSchtask | pgustavo (user) | powershell.exe, which decodes and runs a Base64 payload stored in the `HKLM:\Software\Microsoft\Network` key (`-NonI -W hidden -c IEX(…)`) | Empire scheduled-task persistence |
| dev | 4698 / 4702 | \Microsoft\Windows\SoftwareProtectionPlatform\EventCacheManager | **pgustavo** (user) | C:\Windows\system32\cmd.exe, then powershell | **a Microsoft task created and then modified by a user**: masquerading persistence |
| dev | 4702 | \LMST | a-jbrown (user) | cmd.exe | remote task update (lateral movement) |

## Findings

1. **The account that made the change separates the two populations.**
   - All 97 changes made by machine accounts (`HOST$`) were OS maintenance. Their actions were
     usoclient, gpupdate, compattelrunner, devicecensus, sc.exe, or Defender's MpCmdRun under
     `C:\ProgramData\Microsoft\…`; the rest were COM-handler tasks with no Exec action.
   - Every attack in the data was made by a user or service account: Administrator, pgustavo (the
     Empire tasks and EventCacheManager), a-jbrown and LOCAL SERVICE.
   - One benign change was made by user accounts: the per-user OneDrive Standalone Update Task
     (wardog, sbeavers), which runs OneDriveStandaloneUpdater.exe from `%localappdata%`. A user-made
     change is therefore a strong lead, not a verdict, and that OneDrive task is the known
     exception to allow.
2. **Task names under `\Microsoft\Windows\` are not proof of legitimacy.** `EventCacheManager` was
   created by a user with a cmd.exe action, then updated to run powershell. It hides among real
   Microsoft tasks. Our path-keyword rule catches it only because the actions are cmd.exe and
   powershell.
3. **The keyword `\ProgramData\` costs more than it gains.** In both sets it matched only the
   Defender platform tasks.

## Conclusion and follow-up

The hypothesis holds on this data: who made the change is a cleaner signal than what the action is.
- **Detection idea, not applied.** Alert on 4698/4702 where SubjectUserName does not end in `$`,
  allowing `\OneDrive * Update Task-S-1-5-*`.
  Raise the severity when the task path is under `\Microsoft\Windows\` or the action runs a shell
  or LOLBin. Drop `\ProgramData\` from the action list, or allow the Defender platform path.
- **Not applied to the rules.** That change would be tuning after held-out results were seen. It
  would be reported as "after tuning" with a new run, never in place of the registered number.
- **Triage.** See `docs/playbook_windows_triage.md`, scheduled-task section.
