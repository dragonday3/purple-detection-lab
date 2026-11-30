# Hunt H1: Who opens LSASS, and with what access?

| | |
|---|---|
| ATT&CK | T1003.001 OS Credential Dumping: LSASS Memory |
| Data | dev set: OTRF Security-Datasets + EVTX-ATTACK-SAMPLES; Sysmon 10 (ProcessAccess) where the target is lsass.exe; 4,006 events in 97 of the 392 dev files scanned |
| Method | stacking (long-tail analysis): count events and files per (source process, GrantedAccess), sort rarest first |
| Evidence | [`evidence/h1_lsass_access_stacking.csv`](evidence/h1_lsass_access_stacking.csv) (50 rows), made by `py -3.10 scripts/hunt.py h1_lsass_access_stacking` |

## Hypothesis

Credential dumpers have to open LSASS with read access, and they are rare. Legitimate system
components also open LSASS, but they do it everywhere and all the time. If we count
(process, access mask) pairs across hosts, the dumpers should sit in the long tail, including any
our rule `lsass_memory_access_sysmon` does not catch.

## Query

Run offline over the JSONL by `scripts/hunt.py` (SQLite):

```sql
SELECT <file name of SourceImage> AS source_process, GrantedAccess, count(*) AS events, count(DISTINCT _file) AS files
FROM logs  -- Sysmon EventID 10, TargetImage ends with \lsass.exe
GROUP BY 1, 2 ORDER BY files ASC, events ASC
```

The same hunt in a SIEM, written by hand and **not run in a SIEM**:

```spl
index=wineventlog source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe"
| eval src=lower(mvindex(split(SourceImage,"\\"),-1))
| stats count AS events dc(host) AS hosts BY src GrantedAccess
| sort hosts events
```

```kql
// assumes a Sysmon parser function (e.g. the community "Sysmon" function in Sentinel)
Sysmon
| where EventID == 10 and TargetImage endswith @"\lsass.exe"
| summarize events = count(), hosts = dcount(Computer) by src = tolower(tostring(split(SourceImage, @"\")[-1])), GrantedAccess
| order by hosts asc, events asc
```

## Evidence (excerpt)

| source_process | GrantedAccess | events | files | reading |
|---|---|---|---|---|
| mimikatz.exe | 0x1010 | 1 | 1 | credential dumper |
| ppldump.exe | 0x1fffff / 0x1000 | 1 / 2 | 1 | PPL bypass + dump |
| procdump.exe, procdump64.exe | 0x1fffff | 2 / 2 | 2 / 1 | Sysinternals dump |
| outflank-dumpert.exe | 0x1fffff | 4 | 2 | direct-syscall dumper |
| malseclogon.exe | 0x1410 | 1 | 1 | seclogon-based dump |
| rundll32.exe | 0x1fffff / 0x1410 | 5 / 1 | 2 / 1 | comsvcs.dll MiniDump pattern |
| rundll32.exe | 0x1400 | 8 | 1 | query only (no VM_READ): cannot dump |
| python.exe | 0x101ffb / 0x1410 | 1 / 1 | 1 | Python dumper (e.g. pypykatz/lsassy) |
| taskmgr.exe | 0x1fffff | 3 | 2 | "Create dump file" in Task Manager |
| svchost.exe | 0x1000 | 963 | 74 | normal: query-limited information |
| vboxservice.exe | 0x1400 | 1,197 | 20 | normal: VirtualBox guest service |
| collectguestlogs.exe | 0x1000 | 102 | 4 | normal: Azure guest agent |
| collectguestlogs.exe | 0x1410 | 6 | 4 | normal Azure agent, **but it reads memory: our rule matches it** |
| waappagent.exe, antimalwareconfig.exe | 0x1000 / 0x1400 | 2 / 23 each | 1 | normal agents, rare in this data |

## Findings

1. **The long tail is where the tools are, but not only the tools.** Every known dumper appears
   in only 1–2 files. Most normal accessors appear across 4–74 files (svchost, VirtualBox, the
   Azure CollectGuestLogs agent). Some benign agents are rare too: waappagent.exe and
   antimalwareconfig.exe appear in 1 file each. Stacking narrows the field without signatures,
   and an analyst still has to triage the tail.
2. **Two memory-reading masks our rule does not list.**
   - `0x101ffb` (python.exe) and `0x1038` (powershell.exe) both include PROCESS_VM_READ (0x10),
     but neither is in the rule's GrantedAccess list.
   - `0x1400` and `0x1000` do not include VM_READ. They cannot read memory, and leaving them out
     is correct.

   A list of exact masks is brittle. Checking the VM_READ bit is sturdier, but needs a bitwise
   test the Sigma backends would have to express.
3. **The filter list mostly holds.**
   - svchost.exe is the high-volume accessor. wininit.exe, csrss.exe and services.exe are routine
     but low-volume (3 events or fewer each).
   - Filtering them by full System32 path keeps powershell.exe and rundll32.exe in scope, the
     dumping hosts the first draft of our rule had excluded (see results/README.md).
   - One benign source is not filtered: the Azure guest agent
     (`C:\WindowsAzure\GuestAgent_*\CollectGuestLogs.exe`) opens LSASS with 0x1410, which our rule
     matches. On Azure VMs it would need an allow-list entry (not applied).

## Conclusion and follow-up

The hypothesis holds on dev data: rarity separates dumpers from system components. Two follow-ups:
- **Detection idea, not applied.** Alert on any LSASS access with VM_READ set by a process seen on
  at most 1–2 hosts in 30 days. Any rule change made now counts as "after tuning"
  (PREREG section 8) and needs a new labelled run.
- **SOC use.** Run this stack weekly per environment. New (process, mask) pairs on few hosts go
  to triage (see `docs/playbook_windows_triage.md`, LSASS section).
