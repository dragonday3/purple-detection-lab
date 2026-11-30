# Results: registered held-out run

This is the single registered run under [PREREG.md](PREREG.md) section 8.
- **Run:** [`results/runs/20261130T131359Z-registered`](results/runs/20261130T131359Z-registered), started
  2026-11-30 13:13 UTC, finished 13:43 UTC, status `complete`.
- **Code:** git commit `ccd5c1a`, clean tree, 0 query errors.
- **Data:** our 50 rules and the frozen 794 SigmaHQ rules (release r2026-04-01) were run in one
  invocation, with the same scorer and the same two-pass sqlite pipeline.

Nothing here is "after tuning". No rule or harness change has been made since this run.

## Headline: held-out detection (held-out public dataset EVTX-to-MITRE-Attack, 160 files; parent technique)

| Rule set | Rules | Detected files | Rate | Macro avg (13 techniques) | Cross-technique alerts |
|---|---|---|---|---|---|
| **Ours** (50 original) | 50 | **57 / 160** | **35.6%** | 36.2% | 59 pairs on 49 files |
| SigmaHQ, all selected | 794 | 67 / 160 | 41.9% | 44.3% | 97 pairs on 67 files |
| SigmaHQ, level high/critical | 473 | 34 / 160 | 21.3% | 24.9% | 60 pairs on 51 files |

**Our rules detect fewer held-out files than the full SigmaHQ selection: 57 against 67, 35.6% against 41.9%.**

How to read this table:
- A file counts as detected when a rule tagged with the file's parent technique fires on it.
- **Cross-technique alerts** are rules firing on attack captures labelled with another technique.
  They are not false positives: the captures often contain several techniques.
- **Scoring fairness.** As PREREG section 5 specifies, a rule counts for a file when any of its
  ATT&CK tags has the file's parent technique.
  - Our rules carry exactly 1 parent technique each, under the PREREG section 4 tag rule.
  - SigmaHQ rules are not capped: 549 rules have 1 parent, 200 have 2, and 45 have 3 or more.
  - This favours SigmaHQ: a multi-tagged rule has more ways to count as a detection. No
    capped-tag variant is reported, because it is not in the protocol.
- **Rule counts.** We have 50 rules against 794. The high/critical row is PREREG's secondary cut
  and is shown for context, not as the comparison. Against it, ours detect 23 more files.
- **Overlap:**
  - 41 files are detected by both rule sets;
  - 16 only by ours:
    - ATexec and SMBexec fast task create/delete;
    - Mimikatz setNTLM password reset;
    - DnsAdmins member added;
    - SPN set on a computer account;
    - computer account created with privileges;
    - PsExec service install;
    - Defender default action set to allow;
    - Task Manager LSASS dump (4663);
    - a local brute force;
    - Kerbrute enumeration;
    - Kerberos spraying with a valid user;
    - AS-REP roasting;
    - ADMIN$ connection with a golden ticket;
    - new file share;
    - remote shell over SMB admin share;
  - 26 only by SigmaHQ.
  - Together the two sets detect 83 / 160 (51.9%).
- **Dev to held-out gap.** Ours drop from 52.3% on dev (written on that data) to 35.6% held-out,
  16.7 points. SigmaHQ drops from 58.6% to 41.9% on the same split, also 16.7 points. The dev
  number is in-sample and overstates generalisation; the held-out number is the claim.

### Per technique (held-out files detected)

| Technique | Files | Ours | SigmaHQ (794) |
|---|---|---|---|
| T1003 Credential dumping | 19 | 7 | 11 |
| T1021 Remote services | 16 | 4 | 7 |
| T1047 WMI | 4 | 1 | 2 |
| T1053 Scheduled task | 6 | 4 | 3 |
| T1059 Command/script interpreter | 4 | 1 | 3 |
| T1070 Indicator removal | 5 | 3 | 5 |
| T1098 Account manipulation | 30 | 10 | 9 |
| T1110 Brute force | 12 | 3 | 1 |
| T1136 Create account | 11 | 7 | 6 |
| T1543 Windows service | 17 | 7 | 8 |
| T1547 Autostart | 3 | 0 | 0 |
| T1558 Kerberos tickets | 5 | 2 | 1 |
| T1562 Impair defenses | 28 | 8 | 11 |
| **Total** | **160** | **57** | **67** |

## Every miss and why

[`results/heldout_per_file.csv`](results/heldout_per_file.csv) has all 160 files. For each file it
gives:
- the sub-technique;
- the event count;
- the result for both rule sets;
- each set's matching rules;
- any other of our rules that fired;
- for our 103 misses, a reason.

The reasons are assigned mechanically by [`scripts/miss_reasons.py`](scripts/miss_reasons.py),
after the run. The script checks that the rules it reads are the ones the run used, and its
reasons are tested in a fixed order.

These are not the category names PREREG section 5 lists. A script cannot tell "no rule for that
variant" from "rule logic did not match", so the third reason below covers both. This deviation
is recorded in [results/README.md](results/README.md#disclosures-and-deviations-since-prereg).

| Reason (checked in this order) | Files |
|---|---|
| Parse or normalisation problem (0 events) | 0 |
| Below the brute-force correlation threshold (fewer than 10 failures in 5 min) | 3 |
| A rule tagged with this technique reads one of the file's (channel, event ID) pairs but did not match. Either its logic missed this variant or it targets another variant. | 35 |
| One of our rules fired, but one tagged with another technique (counted as a cross-technique alert) | 2 |
| The file's events are read only by our rules for other techniques | 13 |
| None of our rules reads any (channel, event ID) in the file | 50 |

Main gaps by theme ([`results/heldout_miss_themes.csv`](results/heldout_miss_themes.csv); disjoint,
first match wins):

| Gap | Missed files |
|---|---|
| SQL Server audit events (Application 33205/18456): no MSSQL rules | 15 |
| Account-flag changes in 4738 (password not required, no Kerberos pre-auth, DES-only, reversible encryption…): no rule on UserAccountControl changes | 7 |
| Activity only in PowerShell module/script logs, with cmdlets not in our keyword lists | 7 |
| OpenSSH server logs and SSH set-up in PowerShell | 6 |
| Windows Firewall, Defender-operational, Setup and driver channels: not covered | 6 |
| Exchange and other non-privileged group changes: our group rule lists privileged groups only | 4 |
| Brute force below the 10-failures-in-5-minutes correlation threshold | 3 |
| Golden-ticket and host-ticket variants: our Kerberos rules look for RC4 TGS / no pre-auth | 3 |
| SAM object access via 4661: our SAM rule reads 4656/4663 | 2 |
| Other single-variant misses, listed per file in the CSV | 50 |
| **Total** | **103** |

After the run I read the events of 5 misses whose rule reads the event, plus one detected file as
a positive control. I found no harness or field-mapping fault:
- `sc failure ... command=` is not covered by our sc rule.
- `Set-MpPreference -EnableControlledFolderAccess Disabled` is not matched by `-Disable`.
- An MSF PowerShell payload uses `-c`, not an encoded command.
- The WMIexec Sysmon sample's only event has a cmd.exe parent.
- The new-service samples use non-suspicious paths.
- Control: the converted rule, run directly on the detected "sc config binPath" sample, matches
  as recorded.

## Benign: synthetic CI-runner baseline (server, scripted admin workload, ~10 min)

The baseline window is 10.7 minutes (116,997 events). These matches are the only numbers called
false positives here.

| Rule set | Rules with ≥ 1 match | Share of rules that fire | Matched events |
|---|---|---|---|
| Ours (50) | 12 | **24%** | 121 |
| SigmaHQ (794) | 40 | 5.0% | 841 |
| SigmaHQ high/critical (473) | 9 | 1.9% | 88 |

A larger share of our rules fires on this benign activity: 24% against SigmaHQ's 5%. SigmaHQ's
event total is higher only because it has 16× more rules. This does not show our rules are
quieter.

Where our 12 rules' matches come from:
- **Background noise.** 6 of the 8 `scheduled_task_suspicious_action` events are Windows'
  own Defender maintenance tasks. Those are 4702 updates whose action runs `MpCmdRun.exe` under
  `C:\ProgramData\`, which the rule's `\ProgramData\` keyword matches.
- **Deliberate workload actions.** Every other match comes from an attack-like admin action the
  workload performs on purpose (PREREG section 6).

| Our rule | Source | Events |
|---|---|---|
| `winrm_remote_shell_child` | workload: Invoke-Command against localhost | 44 |
| `powershell_encoded_command` | workload: benign `-EncodedCommand`, every loop pass | 44 |
| `scheduled_task_suspicious_action` | **6 Windows Defender task updates (background)**, 2 workload task creations | 8 |
| `net_user_add_commandline` | workload: `net user … /add` and `net localgroup … /add` (net.exe + net1.exe, Sysmon 1 + 4688) | 8 |
| `local_account_created_registry` | workload: SAM registry keys for the two new users | 4 |
| `user_account_created` | workload: 4720 for the two new users | 2 |
| `wmiprvse_spawns_shell` | workload: WMI process create | 2 |
| `schtasks_create_commandline` | workload: the SYSTEM task | 2 |
| `account_security_change` | workload: 4724 logged when the two users were created with a password (no separate reset) | 2 |
| `sc_create_or_config_binpath` | workload: sc create | 2 |
| `defender_tampering_scriptblock` | workload: Defender exclusion add/remove | 2 |
| `autorun_registry_modified` | workload: Run-key add | 1 |

Our admin-share rule excludes loopback; the workload's `net use \\localhost\C$` checks did not
fire it. SigmaHQ's largest benign sources:
- `file_delete_win_delete_event_log_files`, 192 events. These come mostly from its Security-audit
  pass; the source process has not been traced.
- `net use` of admin shares, 88 events.
- WinRM remote sessions, 88 events.

This baseline is small, scripted and server-only, so these are not production FP rates.

## Dev (same commit, same invocation)

| Rule set | Detected (file, label) pairs | Rate | Macro | Cross-technique alerts |
|---|---|---|---|---|
| Ours | 91 / 174 | 52.3% | 56.4% | 120 pairs on 71 files |
| SigmaHQ (794) | 102 / 174 | 58.6% | 60.4% | 441 pairs on 119 files |
| SigmaHQ high/critical | 71 / 174 | 40.8% | 37.3% | 214 pairs on 112 files |

Our rules were written on this data. SigmaHQ's were not written for it in this repo. SigmaHQ's own
tests may use EVTX-ATTACK-SAMPLES, one of the dev sources, which would make its dev number partly
in-sample too. That has not been checked.

## Conversion

Details are in [queries/README.md](queries/README.md).
- Splunk SPL 50/50 and Elastic ES|QL 50/50: converted.
- Lucene 47/50: syntax-validated (luqum).
- Sentinel KQL 32/50: syntax-validated with Kusto.Language in CI (syntax only).
- QRadar AQL 19/50: converted, best effort.
- SigmaHQ conversion for the evaluation (sqlite):
  - 2 of 794 rules did not convert in either pass and never fired: `09570ae5…`
    win_exchange_proxyshell_remove_mailbox_export and `06d71506…` win_alert_mimikatz_keywords.
    Both use keyword-only detections the sqlite backend does not support.
  - 5 more converted in the Sysmon pass only; their windows-audit pass failed on unmapped registry fields.
  - Both counts are listed in run.json.
- No query has been run in a SIEM.

## Disclosures and limitations

- **Held-out file names were visible** while techniques were chosen and while rules were written.
  - Many of those names include event IDs.
  - Held-out contents were not opened by a person before this run; they were only parsed by script
    to hash event keys for the leakage check.
  - See [results/README.md](results/README.md#disclosures-and-deviations-since-prereg).
- **AI-assisted drafting.** Rules were drafted with an AI coding assistant, which has likely seen
  SigmaHQ rules in training. "Original" means not copied or derived from a specific SigmaHQ rule.
  The author has also read public SigmaHQ rules.
- **Rule count.** There are 50 rules, against the PREREG estimate of 13–25.
- **Order of work.** The evaluator was built in Phase 3, ahead of plan, so rules could be developed
  on dev data.
- **SigmaHQ comparison caveat.** SigmaHQ rules may have been written or tested against these same
  public samples; that cannot be controlled here.
- **Query time budget.** 300 s per query, added before the run as a safeguard. No query hit it
  (0 errors).
- **Scoring granularity.** Scoring is per file and per parent technique. One matching event
  detects a whole file, and a file can contain more than one technique.
- **Held-out scope.** Held-out data is one public dataset (EVTX-to-MITRE-Attack, a different author from
  the dev sets). The benign baseline is
  10.7 minutes of scripted activity on one server.
- **Labels.** Held-out labels are the dataset author's folder names. EVTX-ATTACK-SAMPLES dev labels
  were assigned by the author of this repo from file names.
- **Offline only.** Evaluation is offline over log files; there is no SIEM deployment.
- **Lab chain pending.** The Linux/container lab chain (PREREG section 9) is still pending.
