# Pre-registration: evaluation protocol

Written 2026-11-29, committed and pushed before any file under `rules/` exists. The GitHub push
date of this file is the evidence of the order. Any later change to this protocol is a new commit
that says what changed and why; the original text stays in git history and is not rewritten.

## 1. Question

How many held-out attack log files from an unseen lab do Sigma rules written only on dev data
detect, for 13 Windows ATT&CK techniques? How noisy are those rules on benign activity? And how
do they compare with stock SigmaHQ rules for the same techniques on the same files?

## 2. Data and split

| Role | Source (pinned commit in `data/manifest.yml`) | Labels |
|---|---|---|
| dev | OTRF/Security-Datasets (Windows host zips) | technique from the source's metadata YAML |
| dev | sbousseaden/EVTX-ATTACK-SAMPLES | tactic folders only; techniques assigned by the author of this repo from file names (regex in `scripts/data_report.py`, basis `author_from_filename`) |
| held-out | mdecrevoisier/EVTX-to-MITRE-Attack | technique from the source author's folder names |
| benign | synthetic CI-runner baseline (section 6) | all events benign by construction |
| held-out (Phase 5) | own pentest lab chain | timeline steps (section 9) |

The split is by source: held-out comes from a different author and lab than both dev sources.
Labels are frozen in `data/labels.csv` as committed with this file.

Leakage check (`data/leakage_report.md`), run before this file was written:
- every held-out file was compared with every dev file by sha256 and file name;
- held-out EVTX files were also compared with dev EVTX files at event level on (Computer,
  SystemTime, EventRecordID, EventID);
- the rule was fixed before running: a held-out file sharing at least one event with dev is dropped.

Result: 1 held-out file dropped, `TA0004-Privilege Escalation/T1134.005-.../ID 4765 - SID history
added.evtx`, which is byte-identical to a dev sample. It is outside the 13 techniques anyway.

## 3. Techniques

ATT&CK technique IDs are the pre-v19 numbering (ATT&CK v18 and earlier), which all three datasets
and the SigmaHQ baseline release use. ATT&CK v19 renumbered some of these (for example, Impair
Defenses), so the Navigator layer is drawn on the v18 matrix.

Selection criteria:
- (a) dev data and held-out data are both present (`data/availability.md`);
- (b) SOC relevance for Windows event-log detection: credential access, lateral movement,
  execution, persistence, account manipulation, defence impairment.

The availability matrix, with its held-out file counts, was visible when the list was chosen
(see section 10).

| Technique | Name | Dev label rows (otrf / samples) | Held-out files (scored) | Held-out sub-techniques (from folder names) |
|---|---|---|---|---|
| T1003 | OS Credential Dumping | 18 / 16 | 19 | parent only |
| T1021 | Remote Services | 15 / 27 | 16 | .001 ×3, .002 ×7, .003 ×2, .004 ×3, .006 ×1 |
| T1047 | Windows Management Instrumentation | 6 / 7 | 4 | — |
| T1053 | Scheduled Task/Job | 4 / 9 | 6 | .005 ×6 |
| T1059 | Command and Scripting Interpreter | 4 / 15 | 4 | .001 ×3, .003 ×1 |
| T1070 | Indicator Removal | 0 / 2 | 5 | .001 ×4, .006 ×1 |
| T1098 | Account Manipulation | 0 / 6 | 30 | parent only |
| T1110 | Brute Force | 1 / 2 | 12 | parent only |
| T1136 | Create Account | 0 / 3 | 11 | parent only |
| T1543 | Create or Modify System Process | 1 / 4 | 17 | .003 ×17 |
| T1547 | Boot or Logon Autostart Execution | 2 / 7 | 3 | parent only |
| T1558 | Steal or Forge Kerberos Tickets | 1 / 1 | 5 | parent only |
| T1562 | Impair Defenses | 18 / 5 | 28 | .001 ×9, .002 ×13, .004 ×6 |
| **Total** | | | **160** | |

**Every** held-out file labelled with one of these 13 parent techniques is scored (160 files).
None is excluded after the run.

Techniques with both dev and held-out data that are not selected, and why:
- **T1069, T1087, T1135 (discovery):** single events such as 4798/4799 are high-volume and
  low-value as SOC alerts.
- **T1112 Modify Registry:** generic, and overlaps T1547/T1562.
- **T1569 System Services:** its dev labels are the same PsExec/7045 files already labelled
  T1021/T1543, so it adds no independent dev data.
- **T1550 Use Alternate Authentication Material:** one held-out file.
- **T1197, T1222, T1505, T1546, T1574:** one OTRF dev file each (T1197 also has 4 samples files).
  Left out to keep the scope at 13.

Held-out files outside scoring:
- the 1 leakage drop above;
- 14 files with no technique folder (Antivirus/ and EVTX_full_APT_attack_steps/ multi-technique
  captures, plus one file at tactic level). They are not run:
  - `Antivirus/ID1116-1117-Defender threat detected.evtx`
  - `Antivirus/ID1151-Defender health status.evtx`
  - `EVTX_full_APT_attack_steps/ID11,13,17,18-PSexec as system execution.evtx`
  - `EVTX_full_APT_attack_steps/ID4624,4688,5140,5145-Eternal Romance - MS17_010_psexec (GLOBAL).evtx`
  - `EVTX_full_APT_attack_steps/ID4674,5142-Mimikatz print spool privileges requested.evtx`
  - `EVTX_full_APT_attack_steps/ID4674,6416 New external device connected (PrintNightmare).evtx`
  - `EVTX_full_APT_attack_steps/ID4688,4698,4699,5145,4624-ATexec remote trask creation (GLOBAL).evtx`
  - `EVTX_full_APT_attack_steps/ID4688,5140,5145-WMIexec execution via SMB (GLOBAL).evtx`
  - `EVTX_full_APT_attack_steps/ID4720,4698-Fortinet APT group abuse on Windows.evtx`
  - `EVTX_full_APT_attack_steps/ID4742,4935,4662,4661,5137-DCshadow attack (GLOBAL) failed.evtx`
  - `EVTX_full_APT_attack_steps/ID47x,4661-4662,5136,4688,4697-SAM the admin (CVE-2021-42287).evtx`
  - `EVTX_full_APT_attack_steps/ID5140-5145,4688,4697-Encrypted payload deployed with service over SMB (GLOBAL).evtx`
  - `EVTX_full_APT_attack_steps/ID5145-4624-DonPAPI full extraction.evtx`
  - `TA0008-Lateral Movement/WSUS Remote Code Execution (CVE-2025-59287 filtered.evtx`

The other 118 labelled held-out files (other techniques) are run only to count cross-technique
alerts (section 5).

## 4. Rules and the evaluation pipeline

- Rules are written in Sigma using dev data, public documentation and general knowledge only. Held-out file contents are not opened before the registered run.
- At least one rule per technique.
- Every rule carries:
  - an ATT&CK tag, description, falsepositives, level and logsource;
  - `provenance: original | adapted`.
- **Tag rule.** A rule's ATT&CK technique tags name only the technique(s) its detection logic
  targets, with at most two parent techniques per rule. Tags are frozen with the rule commit used
  for the registered run. The results report tags per rule for our rules and for SigmaHQ.
- An **adapted** rule is derived from a specific SigmaHQ rule. It keeps:
  - the original author;
  - a `related:` entry with the SigmaHQ rule id (type `derived`);
  - the Detection Rule License 1.1.

  `NOTICE` lists every adapted rule, and the README gives exact counts ("N original, M adapted").
- **Evaluation backend:** pySigma 1.5.1 with the `sqlite` backend 2.0.0, over the JSONL produced
  by `scripts/normalize.py`, using pySigma-backend-sqlite's matching semantics.
- Each rule is converted in two passes. A rule fires on a file if either pass's query returns at
  least one event:
  - (A) pipelines `sysmon` + `windows-logsources`: generic categories map to Sysmon events;
  - (B) pipelines `windows-audit` + `windows-logsources`: generic categories map to Security
    audit events, e.g. process_creation → 4688.

  They run as two passes because the two pipelines cannot be combined (the result is
  contradictory, `EventID=4688 AND EventID=1`).
- A pass that fails to convert is recorded. A rule that fails in both passes counts as "not
  converted" and is listed; it never fires.
- The same pipeline is applied, unchanged, to the SigmaHQ baseline.
- Checked before writing this: converting one rule with `sysmon` and
  `windows-audit` together gives `EventID=4688 AND (EventID=1 AND ...)`.

## 5. Metrics

All metrics are at **parent-technique level**. A rule matches a file's label when one of the
rule's ATT&CK tags has the same parent technique as the label.

- **Held-out detection rate (headline).**
  - A scored file is *detected* when at least one rule matching its label fires on it.
  - Rate = detected files / 160.
  - Reported overall (micro), per technique, and as a macro average over the 13 techniques,
    because T1098 and T1562 hold 58 of the 160 files.
- **Per-file table:** every one of the 160 files, with:
  - its sub-technique from the folder name;
  - detected yes/no;
  - the rules that fired;
  - for each miss, a reason assigned after the run. Categories:
    - no rule for that variant;
    - the event type needed is not in the file;
    - rule logic did not match the variant;
    - field/pipeline mapping;
    - parse or normalisation problem.
- **Cross-technique alerts.**
  - A (rule, file) pair where the rule fires on a held-out file whose label does not match any
    of the rule's tags, counted over all 278 labelled, non-dropped held-out files.
  - Reported as "cross-technique alerts (N pairs, M files)". They are **never called false
    positives** and no FP rate is computed from them: attack captures often contain several
    techniques.
- **Benign false positives:** every event a rule matches in the benign CI-runner baseline
  (section 6), inside the fixed window defined there. Reported as:
  - distinct matched events per rule (the union of pass A and pass B, so one event counts once);
  - the number of rules with at least one match;
  - the window's duration.

  These are the only numbers called false positives for Windows.
- **Dev metrics:** the same detection rate and cross-technique counts on dev, counted per
  (file, label) pair because some dev files carry more than one label. Reported as dev numbers,
  never as generalisation.
- **Conversion:** per backend, the number of rules that convert.
  - Splunk SPL, QRadar AQL and ES|QL are "converted".
  - KQL and Lucene are "syntax-validated" only once a parser runs in CI.
  - No query is described as deployed or run in a SIEM unless that happens (Phase 7).

No pass/fail threshold is set; all numbers are reported whatever they are.

## 6. Benign Windows baseline (synthetic CI-runner)

No public benign Windows event-log set was found (`docs/tooling.md`). A baseline is therefore
generated on a GitHub Actions `windows-2022` runner by `.github/workflows/benign-baseline.yml`. The
following are committed with this file, before any rule:
- `baseline/windows/setup-logging.ps1`, which sets up:
  - Sysmon with `baseline/windows/sysmon-config.xml`;
  - the audit policy;
  - process command-line logging;
  - Windows PowerShell 5.1 script-block and module logging (the workload runs under 5.1, so its
    own commands are logged);
  - log sizes;
- `baseline/windows/workload.ps1`.

The workload is about 10 minutes of scripted admin activity and deliberately includes
attack-like admin actions.

Once, at the start:
- WinRM enable;
- local user create, add to and remove from a group, delete;
- scheduled task create/run/delete;
- service create/delete;
- Run-key add/remove;
- a Defender exclusion add/remove;
- WMI process create.

Repeated in a loop, roughly every 1–2 minutes, until 10 minutes have passed:
- inventory commands (whoami, net, systeminfo, tasklist, Get-Process and others);
- wmic and CIM queries;
- a benign PowerShell `-EncodedCommand`;
- event-log queries;
- localhost "lateral" checks: admin shares, WinRM, remote SCM and schtasks against localhost;
- Defender status and an lsass process lookup.

`workload.log` records each step's UTC time and any error, so actions that failed on the runner
are visible.

Label: **"synthetic CI-runner baseline (server, scripted admin workload, ~10 min)"**. It is
small, scripted, server-only and has no real user. It measures noise from common admin actions,
not production FP rates.

Logging limits, fixed here. Rules on event types that are not logged get no benign coverage, and
the results say so.
- Sysmon logs every type in `sysmon-config.xml`. Not logged:
  - ImageLoad (7), for volume;
  - FileDelete (23), because it archives files (FileDeleteDetected, 26, is logged instead);
  - ClipboardChange (24);
  - FileBlockExecutable (27) and FileBlockShredding (28), because they block actions;
  - FileExecutableDetected (29).
- Every audit subcategory is enabled except Filtering Platform Packet Drop and Filtering Platform
  Connection (events 5152–5159), off for volume.

Fixed window: only events with a timestamp from `logging_enabled_utc` to `exported_utc` (both
recorded in the run's `env.txt`) are evaluated. That excludes:
- older history in the image's logs;
- the logging setup itself, including the Sysmon service install.

Background runner activity inside the window counts as benign. The window's length is the
reported duration.

Public IP rule, fixed here. The runner talks to GitHub and Azure endpoints, so the logs will
contain public IPs. The committed artifact is not the raw EVTX:
- It is the normalised JSONL, gzipped, produced by a committed redaction script.
- Redaction applies to every string field, by substring match. That covers IPs inside command
  lines, URLs and DnsQuery results, including IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
- `data/manifest.yml` records per-channel event counts for both the raw EVTX and the JSONL. This
  shows that redaction rewrote values and dropped no events.
- The script maps each distinct public IPv4 address, consistently, to an address in the
  documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (762 addresses), and each
  public IPv6 address to 2001:db8::/32. If there are more than 762 distinct public IPv4 addresses,
  the script stops and the deviation is disclosed.
- Private, loopback, link-local and multicast addresses are kept, so "public vs private" logic in
  rules behaves the same.
- Hostnames are not redacted. They are cloud-provider and runner names, not personal data.
- Only rules that key on a specific public IP behave differently, and none of ours will.

Procedure:
1. Run the workflow once, after this file is pushed.
2. Normalise and redact.
3. Commit the redacted JSONL with the raw EVTX sha256 values (from the run's `sha256.txt`) and the
   JSONL's sha256 in `data/manifest.yml`, before any rule is written. The raw EVTX stays only in
   the workflow artifact, which expires after 7 days.
4. Evaluate on that fixed file.

If the workflow is unreliable, the baseline is dropped and listed as a limitation, and Windows
gets no benign FP number.

## 7. SigmaHQ baseline

Stock SigmaHQ rules are evaluated on the same held-out files with the same pipeline (section 4)
and the same metrics, then reported side by side with our rules.

- **Pinned:** SigmaHQ/sigma release `r2026-04-01`, commit `0e3b749e0d85cd943706ed610a1447f0d54e8388`.
  This is the last release before SigmaHQ re-tagged its rules to ATT&CK v19 (PR #5966,
  2026-04-28). A later commit would carry technique IDs that no longer match the dataset labels.
- **Mechanical selection** (`scripts/sigmahq_baseline.py`). A rule is selected when all of these
  hold:
  - it is a file under `rules/windows/`, so rules-emerging-threats, rules-threat-hunting,
    rules-compliance, rules-dfir, rules-placeholder and deprecated are out. This is narrower
    than "all SigmaHQ rules for the 13 techniques", and deliberately so: it leaves out 129 rules
    that would otherwise match (88 emerging-threats, which are campaign-specific; 36
    threat-hunting, which are hunting queries, not alerts; 3 placeholder; 2 deprecated);
  - `logsource.product: windows`;
  - `status` is test or stable;
  - at least one `attack.tNNNN[.NNN]` tag has its parent among the 13 techniques.
- **Result: 794 rules**, frozen in `baseline/sigmahq_selection.csv` with each file's git blob
  hash. All 794 were checked once against the commit's git tree (GitHub tree API).
- The evaluator checks each downloaded rule's git blob against the CSV and aborts on any mismatch.
- **Secondary cut, also fixed now:** the subset with level high or critical.
- SigmaHQ rules are not edited. Conversion failures are counted and listed.
- **When it runs:** its held-out run happens only in the same invocation as our registered run,
  so its held-out results are not seen before then and cannot inform our rules. It is also run on
  the benign baseline, for a benign FP number, and on dev, always with the same pipeline as our
  rules. Every later re-run ("after tuning" or "after harness fix") re-runs SigmaHQ with the same
  pipeline.
- The rule counts differ a lot (about 13–25 ours vs 794), so the comparison table shows rule
  counts and cross-technique alerts next to detection rates.

## 8. Runs, tuning and the run log

- Every evaluation writes `results/runs/<UTC timestamp>-<label>/`, containing:
  - the git commit;
  - per-rule file hashes;
  - package versions;
  - per-file results;
  - a summary.

  Run directories are append-only: never edited or deleted, including failed, invalid or early
  runs. `results/README.md` indexes every run.
- **The registered held-out run** is the first held-out run of the rules as committed at that
  time. Its numbers are the headline.
- The registered run stays the headline whatever happens later. Later re-runs are reported next
  to it, never instead of it:
  - **"after tuning":** any change, after held-out results have been seen, to our rules, to the
    pipelines, to field mappings, or to `normalize.py` handling that affects which events match.
  - **"after harness fix":** a fix to code that only scores or counts (for example, a bug in
    tallying pairs), re-run for our rules and the SigmaHQ baseline together. The diff is linked
    and the change is disclosed.

  If it is unclear which label applies, "after tuning" is used.
- Held-out JSONL is produced only for the registered run (`normalize.py --heldout`). Held-out
  file contents are opened by a person only after that run, to assign miss reasons.

## 9. Lab chain (Phase 5, Linux/container logs)

- **Logs:** from the author's own pentest lab (Tomcat, Redis, MariaDB, Juice Shop), captured
  separately.
- **Label: "attack known, logs unseen".** The author ran the attack and knows the steps, but has
  not read the logs.
- Rules are written from this protocol and public knowledge before the log contents are read.
- **Steps scored:** every step in the lab's `timeline.md` that targets one of the four logged
  services. The scored step list is committed before any lab rule is committed.
- **TP:** a step is detected when a rule fires within ±2 minutes of it, on the service that step
  targeted. Detection rate = detected steps / scored steps.
- Matches inside the attack capture but outside every ±2-minute window are reported as
  "unattributed alerts". They are not FP.
- **FP:** any match in the lab's benign capture.
- The chain is a single run, so it is held-out only, with no lab dev split.
- The lab credential is redacted as `<REDACTED_LAB_CRED>` in every committed log or parser
  output, and no rule keys on it.

## 10. Disclosures

- **SigmaHQ familiarity.** The author has read public SigmaHQ rules. Rules here are drafted with
  an AI coding assistant, which has very likely seen SigmaHQ in training. "Original" means not
  copied or derived from a specific SigmaHQ rule; it does not mean independent of SigmaHQ.
- **Held-out visibility.**
  - Held-out file names and folder names were seen when choosing techniques and data sources.
    These name techniques and often the event IDs (e.g. "ID 4765 - SID history added").
  - The held-out file counts in `data/availability.md` were visible when the 13 techniques were
    chosen.
  - Held-out contents have not been opened by a person. The leakage check parsed them by script
    only to hash four System-header fields; it printed nothing beyond counts and the one dropped
    file. This goes beyond the original plan of names and hashes only.
- **Held-out author's own rules.** The held-out dataset's author also publishes Sigma rules.
  Those are not consulted. SigmaHQ rules may have been written or tested against these public
  samples, which is a limitation of the baseline comparison that cannot be controlled here.
- **Dev labels.** EVTX-ATTACK-SAMPLES technique labels are assigned by this repo's author from
  file names (dev only).
- **Label quality.** Held-out labels are the source author's folders. Files can contain activity
  from more than one technique.
- **Scope.** Offline evaluation over log files. No SIEM deployment is claimed.
