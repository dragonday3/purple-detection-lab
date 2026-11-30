# purple-detection-lab

Detection-as-code: Sigma rules mapped to MITRE ATT&CK, converted with pySigma to
Splunk SPL, Microsoft Sentinel KQL, Elastic and QRadar AQL, and evaluated offline
against labelled attack logs (public EVTX datasets plus logs from a self-built
pentest lab).

**Status: registered held-out run done; see [RESULTS.md](RESULTS.md).**

| Held-out public dataset (EVTX-to-MITRE-Attack, 160 files) | Detected | Rate |
|---|---|---|
| Our 50 rules | 57 | 35.6% |
| Stock SigmaHQ, 794 rules | 67 | 41.9% |
| Both combined | 83 | 51.9% |

- Our rules detect fewer files than the full SigmaHQ selection.
- On a 10.7-minute synthetic admin-workload baseline, 12 of our 50 rules fire (24%), against 40 of
  794 SigmaHQ rules (5%).
- The Linux/container lab chain (PREREG section 9) is still pending.

The evaluation protocol is in [PREREG.md](PREREG.md): 13 techniques, 160 scored held-out
files, true/false-positive definitions, the dev vs held-out split, a synthetic benign baseline
and a stock SigmaHQ comparison. It was pushed before any rule was written, and the GitHub push
dates show that order.

## Rules

`rules/windows/`: 50 Sigma rules, **50 original, 0 adapted**, covering all 13 pre-registered techniques.

- Every rule carries an ATT&CK tag, a description that names its data source, false-positive
  notes, a level and `provenance`.
- Three of the rules are brute-force correlations (event counts in a time window).
- `scripts/check_metadata.py` enforces the metadata. It also enforces the tag rule from PREREG
  section 4: at most two parent techniques per rule.

| Technique | Rules | Data sources used |
|---|---|---|
| T1003 Credential dumping | 6 | Sysmon 10, Security 4656/4663/4662, process creation, PowerShell 4104 |
| T1021 Remote services | 5 | Security 5140/5145/4624, process creation |
| T1047 WMI | 2 | process creation |
| T1053 Scheduled task | 2 | Security 4698/4702, process creation |
| T1059 PowerShell | 2 | process creation, PowerShell 4104 |
| T1070 Log clearing | 3 | Security 1102, System 104, process creation |
| T1098 Account manipulation | 5 | Security 4728/4732/4756/5136/4662/4794/4724, Sysmon 13 |
| T1110 Brute force | 3 | Security 4625/4771/4776 (correlations) |
| T1136 Create account | 4 | Security 4720/4741, Sysmon 12, process creation |
| T1543 Windows service | 4 | System 7045, Security 4697, Sysmon 13, process creation |
| T1547 Autostart | 4 | Sysmon 11/13, Security 4657, process creation |
| T1558 Kerberos tickets | 3 | Security 4769/4768, process creation |
| T1562 Impair defenses | 7 | process creation, Sysmon 12/13, Security 4657/4719/1100, PowerShell 4103/4104 |

**Dev results (development data only, not a generalisation claim)**
- Latest run: see [results/README.md](results/README.md).
- 91 of 174 dev (file, label) pairs detected, 52%; macro average 56%.
- 120 cross-technique alerts on 71 files. The largest share, 38 pairs, comes from
  `security_log_cleared`: most EVTX-ATTACK-SAMPLES captures start with a Security-log clear.
- 12 rules never fire on dev because dev has no matching activity for them. These 12 were written
  from documentation and general knowledge, not tested on dev data:

  | Technique | Rules |
  |---|---|
  | T1003 | `sam_registry_handle_security` |
  | T1021 | `dcom_mmc_child_process` |
  | T1070 | `log_clear_commandline` |
  | T1098 | `ad_sensitive_attribute_modified` |
  | T1110 | the three brute-force correlations. The one dev spray file has 2 failures, under the threshold of 10. |
  | T1543 | `service_imagepath_modified_registry` |
  | T1547 | `autorun_registry_commandline`, `autorun_registry_modified_security` |
  | T1558 | `asrep_roasting_no_preauth` |
  | T1562 | `defender_tampering_commandline` |
- Held-out and benign numbers come from the single registered run (PREREG section 8); see
  [RESULTS.md](RESULTS.md).
- Deviations from PREREG and disclosures made after it are listed in
  [results/README.md](results/README.md#disclosures-and-deviations-since-prereg).

## Conversion

See [queries/README.md](queries/README.md) for the full table and every failure.

| Target | Converted | Notes |
|---|---|---|
| Splunk SPL | 50/50 | converted |
| Elastic ES\|QL | 50/50 | converted |
| Elastic Lucene | 47/50 | syntax-validated: all 47 parse with luqum in CI. Correlations can't be expressed. |
| Sentinel KQL | 32/50 | syntax-validated: all 32 parse with Microsoft Kusto.Language in CI ([run 46300867625](https://github.com/dragonday3/purple-detection-lab/actions/runs/46300867625)). This is a syntax check only: tables and columns aren't checked. Security-log rules use SecurityEvent, others use ASIM tables. No correlations. Queries a pipeline broke (a literal `*` in a string match) count as failures. |
| QRadar AQL | 19/50 | converted, best effort. Backend 0.3.2 lacks many Windows field mappings. |

CI (`.github/workflows/ci.yml`) runs metadata checks, `sigma check`, all conversions and both
parsers. It also fails if the committed `queries/` no longer match the rules.

## Evaluation

`scripts/evaluate.py` streams each normalised log file into a temporary SQLite database. It then
runs every rule, converted by the pySigma sqlite backend in the two pre-registered passes
(Sysmon mapping and Security-audit mapping). Every run is written to `results/runs/`, which is
append-only. See [docs/tooling.md](docs/tooling.md).

## Coverage, hunts and playbook

- **ATT&CK Navigator layers** ([layers/](layers/README.md)). Rule coverage, and the held-out
  detection rate per technique, on the ATT&CK v18 matrix. Includes Navigator screenshots.

  ![Rule coverage](layers/img/coverage.png)

- **Threat hunts** ([hunts/](hunts)). Each report runs hypothesis → query → evidence →
  conclusion. The evidence comes from `scripts/hunt.py`; SPL/KQL versions are included but were
  not run in a SIEM.
  - [H1 LSASS access stacking](hunts/h1_lsass_access_stacking.md): rare (process, access mask)
    pairs pick out the credential dumpers, and show two VM_READ masks our rule does not list.
  - [H2 benign admin process tree](hunts/h2_benign_admin_process_tree.md): what normal admin
    activity looks like on a server, and where our benign alerts came from.
  - [H3 scheduled task changes](hunts/h3_scheduled_task_changes.md): *who* changed a task
    separates Windows' own maintenance from attacks better than the action path does.
- **SOC triage playbook** ([docs/playbook_windows_triage.md](docs/playbook_windows_triage.md)).
  - A common L1/L2 workflow, with a response time per severity.
  - One section per alert family covering all 50 rules: triage questions, known benign causes
    seen in this project's data, true-positive indicators, escalation and containment.
- Detection ideas from the hunts are **not** applied to the rules. Any rule change after the
  registered run would be reported as "after tuning".

## Scope and honesty notes

- Offline only: rules run over log files, not inside a SIEM.
  - "Converted": Splunk, QRadar, ES|QL.
  - "Syntax-validated": KQL and Lucene, which a parser checks in CI.
  - Nothing here is described as deployed.
- Held-out results are reported once, with every miss explained.
  - Any rule change made after seeing held-out data is disclosed, and the new number is labelled
    "after tuning".
  - All runs, including failed and early ones, stay in the repo.

## Licensing

Code: MIT. Data: not redistributed, see [DATA_LICENSES.md](DATA_LICENSES.md).
Rules adapted from SigmaHQ keep the Detection Rule License 1.1.
