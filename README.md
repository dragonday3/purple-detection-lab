# purple-detection-lab

Detection-as-code: Sigma rules mapped to MITRE ATT&CK, converted with pySigma to
Splunk SPL, Microsoft Sentinel KQL, Elastic and QRadar AQL, and evaluated offline
against labelled attack logs (public EVTX datasets plus logs from a self-built
pentest lab).

**Status: Windows rules written on dev data; held-out evaluation not run yet.**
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
- Run: [`results/runs/20261129T190026Z-dev-own-iteration_2`](results/runs).
- 91 of 174 dev (file, label) pairs detected, 52%; macro average 56%.
- 120 cross-technique alerts on 71 files. Most come from Security-log clears that open the
  EVTX-ATTACK-SAMPLES captures.
- 12 rules never fire on dev because the dev sets have no data for them.
- The held-out and benign numbers come from the single registered run (PREREG section 8). They
  are not available yet.

## Conversion

See [queries/README.md](queries/README.md) for the full table and every failure.

| Target | Converted | Notes |
|---|---|---|
| Splunk SPL | 50/50 | converted |
| Elastic ES\|QL | 50/50 | converted |
| Elastic Lucene | 47/50 | syntax-validated with luqum in CI. Correlations can't be expressed. |
| Sentinel KQL | 36/50 | syntax-validated with Microsoft Kusto.Language in CI. Uses the ASIM tables, else SecurityEvent. No correlations. |
| QRadar AQL | 19/50 | converted, best effort. Backend 0.3.2 lacks many Windows field mappings. |

CI (`.github/workflows/ci.yml`) runs metadata checks, `sigma check`, all conversions and both
parsers. It also fails if the committed `queries/` no longer match the rules.

## Evaluation

`scripts/evaluate.py` streams each normalised log file into a temporary SQLite database. It then
runs every rule, converted by the pySigma sqlite backend in the two pre-registered passes
(Sysmon mapping and Security-audit mapping). Every run is written to `results/runs/`, which is
append-only. See [docs/tooling.md](docs/tooling.md).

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
