# Tooling decisions (Phase 1 spike, 2026-11-29)

## Conversion backends

Smoke test: `tests/fixtures/smoke_rule.yml` (a trivial `whoami.exe` process-creation rule, T1033,
outside the evaluated technique list), converted with each backend.

| Target | Backend / pipeline | Result | Claim allowed |
|---|---|---|---|
| Splunk SPL | `splunk` + `splunk_windows` | converts | "converted" |
| Sentinel KQL | `kusto` + `sentinel_asim` (ASIM `imProcessCreate`) | converts | "syntax-validated" once a KQL parser runs in CI (Phase 3) |
| Elastic Lucene | `lucene` + `ecs_windows` | converts | "syntax-validated" once a Lucene parser runs in CI (Phase 3) |
| Elastic ES\|QL | `esql` + `ecs_windows` with `--disable-pipeline-check` | converts; the ECS pipeline is not yet declared for ES\|QL | "converted" |
| QRadar AQL | `QRadarAQL` 0.3.2 + `QRadarAQL_fields_pipeline` (Python API; no sigma-cli in that venv) | converts | "converted", best effort |
| SQLite (evaluation only) | `sqlite` | converts | n/a |

QRadar-AQL 0.3.2 requires `pySigma<0.12`, so it runs in its own venv
(`requirements-qradar.txt`, pySigma 0.11.23). Everything else uses pySigma 1.5.1 (`requirements.txt`).
QRadar output for the fixture, produced with
`QRadarAQLBackend(QRadarAQL_fields_pipeline()).convert(SigmaCollection.from_yaml(...))`:

```
SELECT * FROM events WHERE devicetype=12 AND (LOWER("Process Path") LIKE '%\whoami.exe' OR LOWER("Process Name") LIKE '%\whoami.exe')
```

## Evaluation engine

Decision: a small in-repo harness (pySigma `sqlite` backend + Python `sqlite3`) rather than Zircolite.
Reasons: no extra dependency (Zircolite is not on PyPI), the same pySigma version as the conversions,
and per-rule results map directly onto the TP/FP accounting.

One-off local measurement during the spike (the spike script is not committed; the Phase 4 harness
uses the streaming design and will report its own timings). All dev data (392 files, 823,676 events),
one rule, on the author's PC:

| Design | Wall time | Peak RAM |
|---|---|---|
| Load each file into a Python list + in-memory SQLite | 162 s | 1,086 MB |
| Two streaming passes per file into a temp on-disk SQLite DB, 5,000-row batches | 182 s | 111 MB |

The streaming design is used. Both designs returned the same hits.
Notes for the harness: SQLite column names are case-insensitive (Sysmon `ProcessId` vs System
`ProcessID`), so case-variant fields are merged (first non-null wins); fields a rule references that a
file lacks are added as empty columns.

## Normalisation

`scripts/normalize.py` flattens EVTX (via `evtx`) and OTRF zipped JSON into one JSONL schema. The OTRF
`Message` field (rendered text duplicating EventData, 42% of the bytes) is dropped; dev JSONL is 1.3 GB
for OTRF and 21 MB for EVTX-ATTACK-SAMPLES. Raw data is 105 MB (dev) + 75 MB (held-out), so the Phase 3
CI will cache the raw files and re-normalise rather than cache JSONL. Unnamed `<Data>` values are stored
under the field name `Data`.

## Benign Windows baseline

Searched OTRF Security-Datasets and splunk/attack_data (commit `8c0e2c6d6354626494c25c8c76c7dd9ad6d552cb`) for benign / baseline /
normal captures: none found (splunk/attack_data has honeypot and suspicious-behaviour sets only, stored
in git LFS). Until a benign Windows set exists, Windows alerts on other-technique files are reported as
"cross-technique alerts", never as false positives.

## Evaluator (`scripts/evaluate.py`, Phase 3)

- Two conversion passes per rule with the pySigma sqlite backend, as pre-registered:
  `sysmon` + `windows-logsources`, and `windows-audit` + `windows-logsources`. A rule fires on a file
  when either pass matches an event.
- Columns are declared `NUMERIC COLLATE NOCASE`:
  - NOCASE makes `=` case-insensitive, as Sigma requires (LIKE already is).
  - NUMERIC makes `EventID=4688` match whether a source stored 4688 or "4688". The same holds for
    rule values written as numbers or strings.
  - Side effects of NUMERIC affinity: integers outside SQLite's 64-bit range (e.g. the `Keywords`
    bitmask) are passed as text but become an approximate REAL. Numeric-looking text is normalised:
    '10.0' becomes 10 and ' 42' becomes 42. No rule matches on these fields or forms.
  - JSON booleans are stored as 'true'/'false', the way Sigma rules write them.
- `REGEXP` uses Python `re.search`, so regex is case-sensitive unless the rule asks for `|i`.
- Correlation rules (event_count) run through the backend's correlation SQL, which reads a
  `timestamp` column; `timestamp` is set from `_time`.
- An index on EventID cut a dev run from about 12 to 3.4–4.7 minutes (50 rules, 217 labelled dev files).
- Fields a rule references but a file lacks are added as empty columns.
- `--selftest` runs a synthetic end-to-end check (matching, case/type handling, correlation, scoring); CI runs it.

## Lint

`sigma check -x attacktag`: pySigma 1.5.1 bundles ATT&CK v19 data, which no longer has
defense-evasion or T1070/T1562 (they were renumbered). The project uses pre-v19 IDs (PREREG
section 3), so `scripts/check_metadata.py` checks tag format and the 13-technique scope instead.
