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
| QRadar AQL | `QRadarAQL` 0.3.2 + fields pipeline | converts | "converted", best effort |
| SQLite (evaluation only) | `sqlite` | converts | n/a |

QRadar-AQL 0.3.2 requires `pySigma<0.12`, so it runs in its own venv
(`requirements-qradar.txt`, pySigma 0.11.23). Everything else uses pySigma 1.5.1 (`requirements.txt`).

## Evaluation engine

Decision: a small in-repo harness (pySigma `sqlite` backend + Python `sqlite3`) rather than Zircolite.
Reasons: no extra dependency (Zircolite is not on PyPI), the same pySigma version as the conversions,
and per-rule results map directly onto the TP/FP accounting.

Measured on all dev data (392 files, 823,676 events), one rule, this PC:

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
for OTRF and 21 MB for EVTX-ATTACK-SAMPLES, so CI caches the 160 MB of raw files and re-normalises.

## Benign Windows baseline

Searched OTRF Security-Datasets and splunk/attack_data (commit `8c0e2c6`) for benign / baseline /
normal captures: none found (splunk/attack_data has honeypot and suspicious-behaviour sets only, stored
in git LFS). Until a benign Windows set exists, Windows alerts on other-technique files are reported as
"cross-technique alerts", never as false positives.
