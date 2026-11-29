# Run log

Every evaluation run writes `runs/<UTC timestamp>-<set>-<rules>-<label>/`. Each run folder contains:
- `run.json`: the git commit, per-rule file hashes, package versions, conversion errors and summary metrics;
- `hits.csv`;
- `files.csv`.

Folders are never edited or deleted (PREREG.md section 8). The table lists every run, including
superseded ones.

| Run | Set | Rules | Result | Notes |
|---|---|---|---|---|
| `20261129T183605Z-dev-own-first_draft` | dev | 40 own, uncommitted draft | 60/174 (34.5%), 110 cross-technique alerts | First draft. The LSASS rules filtered every System32 process, which hid powershell.exe dumping. No rules yet for registry or PowerShell log tampering. |
| `20261129T190026Z-dev-own-iteration_2` | dev | 50 own (the set committed in Phase 3) | 91/174 (52.3%), macro 56.4%, 120 cross-technique alerts | Rules revised on dev misses only. |

Dev numbers measure development progress, not generalisation. Held-out and benign numbers come
only from the registered run (Phase 4).

A crashed attempt between these two runs (an out-of-range integer, then a memory-pressure stop)
ended before writing a folder, so there is nothing to keep.
