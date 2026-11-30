# Run log

Every evaluation run writes `runs/<UTC timestamp>-<name>/`.
- **Dev runs** (`…-dev-own-<label>`) contain:
  - `run.json`: the git commit, per-rule and evaluator-script hashes, uncommitted changes at run
    time, package versions, conversion errors and summary metrics;
  - `hits.csv`, `files.csv` and, from Phase 4, `inputs.csv` (events per file).
- **The registered run** (`…-registered`) has one `run.json` for the whole invocation. Its
  subfolders `heldout-own`, `heldout-sigmahq`, `benign-own`, `benign-sigmahq`, `dev-own` and
  `dev-sigmahq` each hold `hits.csv`, `inputs.csv` and, except for benign, `files.csv`.

Folders are never edited or deleted (PREREG.md section 8). The table lists every run, including
superseded ones. Dev runs happen while rules are being written, so `git_commit` points to the
commit before the rule changes. The per-rule sha256 values in `run.json` identify the exact rules.

| Run | Set | Rules | Result | Notes |
|---|---|---|---|---|
| `20261129T183605Z-dev-own-first_draft` | dev | 40 own, draft | 60/174 (34.5%), 110 cross-technique alerts | First draft. The LSASS rules filtered every System32 process, which hid powershell.exe dumping. No rules yet for registry or PowerShell log tampering. |
| `20261129T190026Z-dev-own-iteration_2` | dev | 50 own | 91/174 (52.3%), macro 56.4%, 120 cross-technique alerts | Rules revised on dev misses only. |
| `20261129T191930Z-dev-own-iteration_3_review_fixes` | dev | 50 own | 91/174, 120 cross-technique alerts | After the Phase 3 code review: tag-rule clean-up, value conditions on registry tampering rules, DCOM rule scoped to Sysmon. |
| `20261129T192513Z-dev-own-phase3_final` | dev | 50 own, as committed in Phase 3 | 91/174 (52.3%), macro 56.4%, 120 cross-technique alerts | Lint fix only (three registry values written as numbers). |
| `20261130T131359Z-registered` | **registered**: held-out + benign + dev | 50 own + 794 SigmaHQ, commit `ccd5c1a` (clean) | Held-out: ours 57/160 (35.6%), SigmaHQ 67/160 (41.9%), SigmaHQ high/critical 34/160. Benign: ours 12/50 rules (121 events), SigmaHQ 40/794 (841 events). | The registered run. 0 query errors, 30 min. See [RESULTS.md](../RESULTS.md). |

Dev numbers measure development progress, not generalisation. Held-out and benign numbers come
only from the registered run.

Two attempts between the first two runs crashed before writing a folder, so there is nothing to
keep. One stopped on an out-of-range integer, the other on a memory-pressure stop.

## Disclosures and deviations since PREREG

- **Held-out file names were visible while rules were written**, not only when the techniques were
  chosen (PREREG section 10 states only the latter).
  - `data/labels.csv` and `data/leakage_report.md` list held-out paths, and many of those name
    event IDs, e.g. "ID 4765 - SID history added".
  - The 12 rules that never fire on dev are listed in the main README. Several of them key on event
    IDs that appear in held-out file names (4656/4661 SAM, 5136, 4776, 4768, 4657). They were
    written from Microsoft and ATT&CK documentation and general SOC knowledge, but independence
    from those names cannot be shown.
  - Held-out file contents were not opened or normalised before the registered run. They were
    normalised for it, and opened afterwards only to check miss reasons.
- **Rule count.** PREREG section 7 estimated "about 13–25" of our rules. There are 50. RESULTS.md
  shows rule counts next to SigmaHQ's 794, as pre-registered.
- **Evaluator built in Phase 3, not Phase 4.** Rules written on dev data need a dev evaluator, so
  `scripts/evaluate.py` and the dev runs above exist before the planned harness phase. Held-out
  and benign data ran only through the registered run.
- **Evaluator changes between dev runs** (not tuning: no held-out or benign data has been run):
  - booleans stored as 'true'/'false';
  - `files.csv` gained an `all_fired` column;
  - `run.json` records evaluator-script hashes and uncommitted changes.
- **Registered-run safeguards added before the run** (pre-run review, commit `ccd5c1a`):
  - a 300 s wall-clock budget per query, which no query hit (0 errors);
  - each distinct query is run once per rule;
  - the run folder is written at start;
  - SigmaHQ is run on dev in the same invocation.
- **Miss-reason categories.** PREREG section 5 lists "no rule for that variant", "event type not
  in the file", "rule logic did not match", "field/pipeline mapping" and "parse problem". The
  per-file table uses mechanical categories instead (`scripts/miss_reasons.py`), assigned after
  the run. A script cannot separate "no rule for that variant" from "logic did not match", so one
  category, "technique rule reads the event, did not match", covers both. Field-mapping faults were
  checked by reading events from 5 misses plus 1 positive control, and none was found.
