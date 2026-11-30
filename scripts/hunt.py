"""Run the threat hunts in hunts/ over local data and write their evidence tables.

    py -3.10 scripts/hunt.py [hunt-name ...]        # default: all

Each hunt loads only the events it needs (EventID filter) from one data set into an in-memory SQLite
table, runs one aggregate query, and writes hunts/evidence/<hunt>.csv. Analysis only: hunts never
change rules or results (PREREG section 8). Data sets: dev (data/work/dev), benign
(the committed CI-runner baseline JSONL.gz).
"""
import csv
import glob
import gzip
import html
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "hunts" / "evidence"

HUNTS = {
    # H1: which processes open LSASS, and with what access? Rare (process, access) pairs are the leads.
    "h1_lsass_access_stacking": {
        "sets": ["dev"], "event_ids": {10},
        "keep": lambda e: str(e.get("TargetImage", "")).lower().endswith("\\lsass.exe"),
        "sql": """
            SELECT lower(replace(SourceImage, rtrim(SourceImage, replace(SourceImage, '\\', '')), '')) AS source_process,
                   GrantedAccess AS granted_access, count(*) AS events, count(DISTINCT _file) AS files
            FROM logs GROUP BY 1, 2 ORDER BY files ASC, events ASC""",
    },
    # H2: on a benign admin server, which parents start shells and admin tools? Baseline for triage.
    "h2_benign_admin_process_tree": {
        "sets": ["benign"], "event_ids": {1},
        "keep": lambda e: str(e.get("Image", "")).lower().rsplit("\\", 1)[-1] in {
            "cmd.exe", "powershell.exe", "pwsh.exe", "wmic.exe", "net.exe", "net1.exe", "sc.exe", "schtasks.exe",
            "reg.exe", "whoami.exe", "rundll32.exe", "mshta.exe", "certutil.exe"},
        "sql": """
            SELECT lower(replace(ParentImage, rtrim(ParentImage, replace(ParentImage, '\\', '')), '')) AS parent,
                   lower(replace(Image, rtrim(Image, replace(Image, '\\', '')), '')) AS child,
                   count(*) AS events, min(_time) AS first_seen, max(_time) AS last_seen
            FROM logs GROUP BY 1, 2 ORDER BY events DESC""",
    },
    # H3: scheduled task registrations and updates: who changes which task, and what does the action run?
    "h3_scheduled_task_changes": {
        "sets": ["benign", "dev"], "event_ids": {4698, 4702},
        "keep": lambda e: str(e.get("Channel") or "").lower() == "security",
        "sql": """
            SELECT _set AS data_set, EventID AS event_id, TaskName AS task, SubjectUserName AS changed_by,
                   CASE WHEN instr(coalesce(TaskContent, TaskContentNew), '<Command>') > 0
                        THEN substr(coalesce(TaskContent, TaskContentNew), instr(coalesce(TaskContent, TaskContentNew), '<Command>') + 9,
                             instr(coalesce(TaskContent, TaskContentNew), '</Command>') - instr(coalesce(TaskContent, TaskContentNew), '<Command>') - 9)
                        ELSE '(no Exec action)' END AS command,
                   count(*) AS events
            FROM logs GROUP BY 1, 2, 3, 4, 5 ORDER BY data_set, events DESC""",
    },
}


def files(name):
    if name == "dev":
        return sorted(Path(p) for p in glob.glob(str(ROOT / "data/work/dev/**/*.jsonl"), recursive=True))
    if name == "benign":
        return [ROOT / "baseline/windows/runner-baseline-1.jsonl.gz"]
    raise SystemExit(f"unknown data set {name}")


def events(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)


def run(name, h):
    rows = []
    for s in h["sets"]:
        for f in files(s):
            for e in events(f):
                if e.get("EventID") in h["event_ids"] and h["keep"](e):
                    for k in ("TaskContent", "TaskContentNew"):  # OTRF stores the task XML HTML-escaped
                        if isinstance(e.get(k), str):
                            e[k] = html.unescape(e[k])
                    e["_set"], e["_file"] = s, (f.relative_to(ROOT).as_posix() if f.is_relative_to(ROOT) else f.name)
                    rows.append({k: v if isinstance(v, (int, float, str)) or v is None else json.dumps(v) for k, v in e.items()})
    cols = sorted({k.lower(): k for r in rows for k in r}.values(), key=str.lower)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (" + ",".join(f'"{c}" COLLATE NOCASE' for c in cols) + ")")
    lower = {c.lower(): c for c in cols}
    db.executemany(f"INSERT INTO logs VALUES ({','.join('?' * len(cols))})",
                   [[{k.lower(): v for k, v in r.items()}.get(c.lower()) for c in cols] for r in rows])
    for needed in ("taskcontent", "taskcontentnew", "sourceimage", "parentimage", "image", "grantedaccess", "targetimage",
                   "taskname", "subjectusername", "_time"):
        if needed not in lower:
            db.execute(f'ALTER TABLE logs ADD COLUMN "{needed}"')
    cur = db.execute(h["sql"])
    header = [c[0] for c in cur.description]
    out = cur.fetchall()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    with open(EVIDENCE / f"{name}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(out)
    print(f"{name}: {len(rows)} events -> {len(out)} rows (hunts/evidence/{name}.csv)")


if __name__ == "__main__":
    for n in sys.argv[1:] or HUNTS:
        run(n, HUNTS[n])
