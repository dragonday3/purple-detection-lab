"""Evaluate Sigma rules over normalised JSONL logs (protocol: PREREG.md sections 4, 5 and 8).

    py -3.10 scripts/evaluate.py --set dev [--rules own|sigmahq] [--label note]

Each rule is converted in two passes with the pySigma sqlite backend (A: sysmon + windows-logsources,
B: windows-audit + windows-logsources). A rule fires on a file when either pass returns >= 1 event.
Each file is streamed into a temporary on-disk SQLite DB (5,000-row batches); field names are merged
case-insensitively and columns use NOCASE collation, so matching is case-insensitive as Sigma
requires (regex keeps Sigma semantics: case-sensitive unless the rule asks for |i).

Every run writes results/runs/<UTC timestamp>-<set>-<rules>[-label]/ (append-only, never edited):
  run.json    git commit, rule hashes, package versions, conversion failures, summary metrics
  hits.csv    rule_id, file, matched events (distinct across both passes)
  files.csv   per scored (file, label): detected yes/no and the rules that fired

The held-out and benign sets run only through the registered run (Phase 4), which is not
implemented yet; this script refuses them.
"""
import argparse
import collections
import csv
import hashlib
import importlib.metadata as md
import itertools
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.plugins import InstalledSigmaPlugins

ROOT = Path(__file__).resolve().parent.parent
TECHNIQUES = {"T1003", "T1021", "T1047", "T1053", "T1059", "T1070", "T1098",
              "T1110", "T1136", "T1543", "T1547", "T1558", "T1562"}
PASSES = {"A": ["sysmon", "windows-logsources"], "B": ["windows-audit", "windows-logsources"]}
BATCH = 5000


def parents(rule) -> set:
    return {t.name.upper().split(".")[0] for t in rule.tags if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", t.name)}


def load_rules(kind: str, paths=None):
    """-> list of (rule_id, title, parent techniques, sha256 of file, {pass: sql or None}, {pass: error}, path)."""
    if kind != "own":
        sys.exit("--rules sigmahq runs only with the registered run (PREREG section 7); Phase 4")
    resolver = InstalledSigmaPlugins.autodiscover().get_pipeline_resolver()
    backends = {p: sqliteBackend(resolver.resolve(names)) for p, names in PASSES.items()}
    out = []
    for path in paths or sorted((ROOT / "rules").rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        coll = SigmaCollection.from_yaml(text)
        # A correlation rule (e.g. brute force) carries the id, title and tags of the file.
        rule = next((r for r in coll.rules if isinstance(r, SigmaCorrelationRule)), coll.rules[0])
        sql, err = {}, {}
        for p, be in backends.items():
            try:
                q = be.convert(SigmaCollection.from_yaml(text))
                sql[p] = q[0].replace("SELECT * FROM logs", "SELECT rowid FROM logs", 1) if len(q) == 1 else None
                if len(q) != 1:
                    err[p] = f"{len(q)} queries"
            except Exception as e:  # recorded, never silent (PREREG section 4)
                sql[p], err[p] = None, f"{type(e).__name__}: {e}"
        rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
        out.append((str(rule.id), rule.title, parents(rule), hashlib.sha256(text.encode()).hexdigest(), sql, err, rel))
    return out


def _value(v):
    if isinstance(v, bool):  # before int: bool is an int subclass; Sigma writes 'true'/'false'
        return "true" if v else "false"
    if isinstance(v, float) or (isinstance(v, int) and -2**63 <= v < 2**63):  # SQLite ints are 64-bit
        return v
    return str(v)


def _row(line: str) -> dict:
    # Case-variant keys merged (SQLite column names are case-insensitive); first non-null wins.
    d = {}
    for k, v in json.loads(line).items():
        if v is not None and k.lower() not in d:
            d[k.lower()] = _value(v)
    d.setdefault("timestamp", d.get("_time"))  # correlation SQL reads `timestamp`
    return d


def _regexp(pattern, value):
    return value is not None and re.search(pattern, str(value)) is not None


def run_file(path: Path, rules, tmpdir: str) -> dict:
    """-> {rule_id: number of distinct matched events} for one JSONL file."""
    cols = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            cols.update(dict.fromkeys(_row(line)))
    if not cols:
        return {}
    cols = list(cols)
    dbp = os.path.join(tmpdir, "eval.db")
    db = sqlite3.connect(dbp)
    try:
        return _query(db, path, cols, rules)
    finally:
        db.close()
        os.remove(dbp)


def _query(db, path: Path, cols: list, rules) -> dict:
    db.create_function("regexp", 2, _regexp, deterministic=True)
    # NUMERIC affinity: numeric-looking text is stored as a number, so EventID 4688 matches whether the
    # source wrote it as text or int, and so does a rule that writes 0 or '0'. ponytail: a value like
    # '007' becomes 7; no evaluated field depends on leading zeros.
    db.execute("CREATE TABLE logs (" + ",".join(f'"{c}" NUMERIC COLLATE NOCASE' for c in cols) + ")")
    ins = f"INSERT INTO logs VALUES ({','.join('?' * len(cols))})"
    with open(path, encoding="utf-8") as fh:
        rows = ([d.get(c) for c in cols] for d in map(_row, fh))
        while batch := list(itertools.islice(rows, BATCH)):
            db.executemany(ins, batch)
    if "eventid" in cols:  # most queries filter on EventID; an index avoids a full scan per rule
        db.execute('CREATE INDEX i_eid ON logs("eventid")')
    db.commit()
    hits = {}
    for rid, _, _, _, sql, _, _ in rules:
        ids = set()
        for q in filter(None, sql.values()):
            while True:
                try:
                    if q.startswith("SELECT rowid"):
                        ids |= {r[0] for r in db.execute(q)}
                    else:  # correlation: one row per alert, matched events listed in event_ids
                        cur = db.execute(q)
                        col = [c[0] for c in cur.description].index("event_ids")
                        ids |= {int(e.rsplit(":", 1)[1]) for r in cur for e in json.loads(r[col])}
                    break
                except sqlite3.OperationalError as e:
                    m = re.search(r"no such column: (\S+)", str(e))
                    if not m:
                        raise
                    db.execute(f'ALTER TABLE logs ADD COLUMN "{m.group(1)}" NUMERIC COLLATE NOCASE')  # field absent in this file
        if ids:
            hits[rid] = len(ids)
    return hits


def dev_files():
    """-> {jsonl path: set of labels}; files with no label are not scored (mirrors held-out)."""
    labels = collections.defaultdict(set)
    with open(ROOT / "data" / "labels.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["role"] == "dev":
                labels[ROOT / "data" / "work" / "dev" / r["source"] / (r["path"] + ".jsonl")].add(r["technique"])
    missing = [p for p in labels if not p.exists()]
    if missing:
        sys.exit(f"{len(missing)} dev JSONL files missing; run scripts/normalize.py first")
    return labels


def score(rules, labels, hits):
    """Parent-level scoring (PREREG section 5). Dev: one row per (file, label) under the 13 techniques."""
    tags = {r[0]: r[2] for r in rules}
    rows, per = [], collections.defaultdict(lambda: [0, 0])
    cross_pairs, cross_files = 0, set()
    for f, labs in labels.items():
        fired = hits.get(f, {})
        lab_parents = {l.split(".")[0] for l in labs}
        for rid in fired:
            if not tags[rid] & lab_parents:
                cross_pairs += 1
                cross_files.add(f)
        for lab in sorted(labs):
            p = lab.split(".")[0]
            if p not in TECHNIQUES:
                continue
            by = sorted(rid for rid in fired if p in tags[rid])
            per[p][0] += bool(by)
            per[p][1] += 1
            rows.append((f, lab, "yes" if by else "no", " ".join(by), " ".join(sorted(fired))))
    det = sum(v[0] for v in per.values())
    tot = sum(v[1] for v in per.values())
    return rows, {
        "detected": det, "scored": tot, "rate": round(det / tot, 4) if tot else None,
        "macro_rate": round(sum(v[0] / v[1] for v in per.values()) / len(per), 4) if per else None,
        "per_technique": {t: {"detected": v[0], "scored": v[1]} for t, v in sorted(per.items())},
        "cross_technique_alerts": {"pairs": cross_pairs, "files": len(cross_files)},
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", choices=["dev", "heldout", "benign"], required=True)
    ap.add_argument("--rules", choices=["own", "sigmahq"], default="own")
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    if a.set != "dev":
        sys.exit("held-out and benign run only as the registered run (PREREG section 8); Phase 4")
    rules = load_rules(a.rules)
    labels = dev_files()
    hits = {}
    with tempfile.TemporaryDirectory() as tmp:
        for i, f in enumerate(sorted(labels), 1):
            h = run_file(f, rules, tmp)
            if h:
                hits[f] = h
            print(f"\r{i}/{len(labels)} files", end="", file=sys.stderr)
    print(file=sys.stderr)
    rows, summary = score(rules, labels, hits)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = ROOT / "results" / "runs" / "-".join(filter(None, [stamp, a.set, a.rules, re.sub(r"\W+", "_", a.label)]))
    out.mkdir(parents=True)
    rel = lambda f: f.relative_to(ROOT / "data" / "work").as_posix()
    with open(out / "hits.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "file", "events"])
        w.writerows((rid, rel(f), n) for f, h in sorted(hits.items()) for rid, n in sorted(h.items()))
    with open(out / "files.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "label", "detected", "matching_rules", "all_fired"])
        w.writerows((rel(f), lab, d, r, allr) for f, lab, d, r, allr in rows)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "rules", "scripts"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    run = {
        "set": a.set, "rules": a.rules, "label": a.label, "utc": stamp,
        "git_commit": commit, "uncommitted_changes_in_rules_or_scripts": dirty.splitlines(),
        "script_sha256": {s: hashlib.sha256((ROOT / "scripts" / s).read_bytes()).hexdigest() for s in ("evaluate.py", "normalize.py")},
        "packages": {p: md.version(p) for p in ("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows", "evtx")},
        "passes": PASSES,
        "rule_files": {r[6]: {"id": r[0], "title": r[1], "techniques": sorted(r[2]), "sha256": r[3], "conversion_errors": r[5]} for r in rules},
        "not_converted": [r[0] for r in rules if not any(r[4].values())],
        "per_rule_files_fired": {r[0]: sum(r[0] in h for h in hits.values()) for r in rules},
        "summary": summary,
    }
    (out / "run.json").write_text(json.dumps(run, indent=1), encoding="utf-8")
    print(json.dumps({"run": out.relative_to(ROOT).as_posix(), **summary}, indent=1))


def selftest():
    """Synthetic end-to-end check of conversion, matching, correlation and scoring (no real data)."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "simple.yml").write_text(
            "title: t\nid: 00000000-0000-4000-8000-0000000000a1\nstatus: test\ntags: [attack.t1136.001]\n"
            "logsource: {product: windows, service: security}\n"
            "detection: {sel: {EventID: 4720, TargetUserName|endswith: '$'}, condition: sel}\nlevel: high\n", encoding="utf-8")
        (t / "corr.yml").write_text(
            "title: base\nid: 00000000-0000-4000-8000-0000000000a2\nname: base_fail\nstatus: test\n"
            "logsource: {product: windows, service: security}\ndetection: {sel: {EventID: 4625}, condition: sel}\n---\n"
            "title: burst\nid: 00000000-0000-4000-8000-0000000000a3\nstatus: test\ntags: [attack.t1110]\n"
            "correlation: {type: event_count, rules: [base_fail], group-by: [IpAddress], timespan: 5m, condition: {gte: 10}}\n", encoding="utf-8")
        rules = load_rules("own", [t / "simple.yml", t / "corr.yml"])
        ev = lambda eid, sec, **kw: json.dumps({"EventID": eid, "Channel": "Security", "_time": f"2026-01-01T00:{sec // 60:02d}:{sec % 60:02d}Z", **kw})
        files = {
            t / "a.jsonl": [ev(4720, 1, TargetUserName="HIDDEN$")] + [ev(4625, i, IpAddress="10.0.0.9") for i in range(12)],
            t / "b.jsonl": [ev(4720, 1, TargetUserName="alice")] + [ev(4625, i * 60, IpAddress="10.0.0.9") for i in range(9)],
            t / "c.jsonl": [json.dumps({"EventID": "4720", "Channel": "security", "TargetUserName": "x$", "_time": "2026-01-01T00:00:00Z"})],
        }
        for f, lines in files.items():
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
        hits = {f: h for f in files if (h := run_file(f, rules, tmp))}
        simple, burst = rules[0][0], rules[1][0]
        assert hits[t / "a.jsonl"] == {simple: 1, burst: 12}, hits
        assert t / "b.jsonl" not in hits, hits  # 9 failures, spread out, and a normal user name
        assert hits[t / "c.jsonl"] == {simple: 1}, hits  # text EventID + lower-case channel still match
        labels = {t / "a.jsonl": {"T1110"}, t / "b.jsonl": {"T1110"}, t / "c.jsonl": {"T1003"}}
        rows, s = score(rules, labels, hits)
        assert (s["detected"], s["scored"]) == (1, 3), s
        assert s["cross_technique_alerts"] == {"pairs": 2, "files": 2}, s  # simple on a (T1110), simple on c (T1003)
    print("evaluate selftest ok")


if __name__ == "__main__":
    selftest() if sys.argv[1:] == ["--selftest"] else main()
