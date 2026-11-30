"""Evaluate Sigma rules over normalised JSONL logs (protocol: PREREG.md sections 4, 5, 7 and 8).

    py -3.10 scripts/evaluate.py --set dev [--label note]          # our rules on dev, any time
    py -3.10 scripts/evaluate.py --registered --dry-run            # checks only: guards, conversion, inputs
    py -3.10 scripts/evaluate.py --registered                      # THE registered run (once)
    py -3.10 scripts/evaluate.py --registered --rerun after-harness-fix|after-tuning --label why
    py -3.10 scripts/evaluate.py --selftest

Each rule is converted in two passes with the pySigma sqlite backend (A: sysmon + windows-logsources,
B: windows-audit + windows-logsources). A rule fires on a file when either pass returns >= 1 event;
matched events are the union of both passes. Each file is streamed into a temporary on-disk SQLite
DB (5,000-row batches); field names are merged case-insensitively and columns use NUMERIC affinity
with NOCASE collation, so matching is case-insensitive and type-tolerant as Sigma requires (regex
keeps Sigma semantics: case-sensitive unless the rule asks for |i).

The registered run (PREREG section 8) runs, in one invocation and from a clean git tree:
  our rules + the frozen SigmaHQ selection on held-out and on the benign baseline, and our rules on
  dev (so the dev number is tied to the same commit). It refuses to start if rules/, scripts/,
  baseline/, data/labels.csv or data/manifest.yml have uncommitted changes, or if a registered run
  already exists (unless --rerun names the PREREG label for the re-run).

Every run writes results/runs/<UTC timestamp>-<name>/ (append-only, never edited).
"""
import argparse
import collections
import csv
import gzip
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
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.plugins import InstalledSigmaPlugins

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sigmahq_baseline import COMMIT as SIGMAHQ_COMMIT  # noqa: E402  (PREREG section 7 pin)

ROOT = Path(__file__).resolve().parent.parent
TECHNIQUES = {"T1003", "T1021", "T1047", "T1053", "T1059", "T1070", "T1098",
              "T1110", "T1136", "T1543", "T1547", "T1558", "T1562"}
PASSES = {"A": ["sysmon", "windows-logsources"], "B": ["windows-audit", "windows-logsources"]}
BATCH = 5000
QUERY_BUDGET_S = 300  # wall-clock limit per query; an interrupted query is recorded as an error
GUARDED = ["rules", "scripts", "baseline", "data/labels.csv", "data/manifest.yml"]


class Rule(NamedTuple):
    id: str
    title: str
    techs: set       # parent techniques
    sha256: str
    sql: dict        # pass -> SQL or None
    err: dict        # pass -> conversion error
    path: str
    level: str


def parents(rule) -> set:
    return {t.name.upper().split(".")[0] for t in rule.tags if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", t.name)}


def own_items(paths=None):
    for path in paths or sorted((ROOT / "rules").rglob("*.yml")):
        rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
        yield rel, path.read_text(encoding="utf-8")


def sigmahq_items():
    """The frozen selection, read from the pinned archive; every file must match its committed git blob."""
    z = zipfile.ZipFile(ROOT / "data" / "raw" / "sigmahq" / f"{SIGMAHQ_COMMIT}.zip")
    prefix = z.namelist()[0].split("/")[0]
    with open(ROOT / "baseline" / "sigmahq_selection.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            raw = z.read(f"{prefix}/{r['path']}")
            if hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest() != r["git_blob"]:
                sys.exit(f"SigmaHQ rule {r['path']} does not match its frozen git blob; aborting (PREREG section 7)")
            yield f"sigmahq:{r['path']}", raw.decode("utf-8")


def load_rules(items) -> list:
    resolver = InstalledSigmaPlugins.autodiscover().get_pipeline_resolver()
    backends = {p: sqliteBackend(resolver.resolve(names)) for p, names in PASSES.items()}
    out = []
    for rel, text in items:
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
                sql[p], err[p] = None, f"{type(e).__name__}: {str(e).splitlines()[0][:300]}"
        level = str(getattr(rule.level, "name", rule.level) or "").lower()
        out.append(Rule(str(rule.id), rule.title, parents(rule), hashlib.sha256(text.encode()).hexdigest(), sql, err, rel, level))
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


def _open(path: Path):
    return gzip.open(path, "rt", encoding="utf-8") if path.suffix == ".gz" else open(path, encoding="utf-8")


def run_file(path: Path, rules, tmpdir: str):
    """-> (hits {rule_id: distinct matched events}, events in file, errors {rule_id: message}) for one
    JSONL(.gz) file. SQL errors other than a missing column, including the per-query time budget,
    are returned as errors, never fatal."""
    cols, n = {}, 0
    with _open(path) as fh:
        for line in fh:
            cols.update(dict.fromkeys(_row(line)))
            n += 1
    if not cols:
        return {}, 0, {}
    cols = list(cols)
    dbp = os.path.join(tmpdir, "eval.db")
    db = sqlite3.connect(dbp)
    errors = {}
    try:
        return _query(db, path, cols, rules, errors), n, errors
    finally:
        db.close()
        os.remove(dbp)


def _query(db, path: Path, cols: list, rules, errors: dict) -> dict:
    db.create_function("regexp", 2, _regexp, deterministic=True)
    # NUMERIC affinity: numeric-looking text is stored as a number, so EventID 4688 matches whether the
    # source wrote it as text or int, and so does a rule that writes 0 or '0'. ponytail: a value like
    # '007' becomes 7; no evaluated field depends on leading zeros.
    db.execute("CREATE TABLE logs (" + ",".join(f'"{c}" NUMERIC COLLATE NOCASE' for c in cols) + ")")
    ins = f"INSERT INTO logs VALUES ({','.join('?' * len(cols))})"
    with _open(path) as fh:
        rows = ([d.get(c) for c in cols] for d in map(_row, fh))
        while batch := list(itertools.islice(rows, BATCH)):
            db.executemany(ins, batch)
    if "eventid" in cols:  # most queries filter on EventID; an index avoids a full scan per rule
        db.execute('CREATE INDEX i_eid ON logs("eventid")')
    db.commit()
    deadline = [0.0]
    db.set_progress_handler(lambda: time.monotonic() > deadline[0], 10000)  # non-zero return interrupts the query
    hits = {}
    for r in rules:
        ids = set()
        for q in dict.fromkeys(filter(None, r.sql.values())):  # passes A and B are often identical: run once
            for _ in range(100):  # one ALTER per missing column; the cap stops a pathological loop
                deadline[0] = time.monotonic() + QUERY_BUDGET_S
                try:
                    if q.startswith("SELECT rowid"):
                        ids |= {x[0] for x in db.execute(q)}
                    else:  # correlation: one row per alert, matched events listed in event_ids
                        cur = db.execute(q)
                        col = [c[0] for c in cur.description].index("event_ids")
                        ids |= {int(e.rsplit(":", 1)[1]) for x in cur for e in json.loads(x[col])}
                    break
                except sqlite3.OperationalError as e:
                    m = re.search(r'no such column: "?([^"\s]+)"?', str(e))
                    if not m:  # includes "interrupted" (time budget)
                        errors.setdefault(r.id, f"OperationalError: {e}")
                        break
                    try:
                        db.execute(f'ALTER TABLE logs ADD COLUMN "{m.group(1)}" NUMERIC COLLATE NOCASE')  # field absent in this file
                    except sqlite3.OperationalError as e2:
                        errors.setdefault(r.id, f"OperationalError adding column {m.group(1)}: {e2}")
                        break
            else:
                errors.setdefault(r.id, "too many missing-column retries")
        if ids:
            hits[r.id] = len(ids)
    return hits


def _labels(role: str, base: Path) -> dict:
    """-> {jsonl path: set of labels} for one role in data/labels.csv; unlabelled files are not run."""
    labels = collections.defaultdict(set)
    with open(ROOT / "data" / "labels.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["role"] == role:
                labels[base / r["source"] / (r["path"] + ".jsonl")].add(r["technique"])
    missing = [p for p in labels if not p.exists()]
    if missing:
        sys.exit(f"{len(missing)} {role} JSONL files missing (first: {missing[0]}); run scripts/normalize.py"
                 + (" --heldout" if role == "heldout" else ""))
    return labels


def dev_files():
    return _labels("dev", ROOT / "data" / "work" / "dev")


def heldout_files():
    """All labelled, non-dropped held-out files (278): 160 scored, the rest only for cross-technique alerts."""
    return _labels("heldout", ROOT / "data" / "work" / "heldout")


def benign_file() -> dict:
    b = yaml.safe_load((ROOT / "data" / "manifest.yml").read_text(encoding="utf-8"))["benign"]["runner-baseline-1"]
    path = ROOT / b["jsonl"]["path"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != b["jsonl"]["sha256"]:
        sys.exit("benign baseline JSONL does not match its sha256 in data/manifest.yml")
    return {path: set()}


def score(rules, labels, hits):
    """Parent-level scoring (PREREG section 5): one row per (file, label) under the 13 techniques."""
    tags = {r.id: r.techs for r in rules}
    rows, per = [], collections.defaultdict(lambda: [0, 0])
    cross_pairs, cross_files = 0, set()
    for f, labs in labels.items():
        fired = {rid: n for rid, n in hits.get(f, {}).items() if rid in tags}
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
        "files_run": len(labels),
    }


def benign_summary(rules, hits, minutes):
    """PREREG section 5: distinct matched events per rule (union of both passes), rules with >= 1 match."""
    h = next(iter(hits.values()), {})
    per = {r.id: h[r.id] for r in rules if r.id in h}
    return {"window_minutes": minutes, "rules_with_matches": len(per), "rules_total": len(rules),
            "matched_events_total": sum(per.values()), "matched_events_per_rule": dict(sorted(per.items(), key=lambda x: -x[1]))}


def tag_stats(rules):
    return dict(sorted(collections.Counter(len(r.techs) for r in rules).items()))


def run_files(files, rules, what):
    """-> (hits {file: {rule: events}}, events per file, errors {rule_id: {"files": n, "first": msg}})."""
    hits, sizes, errors = {}, {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        for i, f in enumerate(sorted(files), 1):
            h, sizes[f], errs = run_file(f, rules, tmp)
            if h:
                hits[f] = h
            for rid, msg in errs.items():
                e = errors.setdefault(rid, {"files": 0, "first": msg})
                e["files"] += 1
            print(f"\r{what}: {i}/{len(files)} files", end="", file=sys.stderr)
    print(file=sys.stderr)
    return hits, sizes, errors


def _rel(f: Path) -> str:
    for base in (ROOT / "data" / "work", ROOT):
        if f.is_relative_to(base):
            return f.relative_to(base).as_posix()
    return f.as_posix()


def write_part(out: Path, rules, labels, hits, rows, sizes):
    out.mkdir(parents=True)
    ids = {r.id for r in rules}
    with open(out / "hits.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "file", "events"])
        w.writerows((rid, _rel(f), n) for f, h in sorted(hits.items()) for rid, n in sorted(h.items()) if rid in ids)
    with open(out / "inputs.csv", "w", newline="", encoding="utf-8") as fh:  # 0 events = parse/normalisation problem
        w = csv.writer(fh)
        w.writerow(["file", "events"])
        w.writerows((_rel(f), sizes.get(f, 0)) for f in sorted(labels))
    if rows is not None:
        with open(out / "files.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "label", "detected", "matching_rules", "all_fired"])
            w.writerows((_rel(f), lab, d, r, allr) for f, lab, d, r, allr in rows)


def rule_info(rules):
    return {r.path: {"id": r.id, "title": r.title, "techniques": sorted(r.techs), "level": r.level, "sha256": r.sha256,
                     "conversion_errors": r.err} for r in rules}


def provenance(guard: bool):
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--", *GUARDED], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    if guard and dirty:
        sys.exit("registered run refused: uncommitted changes in " + ", ".join(GUARDED) + ":\n" + dirty)
    return {
        "git_commit": commit, "uncommitted_changes": dirty.splitlines(),
        "script_sha256": {s: hashlib.sha256((ROOT / "scripts" / s).read_bytes()).hexdigest() for s in ("evaluate.py", "normalize.py")},
        "packages": {p: md.version(p) for p in ("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows", "evtx")},
        "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
        "passes": PASSES, "query_budget_seconds": QUERY_BUDGET_S,
    }


def run_dir(name: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return ROOT / "results" / "runs" / f"{stamp}-{name}"


def dev_main(label: str):
    prov = provenance(guard=False)
    rules = load_rules(own_items())
    labels = dev_files()
    hits, sizes, errors = run_files(labels, rules, "dev")
    rows, summary = score(rules, labels, hits)
    out = run_dir("-".join(filter(None, ["dev", "own", re.sub(r"\W+", "_", label)])))
    write_part(out, rules, labels, hits, rows, sizes)
    run = {"set": "dev", "rules": "own", "label": label, **prov, "rule_files": rule_info(rules),
           "not_converted": [r.id for r in rules if not any(r.sql.values())], "query_errors": errors,
           "per_rule_files_fired": {r.id: sum(r.id in h for h in hits.values()) for r in rules},
           "tags_per_rule": tag_stats(rules), "summary": summary}
    (out / "run.json").write_text(json.dumps(run, indent=1), encoding="utf-8")
    print(json.dumps({"run": out.relative_to(ROOT).as_posix(), **summary}, indent=1))


def registered_main(dry_run: bool, rerun: str, label: str):
    prov = provenance(guard=True)
    previous = sorted(p.name for p in (ROOT / "results" / "runs").glob("*Z-registered*"))
    if previous and not rerun:
        sys.exit(f"a registered run already exists ({previous[0]}); a re-run needs --rerun after-harness-fix|after-tuning (PREREG section 8)")
    if rerun and not previous:
        sys.exit("--rerun given but there is no registered run yet")
    own = load_rules(own_items())
    sigmahq = load_rules(sigmahq_items())
    both = own + sigmahq
    if len(sigmahq) != 794:
        sys.exit(f"expected the 794 pre-registered SigmaHQ rules, got {len(sigmahq)}")
    if len({r.id for r in both}) != len(both):
        sys.exit("rule ids are not unique across our rules and SigmaHQ; hits are keyed by id")
    heldout, dev, benign = heldout_files(), dev_files(), benign_file()
    scored = sum(1 for labs in heldout.values() for l in labs if l.split(".")[0] in TECHNIQUES)
    hi = [r for r in sigmahq if r.level in ("high", "critical")]
    check = {"own_rules": len(own), "own_not_converted": sum(not any(r.sql.values()) for r in own),
             "sigmahq_rules": len(sigmahq), "sigmahq_not_converted": sum(not any(r.sql.values()) for r in sigmahq),
             "sigmahq_high_critical": len(hi), "heldout_files": len(heldout), "heldout_scored": scored,
             "dev_files": len(dev), "benign_files": len(benign), "git_commit": prov["git_commit"]}
    if scored != 160:
        sys.exit(f"expected 160 scored held-out files (PREREG section 3), got {scored}: {check}")
    if dry_run:
        print(json.dumps({"dry_run": "ok, nothing evaluated or written", **check}, indent=1))
        return

    # The run directory exists from the start, so a crash or kill leaves a trace (PREREG section 8).
    out = run_dir("-".join(filter(None, ["registered", rerun, re.sub(r"\W+", "_", label)])))
    out.mkdir(parents=True)
    run = {"registered": True, "status": "started", "rerun": rerun or None, "label": label,
           "started_utc": datetime.now(timezone.utc).isoformat(), **prov, "inputs": check,
           "own": {"rule_files": rule_info(own), "tags_per_rule": tag_stats(own),
                   "not_converted": [r.id for r in own if not any(r.sql.values())]},
           "sigmahq": {"commit": SIGMAHQ_COMMIT, "rule_files": rule_info(sigmahq), "tags_per_rule": tag_stats(sigmahq),
                       "not_converted": [r.id for r in sigmahq if not any(r.sql.values())], "high_critical_rules": len(hi)},
           "query_errors": {}, "summary": {}}

    def save():
        (out / "run.json").write_text(json.dumps(run, indent=1), encoding="utf-8")

    save()
    minutes = yaml.safe_load((ROOT / "data" / "manifest.yml").read_text(encoding="utf-8"))["benign"]["runner-baseline-1"]["window_minutes"]
    S = run["summary"]

    hits, sizes, run["query_errors"]["heldout"] = run_files(heldout, both, "held-out (ours + SigmaHQ)")
    for name, rules in [("heldout-own", own), ("heldout-sigmahq", sigmahq)]:
        rows, S[name] = score(rules, heldout, hits)
        write_part(out / name, rules, heldout, hits, rows, sizes)
    S["heldout-sigmahq-high-critical"] = score(hi, heldout, hits)[1]
    run["status"] = "held-out done"
    save()

    hits, sizes, run["query_errors"]["benign"] = run_files(benign, both, "benign (ours + SigmaHQ)")
    for name, rules in [("benign-own", own), ("benign-sigmahq", sigmahq)]:
        S[name] = benign_summary(rules, hits, minutes)
        write_part(out / name, rules, benign, hits, None, sizes)
    S["benign-sigmahq-high-critical"] = benign_summary(hi, hits, minutes)
    run["status"] = "held-out and benign done"
    save()

    hits, sizes, run["query_errors"]["dev"] = run_files(dev, both, "dev (ours + SigmaHQ)")
    for name, rules in [("dev-own", own), ("dev-sigmahq", sigmahq)]:
        rows, S[name] = score(rules, dev, hits)
        write_part(out / name, rules, dev, hits, rows, sizes)
    S["dev-sigmahq-high-critical"] = score(hi, dev, hits)[1]
    run["status"], run["finished_utc"] = "complete", datetime.now(timezone.utc).isoformat()
    save()
    print(json.dumps({"run": out.relative_to(ROOT).as_posix(),
                      **{k: {x: v[x] for x in ("detected", "scored", "rate", "macro_rate", "cross_technique_alerts") if x in v}
                         or {x: v[x] for x in ("rules_with_matches", "matched_events_total")} for k, v in S.items()}}, indent=1))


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
        (t / "bad.yml").write_text(  # a rule whose SQL fails at run time must be recorded, not crash the run
            "title: bad\nid: 00000000-0000-4000-8000-0000000000a4\nstatus: test\ntags: [attack.t1003]\n"
            "logsource: {product: windows, service: security}\ndetection: {sel: {EventID: 4720}, condition: sel}\n", encoding="utf-8")
        rules = load_rules(own_items([t / "simple.yml", t / "corr.yml", t / "bad.yml"]))
        rules[2] = rules[2]._replace(sql={"A": "SELECT rowid FROM logs WHERE nosuchfunc(EventID)", "B": None})
        ev = lambda eid, sec, **kw: json.dumps({"EventID": eid, "Channel": "Security", "_time": f"2026-01-01T00:{sec // 60:02d}:{sec % 60:02d}Z", **kw})
        files = {
            t / "a.jsonl": [ev(4720, 1, TargetUserName="HIDDEN$")] + [ev(4625, i, IpAddress="10.0.0.9") for i in range(12)],
            t / "b.jsonl": [ev(4720, 1, TargetUserName="alice")] + [ev(4625, i * 60, IpAddress="10.0.0.9") for i in range(9)],
            t / "c.jsonl": [json.dumps({"EventID": "4720", "Channel": "security", "TargetUserName": "x$", "_time": "2026-01-01T00:00:00Z"})],
        }
        for f, lines in files.items():
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with gzip.open(t / "d.jsonl.gz", "wt", encoding="utf-8") as fh:
            fh.write(ev(4720, 1, TargetUserName="gz$", Enabled=True) + "\n")
        errors, hits = {}, {}
        for f in [*files, t / "d.jsonl.gz"]:
            h, n, errs = run_file(f, rules, tmp)
            errors.update(errs)
            assert n == len(files.get(f, [None])), (f, n)
            if h:
                hits[f] = h
        simple, burst, bad = (r.id for r in rules)
        assert hits[t / "a.jsonl"] == {simple: 1, burst: 12}, hits
        assert t / "b.jsonl" not in hits, hits  # 9 failures, spread out, and a normal user name
        assert hits[t / "c.jsonl"] == {simple: 1}, hits  # text EventID + lower-case channel still match
        assert hits[t / "d.jsonl.gz"] == {simple: 1}, hits  # gzip input (benign baseline)
        assert bad in errors and bad not in str(hits), errors
        labels = {t / "a.jsonl": {"T1110"}, t / "b.jsonl": {"T1110"}, t / "c.jsonl": {"T1003"}}
        rows, s = score(rules, labels, hits)
        assert (s["detected"], s["scored"]) == (1, 3), s
        assert s["cross_technique_alerts"] == {"pairs": 2, "files": 2}, s  # simple on a (T1110), simple on c (T1003)
        b = benign_summary(rules, {t / "d.jsonl.gz": hits[t / "d.jsonl.gz"]}, 10.7)
        assert b["rules_with_matches"] == 1 and b["matched_events_total"] == 1, b
    print("evaluate selftest ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", choices=["dev", "heldout", "benign"])
    ap.add_argument("--registered", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--rerun", choices=["after-harness-fix", "after-tuning"])
    ap.add_argument("--label", default="")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    elif a.registered:
        registered_main(a.dry_run, a.rerun, a.label)
    elif a.set == "dev":
        dev_main(a.label)
    else:
        sys.exit("held-out and benign data run only through --registered (PREREG section 8)")


if __name__ == "__main__":
    main()
