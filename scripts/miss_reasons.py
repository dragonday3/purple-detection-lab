"""Per-file held-out table with a miss reason for every file our rules missed (PREREG section 5).

    py -3.10 scripts/miss_reasons.py results/runs/<registered run>

Writes, after the run and without changing it:
  results/heldout_per_file.csv   one row per scored held-out file (160): label (sub-technique from the
                                 folder name), events, detected by ours / by SigmaHQ, the matching
                                 rules of each set, other rules of ours that fired, and for each of
                                 our misses a reason
  results/heldout_miss_themes.csv  our misses grouped into disjoint themes (first match wins)

The rules must be the ones the run used: their sha256 values are checked against run.json.

Miss reasons are assigned mechanically, in this order. This departs from the category names in
PREREG section 5, because a script cannot judge "no rule for that variant" against "rule logic did
not match"; results/README.md records the deviation.
  1. parse or normalisation problem    the file normalised to 0 events
  2. below correlation threshold       only our brute-force correlations (for this technique) read
                                       the file's events
  3. technique rule reads the event    a rule tagged with this technique reads one of the file's
                                       (channel, event ID) pairs but did not match: either its logic
                                       missed this variant or it targets another variant
  4. fired under another technique     one of our rules fired, none tagged with this technique
                                       (a cross-technique alert, not a detection)
  5. event read only by other-technique rules
  6. no rule reads these events        none of our rules reads any (channel, event ID) in the file
Which (channel, event ID) pairs a rule reads is taken from its two converted SQL queries.
"""
import collections
import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate as ev  # noqa: E402

ROOT = ev.ROOT
THEMES = [  # (theme, regex on the held-out file path); first match wins, so themes are disjoint
    ("SQL Server audit events (Application 33205/18456): no MSSQL rules", r"ID33205|ID18456"),
    ("brute force below the 10-failures-in-5-min correlation threshold", r"T1110.*ID4625-|T1110.*ID4768-4771-Kerberos brutforce with non"),
    ("OpenSSH server logs and SSH set-up in PowerShell", r"OpenSSH"),
    ("account-flag changes in 4738 (UserAccountControl): no rule", r"ID4738-"),
    ("activity only in PowerShell module/script logs, cmdlets not in our keyword lists", r"ID800-|ID4103"),
    ("Windows Firewall, Defender-operational, Setup and driver channels: not covered", r"ID200[34]|ID5007|ID8-Module|ID1-SYSMON"),
    ("Exchange and other non-privileged group changes: our rule lists privileged groups", r"ID4728|ID4756"),
    ("golden/host ticket variants: our Kerberos rules look for RC4 TGS / no pre-auth", r"Golden|host ticket"),
    ("SAM object access via 4661: our SAM rule reads 4656/4663", r"ID4661"),
]


def reads_of(rules):
    """-> {(channel lower, event id): {rule ids}}, set of correlation rule ids."""
    reads, corr = collections.defaultdict(set), set()
    for r in rules:
        for q in filter(None, r.sql.values()):
            ids = set(re.findall(r"EventID\s*=\s*(\d+)", q))
            for grp in re.findall(r"EventID IN \(([\d, ]+)\)", q):
                ids |= {x.strip() for x in grp.split(",")}
            for ch in set(re.findall(r"Channel\s*=\s*'([^']+)'", q)):
                for i in ids:
                    reads[(ch.lower(), int(i))].add(r.id)
            if not q.startswith("SELECT rowid"):
                corr.add(r.id)
    return reads, corr


def main(run: Path):
    meta = json.loads((run / "run.json").read_text(encoding="utf-8"))
    rules = ev.load_rules(ev.own_items())
    used = {v["id"]: v["sha256"] for v in meta["own"]["rule_files"].values()}
    if {r.id: r.sha256 for r in rules} != used:
        sys.exit("rules/ differ from the rules the registered run used (sha256 in run.json); check out its commit first")
    reads, corr = reads_of(rules)
    name = {r.id: Path(r.path).stem for r in rules}
    name.update({v["id"]: Path(p).stem for p, v in meta["sigmahq"]["rule_files"].items()})
    tech = {r.id: r.techs for r in rules}
    sq = {r["file"]: r for r in csv.DictReader(open(run / "heldout-sigmahq" / "files.csv", encoding="utf-8"))}
    sizes = {r["file"]: int(r["events"]) for r in csv.DictReader(open(run / "heldout-own" / "inputs.csv", encoding="utf-8"))}
    names = lambda ids: " ".join(sorted(name[x] for x in ids.split()))
    out = []
    for r in csv.DictReader(open(run / "heldout-own" / "files.csv", encoding="utf-8")):
        fired = r["all_fired"].split()
        reason = ""
        if r["detected"] == "no":
            pairs = collections.Counter()
            for line in open(ROOT / "data" / "work" / r["file"], encoding="utf-8"):
                e = json.loads(line)
                pairs[(str(e.get("Channel") or "").lower(), e.get("EventID"))] += 1
            parent = r["label"].split(".")[0]
            readers = {rid for p in pairs for rid in reads.get(p, ()) if parent in tech[rid]}
            if sizes[r["file"]] == 0:
                reason = "parse or normalisation problem"
            elif readers and readers <= corr:
                reason = "below correlation threshold: " + ", ".join(sorted(name[x] for x in readers))
            elif readers:
                reason = "technique rule reads the event, did not match: " + ", ".join(sorted(name[x] for x in readers))
            elif fired:
                reason = "fired under another technique: " + ", ".join(sorted({name[x] for x in fired}))
            elif any(reads.get(p) for p in pairs):
                reason = "event read only by other-technique rules"
            else:
                reason = "no rule reads these events"
        out.append({"label": r["label"], "file": r["file"].split("/", 2)[2][: -len(".evtx.jsonl")], "events": sizes[r["file"]],
                    "detected_ours": r["detected"], "detected_sigmahq": sq[r["file"]]["detected"],
                    "our_matching_rules": names(r["matching_rules"]), "our_other_rules_fired": names(" ".join(x for x in fired if x not in r["matching_rules"].split())),
                    "sigmahq_matching_rules": names(sq[r["file"]]["matching_rules"]), "miss_reason": reason})
    out.sort(key=lambda x: (x["label"], x["file"]))
    with open(ROOT / "results" / "heldout_per_file.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    misses = [o for o in out if o["detected_ours"] == "no"]
    theme = {}
    for o in misses:
        theme[o["file"]] = next((t for t, rx in THEMES if re.search(rx, o["file"])), "other single-variant misses (see per-file table)")
    counts = collections.Counter(theme.values())
    with open(ROOT / "results" / "heldout_miss_themes.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["theme", "missed_files"])
        w.writerows([(t, counts[t]) for t, _ in THEMES if counts[t]] + [("other single-variant misses (see per-file table)", counts["other single-variant misses (see per-file table)"])])
    print(f"{len(out)} files, {len(out) - len(misses)} detected")
    print("reasons:", dict(collections.Counter(o["miss_reason"].split(":")[0] for o in misses).most_common()))
    print("themes:", dict(counts.most_common()))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
