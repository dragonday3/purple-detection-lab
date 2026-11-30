"""Per-file held-out table with a miss reason for every file our rules missed (PREREG section 5).

    py -3.10 scripts/miss_reasons.py results/runs/<registered run>

Writes results/heldout_per_file.csv: one row per scored held-out file (160) with its label
(sub-technique from the folder name), whether our rules and SigmaHQ detected it, the rules that
fired, and for each of our misses a reason. Reasons are assigned mechanically, after the run, by
rules fixed in this script:

  fired under another technique   one of our rules fired on the file, but none tagged with its technique
                                  (counted as a cross-technique alert, not a detection)
  below correlation threshold     only our brute-force correlation rules read the file's event IDs
  rule logic did not match        a rule for this technique reads an event ID in the file, but its
                                  conditions did not match this variant
  event type read only by rules for other techniques
  no rule for these event types   none of our rules reads any event ID in the file
  parse or normalisation problem  the file normalised to 0 events

Which event IDs a rule "reads" is taken from its two converted SQL queries (EventID = n / IN (...)).
Field/pipeline-mapping problems are not detected mechanically; RESULTS.md notes the spot checks.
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


def main(run: Path):
    rules = ev.load_rules(ev.own_items())
    reads, corr = collections.defaultdict(set), set()
    for r in rules:
        for q in filter(None, r.sql.values()):
            ids = set(re.findall(r"EventID\s*=\s*(\d+)", q))
            for grp in re.findall(r"EventID IN \(([\d, ]+)\)", q):
                ids |= {x.strip() for x in grp.split(",")}
            for i in ids:
                reads[int(i)].add(r.id)
            if not q.startswith("SELECT rowid"):
                corr.add(r.id)
    name = {r.id: Path(r.path).stem for r in rules}
    tech = {r.id: r.techs for r in rules}
    sq = {r["file"]: r for r in csv.DictReader(open(run / "heldout-sigmahq" / "files.csv", encoding="utf-8"))}
    sizes = {r["file"]: int(r["events"]) for r in csv.DictReader(open(run / "heldout-own" / "inputs.csv", encoding="utf-8"))}
    out = []
    for r in csv.DictReader(open(run / "heldout-own" / "files.csv", encoding="utf-8")):
        reason = ""
        if r["detected"] == "no":
            eids = collections.Counter(json.loads(line).get("EventID") for line in open(ROOT / "data" / "work" / r["file"], encoding="utf-8"))
            fired = r["all_fired"].split()
            readers = {rid for e in eids for rid in reads.get(e, ()) if r["label"].split(".")[0] in tech[rid]}
            if sizes[r["file"]] == 0:
                reason = "parse or normalisation problem"
            elif fired:
                reason = "fired under another technique: " + ", ".join(sorted({name[x] for x in fired}))
            elif readers and readers <= corr:
                reason = "below correlation threshold: " + ", ".join(sorted(name[x] for x in readers))
            elif readers:
                reason = "rule logic did not match: " + ", ".join(sorted(name[x] for x in readers))
            elif any(reads.get(e) for e in eids):
                reason = "event type read only by rules for other techniques"
            else:
                reason = "no rule for these event types"
        path = r["file"].split("/", 2)[2][: -len(".evtx.jsonl")]
        out.append({"label": r["label"], "file": path, "events": sizes[r["file"]],
                    "detected_ours": r["detected"], "detected_sigmahq": sq[r["file"]]["detected"],
                    "our_rules": " ".join(sorted(name[x] for x in r["matching_rules"].split())), "miss_reason": reason})
    out.sort(key=lambda x: (x["label"], x["file"]))
    dest = ROOT / "results" / "heldout_per_file.csv"
    with open(dest, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    c = collections.Counter(o["miss_reason"].split(":")[0] for o in out if o["miss_reason"])
    print(f"{len(out)} files, {sum(o['detected_ours'] == 'yes' for o in out)} detected; misses: {dict(c.most_common())}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
