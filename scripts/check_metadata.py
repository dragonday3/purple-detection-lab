"""Enforce the rule metadata required by PREREG.md section 4 on every file under rules/.

    py -3.10 scripts/check_metadata.py          # exit 1 on any problem

Per alerting rule: id, title, description, author, date, level, falsepositives, logsource,
`provenance: original|adapted`, ATT&CK technique tags whose parents are among the 13 PREREG
techniques, and at most two parent techniques (the tag rule). Adapted rules must keep the
SigmaHQ author, a `related` entry of type `derived`, `license: DRL-1.1`, and be listed in NOTICE.
Base rules of a correlation (level informational, referenced by `name`) only need id/title/logsource.
Rule ids must be unique. ATT&CK IDs are checked by format only: they follow the pre-v19 numbering
(PREREG section 3), which pySigma's bundled v19 tag validator rejects, so `sigma check` runs with
`-x attacktag`.
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TECHNIQUES = {"T1003", "T1021", "T1047", "T1053", "T1059", "T1070", "T1098",
              "T1110", "T1136", "T1543", "T1547", "T1558", "T1562"}
REQUIRED = ("id", "title", "description", "author", "date", "level", "falsepositives", "provenance")


def check(path: Path, docs: list, notice: str, seen: dict) -> list:
    errs = []
    names = {d.get("name") for d in docs if d.get("name")}
    for d in docs:
        where = f"{path.relative_to(ROOT).as_posix()} [{d.get('title', '?')}]"
        rid = d.get("id")
        if rid in seen:
            errs.append(f"{where}: duplicate id {rid} (also in {seen[rid]})")
        seen[rid] = where
        is_base = d.get("name") in names and d.get("level") == "informational" and "correlation" not in d
        if is_base:
            if not d.get("logsource"):
                errs.append(f"{where}: base rule without logsource")
            continue
        errs += [f"{where}: missing {k}" for k in REQUIRED if not d.get(k)]
        if "correlation" not in d and not d.get("logsource"):
            errs.append(f"{where}: missing logsource")
        techs = [t[len("attack."):].upper() for t in d.get("tags") or [] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
        parents = {t.split(".")[0] for t in techs}
        if not techs:
            errs.append(f"{where}: no ATT&CK technique tag")
        if parents - TECHNIQUES:
            errs.append(f"{where}: technique outside the 13 PREREG techniques: {sorted(parents - TECHNIQUES)}")
        if len(parents) > 2:
            errs.append(f"{where}: {len(parents)} parent techniques, the tag rule allows 2")
        prov = d.get("provenance")
        if prov not in ("original", "adapted"):
            errs.append(f"{where}: provenance must be original or adapted, got {prov!r}")
        if prov == "adapted":
            if not any(r.get("type") == "derived" for r in d.get("related") or []):
                errs.append(f"{where}: adapted rule needs a related entry of type derived (SigmaHQ id)")
            if d.get("license") != "DRL-1.1":
                errs.append(f"{where}: adapted rule needs license: DRL-1.1")
            if str(rid) not in notice:
                errs.append(f"{where}: adapted rule not listed in NOTICE")
    return errs


def main():
    notice_path = ROOT / "NOTICE"
    notice = notice_path.read_text(encoding="utf-8") if notice_path.exists() else ""
    errs, seen, counts = [], {}, {"original": 0, "adapted": 0}
    files = sorted((ROOT / "rules").rglob("*.yml"))
    for path in files:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        errs += check(path, docs, notice, seen)
        for d in docs:
            if d.get("provenance") in counts and d.get("level") != "informational":
                counts[d["provenance"]] += 1
    print(f"{len(files)} files; alerting rules: {counts['original']} original, {counts['adapted']} adapted")
    for e in errs:
        print("ERROR", e)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
