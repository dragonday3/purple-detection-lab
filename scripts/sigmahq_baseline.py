"""Freeze the pre-registered SigmaHQ baseline: mechanical rule selection at a pinned commit.

    py -3.10 scripts/sigmahq_baseline.py

Downloads the SigmaHQ/sigma archive at COMMIT (to data/raw/sigmahq/, not committed) and writes
baseline/sigmahq_selection.csv with each rule's git blob sha1, so the frozen list can be checked
against the pinned commit (GitHub archive bytes are not guaranteed stable, git blobs are). Selection (PREREG.md section 7):
  - file under rules/windows/ (the main rule set; rules-emerging-threats, rules-threat-hunting,
    rules-compliance, rules-dfir, rules-placeholder and deprecated/ are out)
  - logsource.product == windows
  - status in {test, stable}
  - at least one attack.tNNNN[.NNN] tag whose parent technique is in TECHNIQUES
No rule content is judged by a person; the list is whatever these filters return.
"""
import csv
import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_data import get  # noqa: E402  (same retrying downloader)

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "0e3b749e0d85cd943706ed610a1447f0d54e8388"  # SigmaHQ release r2026-04-01, last before the ATT&CK v19 re-tagging (PR #5966)
TECHNIQUES = {"T1003", "T1021", "T1047", "T1053", "T1059", "T1070", "T1098",
              "T1110", "T1136", "T1543", "T1547", "T1558", "T1562"}
OUT = ROOT / "baseline" / "sigmahq_selection.csv"


def techniques(tags) -> list:
    return sorted({t[len("attack."):].upper() for t in tags or [] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t))})


def main():
    dest = ROOT / "data" / "raw" / "sigmahq" / f"{COMMIT}.zip"
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(get(f"https://codeload.github.com/SigmaHQ/sigma/zip/{COMMIT}"))
    data = dest.read_bytes()
    rows, seen = [], 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in sorted(z.namelist()):
            rel = name.split("/", 1)[1]  # strip 'sigma-<sha>/'
            if not (rel.startswith("rules/windows/") and rel.endswith(".yml")):
                continue
            seen += 1
            raw = z.read(name)
            rule = yaml.safe_load(raw)
            techs = techniques(rule.get("tags"))
            if ((rule.get("logsource") or {}).get("product") == "windows"
                    and rule.get("status") in ("test", "stable")
                    and any(t.split(".")[0] in TECHNIQUES for t in techs)):
                blob = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
                rows.append([rule["id"], rel, blob, rule.get("status"), rule.get("level"), " ".join(techs)])
    OUT.parent.mkdir(exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "path", "git_blob", "status", "level", "techniques"])
        w.writerows(rows)
    print(f"SigmaHQ {COMMIT[:12]}: {seen} rules/windows files, {len(rows)} selected")


if __name__ == "__main__":
    main()
