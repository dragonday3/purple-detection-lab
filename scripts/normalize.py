"""Normalise raw logs into flat JSONL (one event per line) for evaluation.

    py -3.10 scripts/normalize.py               # all dev files
    py -3.10 scripts/normalize.py --heldout     # held-out files too (only for the registered held-out run)

Inputs:  data/raw/<role>/<source>/...  (.evtx, or OTRF .zip holding JSON lines)
Outputs: data/work/<role>/<source>/<same path>.jsonl

Flat schema: Sigma-style Windows field names (EventID, Channel, Computer, Image, CommandLine, ...)
plus `_time` (UTC ISO string) and `_file` (path relative to data/raw).
"""
import argparse
import io
import json
import sys
import zipfile
from pathlib import Path

from evtx import PyEvtxParser

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
WORK = ROOT / "data" / "work"


def flatten_evtx(rec: dict) -> dict:
    ev = rec.get("Event", {})
    sys_ = ev.get("System", {})
    out = {
        "EventID": _eid(sys_.get("EventID")),
        "Channel": sys_.get("Channel"),
        "Computer": sys_.get("Computer"),
        "Provider_Name": (sys_.get("Provider") or {}).get("#attributes", {}).get("Name"),
        "_time": ((sys_.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime"),
    }
    for section in ("EventData", "UserData"):
        data = ev.get(section)
        if isinstance(data, dict):
            _merge(out, data)
    return out


def _eid(v):
    if isinstance(v, dict):  # {"#attributes": {...}, "#text": 4688}
        v = v.get("#text")
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


def _merge(out: dict, data: dict, prefix: str = ""):
    """EventData fields go in flat; nested UserData keeps a dotted prefix only when a name would collide."""
    for k, v in data.items():
        if k == "#attributes":
            continue
        if isinstance(v, dict):
            _merge(out, v, prefix)
        else:
            out.setdefault(prefix + k, v if not isinstance(v, list) else json.dumps(v))


def otrf_events(zpath: Path):
    """OTRF/Mordor zips hold one or more JSON-lines files with already-flat fields."""
    with zipfile.ZipFile(zpath) as z:
        for name in z.namelist():
            if name.endswith("/"):
                continue
            with z.open(name) as fh:
                for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        e = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    e.pop("Message", None)  # ponytail: rendered duplicate of EventData, 42% of size; no rule uses it
                    e["EventID"] = _eid(e.get("EventID"))
                    e.setdefault("Computer", e.get("Hostname"))
                    e["_time"] = e.get("@timestamp") or e.get("EventTime") or e.get("TimeCreated")
                    yield e


def evtx_events(path: Path):
    for rec in PyEvtxParser(str(path)).records_json():
        try:
            yield flatten_evtx(json.loads(rec["data"]))
        except (json.JSONDecodeError, KeyError):
            continue


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--heldout", action="store_true", help="also normalise held-out data")
    args = ap.parse_args()
    roles = ["dev", "heldout"] if args.heldout else ["dev"]
    n_files = n_events = errors = 0
    for role in roles:
        for src in sorted(p for p in (RAW / role).rglob("*") if p.suffix.lower() in (".evtx", ".zip")):
            rel = src.relative_to(RAW)
            dest = WORK / rel.with_name(rel.name + ".jsonl")
            dest.parent.mkdir(parents=True, exist_ok=True)
            events = evtx_events(src) if src.suffix.lower() == ".evtx" else otrf_events(src)
            try:
                with open(dest, "w", encoding="utf-8") as out:
                    for e in events:
                        e["_file"] = rel.as_posix()
                        out.write(json.dumps(e, default=str) + "\n")
                        n_events += 1
                n_files += 1
            except Exception as exc:  # corrupt sample: record and move on, never silently
                errors += 1
                print(f"ERROR {rel}: {exc}", file=sys.stderr)
    print(f"normalised {n_files} files, {n_events} events, {errors} errors ({', '.join(roles)})")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
