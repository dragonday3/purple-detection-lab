"""Build labels, the technique availability matrix and the dev/held-out leakage report.

    py -3.10 scripts/data_report.py

Reads data/manifest.yml (+ OTRF metadata YAML, which is dev data). Held-out files are
handled by path and sha256, and parsed only to hash event keys for the overlap check;
no held-out event content is printed.

Writes:
  data/labels.csv           source,role,path,technique,basis
  data/availability.md      technique x source counts
  data/leakage_report.md    dev vs held-out duplicate check
"""
import collections
import csv
import json
import re
from pathlib import Path

import yaml
from evtx import PyEvtxParser

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"

# EVTX-ATTACK-SAMPLES only labels tactics. Technique labels for it are assigned by the
# author from the file name (basis=author_from_filename), dev data only, disclosed in PREREG.
# ponytail: regex on file names, good enough for dev labels; misses show up in dev evaluation.
SAMPLES_PATTERNS = {
    "T1003": r"lsass|mimikatz_sekurlsa_logon|hashdump|dcsync_4662|memdump|ntdsutil|sam_registry|minidump|mimikatz_memssp",
    "T1021.001": r"rdp|tsclient",
    "T1021.002": r"5145|psexec|smbmap|remcom|remote_file_?copy",
    "T1047": r"wmi",
    "T1053.005": r"sched|schtask|atsvc|4698|remote task",
    "T1059.001": r"powershell|4104|_ps_800|scriptblock",
    "T1069": r"4799|net_group|bloodhound|local_user_or_group",
    "T1070.001": r"log_cleared",
    "T1087": r"4798|bloodhound|local_user_or_group|userhunter",
    "T1098": r"4794|acl_forcepwd|dcsync_right|guest_added|rid_hijack|sidhistory",
    "T1110": r"spray|multiple_failed_logon",
    "T1136": r"account_creation|hidden_local_account|fake_computeraccount",
    "T1197": r"bits",
    "T1543.003": r"7045|remote_service|as_service",
    "T1547": r"run_?key|runpersist|startup|winlogon_shell",
    "T1550": r"_pth_|pass the hash",
    "T1558": r"kerberoast|krbrelay",
    "T1562.002": r"eventlog_svc|eventlog_service|wineventlogsvc|scriptblocklogging_disabled",
    "T1569.002": r"psexec|7045|remcom|remote_service",
}


def parent(t: str) -> str:
    return t.split(".")[0]


def heldout_technique(path: str):
    """Technique from the held-out author's folder name, e.g. 'TA0003-Persistence/T1098.xxx-Account manipulation/...'."""
    parts = path.split("/")
    m = re.match(r"(T\d{4})(\.\d{3})?", parts[1]) if len(parts) > 2 else None
    return (m.group(1) + (m.group(2) or "")) if m else None


def otrf_labels(files):
    """Map each OTRF host zip to the ATT&CK techniques in its _metadata YAML.

    Matched on the repo path without extension (metadata links say .tar.gz, the tree has .zip);
    the same file name exists under more than one tactic folder, so the stem alone is not unique.
    Returns (labels, unlabelled zip paths).
    """
    key = lambda p: p[p.index("datasets/"):].split(".")[0] if "datasets/" in p else None
    zips = {key(f["path"]): f["path"] for f in files if f["path"].endswith(".zip") and "/host/" in f["path"]}
    out = collections.defaultdict(set)
    for f in files:
        if not f["path"].endswith(".yaml"):
            continue
        meta = yaml.safe_load((RAW / "dev" / "otrf" / f["path"]).read_text(encoding="utf-8"))
        techs = {
            m["technique"] + (f".{m['sub-technique']}" if m.get("sub-technique") else "")
            for m in meta.get("attack_mappings") or []
            if re.fullmatch(r"T\d{4}", str(m.get("technique"))) and m["technique"] != "T0000"
        }
        for link in meta.get("files") or []:
            z = zips.get(key(link.get("link", "")))
            if z and techs:
                out[z] |= techs
    return out, sorted(set(zips.values()) - set(out))


def event_keys(path: Path) -> set:
    """Hash keys of every record: (Computer, SystemTime, EventRecordID, EventID). Contents are not printed."""
    keys = set()
    for rec in PyEvtxParser(str(path)).records_json():
        try:
            s = json.loads(rec["data"])["Event"]["System"]
        except (json.JSONDecodeError, KeyError, TypeError):
            continue
        eid = s.get("EventID")
        eid = eid.get("#text") if isinstance(eid, dict) else eid
        t = ((s.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime")
        keys.add((str(s.get("Computer")).lower(), t, s.get("EventRecordID"), eid))
    return keys


def main():
    manifest = yaml.safe_load((DATA / "manifest.yml").read_text(encoding="utf-8"))["sources"]
    rows = []
    otrf, unlabelled_otrf = otrf_labels(manifest["otrf"]["files"])
    for t_path, techs in sorted(otrf.items()):
        rows += [("otrf", "dev", t_path, t, "source_metadata") for t in sorted(techs)]
    for f in manifest["evtx-attack-samples"]["files"]:
        name = Path(f["path"]).name.lower()
        rows += [("evtx-attack-samples", "dev", f["path"], t, "author_from_filename") for t, rx in SAMPLES_PATTERNS.items() if re.search(rx, name)]
    unlabelled_heldout = []
    for f in manifest["evtx-to-mitre"]["files"]:
        t = heldout_technique(f["path"])
        if t:
            rows.append(("evtx-to-mitre", "heldout", f["path"], t, "source_folder"))
        else:
            unlabelled_heldout.append(f["path"])

    # Leakage: dev vs held-out by sha256 and file name, then event-level overlap (below).
    dev = [(s, f) for s in ("otrf", "evtx-attack-samples") for f in manifest[s]["files"] if f["path"].endswith((".zip", ".evtx"))]
    held = manifest["evtx-to-mitre"]["files"]
    dev_hash = {f["sha256"]: (s, f["path"]) for s, f in dev}
    dev_name = collections.defaultdict(list)
    for s, f in dev:
        dev_name[Path(f["path"]).name.lower()].append(f"{s}:{f['path']}")
    same_hash = [(f["path"], dev_hash[f["sha256"]]) for f in held if f["sha256"] in dev_hash]
    same_name = [(f["path"], dev_name[Path(f["path"]).name.lower()]) for f in held if Path(f["path"]).name.lower() in dev_name]
    # Every EVTX file is 4096 + k*65536 bytes, so size equality says nothing; use event-level overlap instead.
    # Rule fixed before running: a held-out file sharing >= 1 event key with any dev EVTX file is dropped.
    dev_events = collections.defaultdict(set)
    for f in manifest["evtx-attack-samples"]["files"]:
        for k in event_keys(RAW / "dev" / "evtx-attack-samples" / f["path"]):
            dev_events[k].add(f["path"])
    overlap = []
    for f in held:
        ks = event_keys(RAW / "heldout" / "evtx-to-mitre" / f["path"])
        hits = [k for k in ks if k in dev_events]
        if hits:
            overlap.append((f["path"], len(hits), len(ks), sorted({d for k in hits for d in dev_events[k]})))
    dropped = {h for h, _ in same_hash} | {h for h, *_ in overlap}
    rows = [(src, "heldout_dropped", p, t, "leakage") if role == "heldout" and p in dropped else (src, role, p, t, b) for src, role, p, t, b in rows]

    with open(DATA / "labels.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["source", "role", "path", "technique", "basis"])
        w.writerows(rows)

    # Availability at parent-technique level: held-out folders are often parent techniques.
    count = collections.defaultdict(collections.Counter)
    for src, role, path, t, _ in rows:
        if role != "heldout_dropped":
            count[parent(t)][src] += 1
    srcs = ["otrf", "evtx-attack-samples", "evtx-to-mitre"]
    lines = [
        "# Technique availability (file counts, parent technique)",
        "",
        "Generated by `scripts/data_report.py`. Dev = otrf + evtx-attack-samples, held-out = evtx-to-mitre.",
        "OTRF labels come from its metadata; EVTX-ATTACK-SAMPLES labels are author-assigned from file names;",
        "held-out labels come from the held-out author's technique folders. EVTX-ATTACK-SAMPLES is only labelled",
        "for the candidate techniques in SAMPLES_PATTERNS, so its dev counts for other techniques read as empty.",
        "",
        "| Technique | otrf (dev) | evtx-attack-samples (dev) | evtx-to-mitre (held-out) | dev+held-out |",
        "|---|---|---|---|---|",
    ]
    for t in sorted(count):
        c = count[t]
        both = "yes" if (c["otrf"] + c["evtx-attack-samples"]) and c["evtx-to-mitre"] else ""
        lines.append(f"| {t} | {c['otrf'] or ''} | {c['evtx-attack-samples'] or ''} | {c['evtx-to-mitre'] or ''} | {both} |")
    lines += ["", f"OTRF host zips with no metadata technique label (not used for dev labels): {len(unlabelled_otrf)}", ""]
    lines += [f"- `{p}`" for p in unlabelled_otrf]
    lines += ["", f"Held-out files dropped for leakage (see leakage_report.md): {len(dropped)}"]
    lines += ["", f"Held-out files with no technique folder (excluded from held-out scoring): {len(unlabelled_heldout)}", ""]
    lines += [f"- `{p}`" for p in unlabelled_heldout]
    (DATA / "availability.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    rep = [
        "# Leakage report: dev vs held-out",
        "",
        "Generated by `scripts/data_report.py` from `data/manifest.yml` (paths, sha256) plus a scripted",
        "event-key hash of each EVTX file. Held-out files are parsed by the script only to hash event keys;",
        "no held-out event content is printed or read by a person.",
        "",
        f"- Held-out files: {len(held)}; dev files: {len(dev)}",
        f"- Identical content (sha256) in both: **{len(same_hash)}** (dropped from held-out scoring)",
        f"- Same file name: {len(same_name)} (manual look)",
        f"- Sharing >= 1 event record with dev EVTX (Computer, SystemTime, EventRecordID, EventID): **{len(overlap)}** (dropped)",
        f"- Total held-out files dropped from scoring (union of the two checks): **{len(dropped)}**",
        "- Byte size is not compared: every EVTX file is 4096 + k*65536 bytes, so equal sizes carry no signal.",
        "- OTRF is not checked against held-out at event level: it is JSON in zip from a different lab, so its",
        "  sha256 cannot match an EVTX file and its records use a different schema.",
        "",
        "## Identical sha256",
        *([f"- `{h}` = `{d[0]}:{d[1]}`" for h, d in same_hash] or ["- none"]),
        "",
        "## Same file name",
        *([f"- `{h}` ~ {', '.join(f'`{x}`' for x in d)}" for h, d in same_name] or ["- none"]),
        "",
        "## Event-level overlap with dev",
        *([f"- `{h}`: {n}/{tot} events shared with {', '.join(f'`{x}`' for x in d)}" for h, n, tot, d in overlap] or ["- none"]),
        "",
    ]
    (DATA / "leakage_report.md").write_text("\n".join(rep), encoding="utf-8")
    print(f"labels: {len(rows)} rows; held-out unlabelled: {len(unlabelled_heldout)}; leakage sha256={len(same_hash)} name={len(same_name)} event_overlap={len(overlap)}")


if __name__ == "__main__":
    main()
