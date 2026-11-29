"""Download the evaluation datasets at pinned commits and verify sha256.

    py -3.10 scripts/fetch_data.py          # download missing files, verify all
    py -3.10 scripts/fetch_data.py --pin    # rebuild data/manifest.yml from the pinned commits

Files land in data/raw/<role>/<source>/<repo path>. Nothing under data/raw is committed.
"""
import argparse
import hashlib
import http.client
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
MANIFEST = ROOT / "data" / "manifest.yml"

# ponytail: three hard-coded sources; add an entry here when a new dataset is pinned.
SOURCES = {
    "otrf": {
        "repo": "OTRF/Security-Datasets",
        "commit": "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87",
        "licence": "MIT",
        "role": "dev",
        "include": lambda p: (p.startswith("datasets/atomic/windows/") and "/host/" in p and p.endswith(".zip"))
        or (p.startswith("datasets/atomic/_metadata/SDWIN-") and p.endswith(".yaml")),
    },
    "evtx-attack-samples": {
        "repo": "sbousseaden/EVTX-ATTACK-SAMPLES",
        "commit": "4ceed2f4706daf601c212a8f91c113dd85349a2c",
        "licence": "GPL-3.0",
        "role": "dev",
        "include": lambda p: p.endswith(".evtx"),
    },
    "evtx-to-mitre": {
        "repo": "mdecrevoisier/EVTX-to-MITRE-Attack",
        "commit": "474856008f037ccd42753f02a631b42690195829",
        "licence": "CC0-1.0",
        "role": "heldout",
        "include": lambda p: p.endswith(".evtx"),
    },
}


def get(url: str, tries: int = 8) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "purple-detection-lab-fetch"})
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code < 500 or i == tries - 1:  # 4xx will not fix itself
                raise
            time.sleep(min(2 ** i, 10))
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError):
            if i == tries - 1:
                raise
            time.sleep(min(2 ** i, 10))


def raw_url(src: dict, path: str) -> str:
    return f"https://raw.githubusercontent.com/{src['repo']}/{src['commit']}/{urllib.parse.quote(path)}"


def local_path(name: str, src: dict, path: str) -> Path:
    return RAW / src["role"] / name / path


def download(name: str, src: dict, path: str, git_sha: str = None) -> str:
    """Download one file (unless present) and return its sha256.

    With git_sha (pin mode), the bytes must match the git blob hash GitHub reports for
    that path at the pinned commit, so the manifest's sha256 is verified against the source.
    """
    dest = local_path(name, src, path)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        tmp.write_bytes(get(raw_url(src, path)))
        tmp.replace(dest)
    data = dest.read_bytes()
    if git_sha and hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != git_sha:
        raise SystemExit(f"{name}:{path} does not match the git blob at the pinned commit; delete it and re-run")
    return hashlib.sha256(data).hexdigest()


def pin() -> None:
    # keep other top-level keys (e.g. `benign:` written by redact_baseline.py)
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}
    manifest["sources"] = {}
    for name, src in SOURCES.items():
        tree = json.loads(get(f"https://api.github.com/repos/{src['repo']}/git/trees/{src['commit']}?recursive=1"))
        if tree.get("truncated"):
            sys.exit(f"{name}: git tree truncated, cannot pin")
        blobs = sorted((t for t in tree["tree"] if t["type"] == "blob" and src["include"](t["path"])), key=lambda t: t["path"])
        with ThreadPoolExecutor(4) as ex:
            hashes = list(ex.map(lambda t: download(name, src, t["path"], t["sha"]), blobs))
        manifest["sources"][name] = {
            "repo": src["repo"],
            "commit": src["commit"],
            "licence": src["licence"],
            "role": src["role"],
            "files": [{"path": t["path"], "size": t["size"], "sha256": h} for t, h in zip(blobs, hashes)],
        }
        print(f"{name}: pinned {len(blobs)} files")
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(yaml.safe_dump(manifest, sort_keys=False, width=200), encoding="utf-8")


def fetch() -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    bad = []
    for name, m in manifest["sources"].items():
        src = {**SOURCES[name], "commit": m["commit"], "role": m["role"]}
        with ThreadPoolExecutor(4) as ex:
            hashes = list(ex.map(lambda f: download(name, src, f["path"]), m["files"]))
        mismatched = [f"{name}:{f['path']}" for f, h in zip(m["files"], hashes) if h != f["sha256"]]
        print(f"{name}: {len(m['files']) - len(mismatched)}/{len(m['files'])} files ok")
        bad += mismatched
    if bad:
        sys.exit("sha256 mismatch (delete these local files under data/raw and re-run):\n  " + "\n  ".join(bad))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pin", action="store_true", help="rebuild data/manifest.yml from the pinned commits")
    pin() if ap.parse_args().pin else fetch()
