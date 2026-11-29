"""Turn the benign-baseline workflow artifact into the committed, redacted JSONL (PREREG.md section 6).

    py -3.10 scripts/redact_baseline.py data/raw/benign/<run>   # unzipped workflow artifact

Steps, all fixed in PREREG before the run:
  1. check every file against the artifact's sha256.txt;
  2. flatten each EVTX with normalize.flatten_evtx;
  3. keep events with logging_enabled_utc <= _time <= exported_utc (from env.txt);
  4. in every string field, replace each public IPv4 (consistently) with an address from
     192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and each public IPv6 with 2001:db8::N;
     IPv4-mapped IPv6 keeps its ::ffff: prefix. Private/loopback/link-local/multicast are kept;
  5. write baseline/windows/<run>.jsonl.gz and record raw/kept/written counts per channel, the
     replacement counts per field and every sha256 under `benign:` in data/manifest.yml.
"""
import collections
import gzip
import hashlib
import ipaddress
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml
from evtx import PyEvtxParser

sys.path.insert(0, str(Path(__file__).resolve().parent))
from normalize import flatten_evtx  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "data" / "manifest.yml"
V4_POOL = [f"{net}.{i}" for net in ("192.0.2", "198.51.100", "203.0.113") for i in range(1, 255)]  # 762
V4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
V6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?::\d{1,3}(?:\.\d{1,3}){3})?(?![0-9A-Za-z:.])")


def ts(s: str) -> datetime:
    """ISO time with up to 9 fractional digits (EVTX, .NET 'o') -> aware datetime."""
    s = s.strip().replace("Z", "+00:00")
    m = re.match(r"(.*?\.\d{1,6})\d*(.*)", s)
    return datetime.fromisoformat(m.group(1) + m.group(2) if m else s)


def public(ip) -> bool:
    return ip.is_global and not ip.is_multicast  # Python counts some multicast as global


class Redactor:
    def __init__(self):
        self.v4, self.v6 = {}, {}
        self.fields = collections.Counter()

    def _v4(self, a: str) -> str:
        if a not in self.v4:
            if len(self.v4) == len(V4_POOL):
                sys.exit("more than 762 distinct public IPv4 addresses: stop and disclose (PREREG section 6)")
            self.v4[a] = V4_POOL[len(self.v4)]
        return self.v4[a]

    def _sub4(self, m):
        try:
            ip = ipaddress.IPv4Address(m.group(0))
        except ValueError:
            return m.group(0)  # e.g. a version string such as 10.0.20348.1
        return self._v4(str(ip)) if public(ip) else m.group(0)

    def _sub6(self, m):
        try:
            ip = ipaddress.IPv6Address(m.group(0))
        except ValueError:
            return m.group(0)  # times, MAC addresses, other colon text
        if ip.ipv4_mapped:
            v4 = ip.ipv4_mapped
            return "::ffff:" + self._v4(str(v4)) if public(v4) else m.group(0)
        if not public(ip):
            return m.group(0)
        if str(ip) not in self.v6:
            self.v6[str(ip)] = f"2001:db8::{len(self.v6) + 1:x}"
        return self.v6[str(ip)]

    def __call__(self, field: str, v: str) -> str:
        out = V4.sub(self._sub4, V6.sub(self._sub6, v))  # v6 first: handles ::ffff:a.b.c.d whole if ("." in v or ":" in v) else v
        if out != v:
            self.fields[field] += 1
        return out


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    art = Path(sys.argv[1]).resolve()
    run = art.name
    expected = dict(reversed(line.split("  ", 1)) for line in (art / "sha256.txt").read_text(encoding="utf-8-sig").split("\n") if line.strip())
    for name, h in expected.items():
        if sha256(art / name.strip()) != h.strip().lower():
            sys.exit(f"sha256 mismatch: {name}")
    env = dict(line.split("=", 1) for line in (art / "env.txt").read_text(encoding="utf-8-sig").splitlines() if "=" in line)
    lo, hi = ts(env["logging_enabled_utc"]), ts(env["exported_utc"])

    red = Redactor()
    counts = {}
    out = ROOT / "baseline" / "windows" / f"{run}.jsonl.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="\n") as fh:
        for evtx in sorted(art.glob("*.evtx")):
            raw = kept = 0
            for rec in PyEvtxParser(str(evtx)).records_json():
                raw += 1
                e = flatten_evtx(json.loads(rec["data"]))
                if not e.get("_time") or not lo <= ts(e["_time"]) <= hi:
                    continue
                kept += 1
                e = {k: red(k, v) if isinstance(v, str) else v for k, v in e.items()}
                e["_file"] = f"benign/{run}/{evtx.name}"
                fh.write(json.dumps(e, default=str) + "\n")
            counts[evtx.name] = {"raw_events": raw, "in_window": kept, "written": kept}
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest.setdefault("benign", {})[run] = {
        "label": "synthetic CI-runner baseline (server, scripted admin workload, ~10 min)",
        "window_utc": [env["logging_enabled_utc"], env["exported_utc"]],
        "window_minutes": round((hi - lo).total_seconds() / 60, 1),
        "env": env,
        "raw_sha256": {k.strip(): v.strip().lower() for k, v in expected.items()},
        "events": counts,
        "redaction": {"public_ipv4": len(red.v4), "public_ipv6": len(red.v6), "fields_changed": dict(red.fields)},
        "jsonl": {"path": out.relative_to(ROOT).as_posix(), "sha256": sha256(out)},
    }
    MANIFEST.write_text(yaml.safe_dump(manifest, sort_keys=False, width=200), encoding="utf-8")
    print(f"{run}: {sum(c['in_window'] for c in counts.values())}/{sum(c['raw_events'] for c in counts.values())} events in window; "
          f"{len(red.v4)} public IPv4, {len(red.v6)} public IPv6 redacted; fields: {dict(red.fields)}")


def _selftest():
    r = Redactor()
    assert r("a", "conn 8.8.8.8:443 from 10.0.0.4") == "conn 192.0.2.1:443 from 10.0.0.4"
    assert r("a", "again 8.8.8.8") == "again 192.0.2.1"  # consistent
    assert r("a", "ver 10.0.20348.1 and 999.1.1.1") == "ver 10.0.20348.1 and 999.1.1.1"
    assert r("b", "::ffff:1.1.1.1;fe80::1;2606:4700::1111;17:25:26") == "::ffff:192.0.2.2;fe80::1;2001:db8::1;17:25:26"
    assert r("c", "127.0.0.1 ::1 169.254.1.1 224.0.0.251") == "127.0.0.1 ::1 169.254.1.1 224.0.0.251"
    assert ts("2026-11-29T17:28:00.1234567Z") < ts("2026-11-29T17:28:00.123457Z")
    print("selftest ok")


if __name__ == "__main__":
    _selftest() if sys.argv[1:] == ["--selftest"] else main()
