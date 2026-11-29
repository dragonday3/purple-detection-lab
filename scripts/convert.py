"""Convert every rule under rules/ to SIEM query languages and record what converted.

    py -3.10 scripts/convert.py                       # splunk, kql, lucene, esql   (.venv)
    .venv-qradar/Scripts/python scripts/convert.py --targets qradar               (.venv-qradar)
    py -3.10 scripts/convert.py --report              # write queries/README.md from all status files

Outputs queries/<target>/<rule path>.<ext> and queries/<target>/_status.json ({rule: "ok" | error}).
Wording (PREREG section 5): Splunk SPL, QRadar AQL and ES|QL are "converted"; KQL and Lucene are
"syntax-validated" only for queries that pass the parser step in CI (tools/kql-validate, luqum).
"""
import argparse
import json
import re
import sys
from pathlib import Path

from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "queries"
KQL_LITERAL_STAR = re.compile(r'(startswith|endswith|contains|has|==)(_cs)?\s+"[^"]*\*[^"]*"')


def targets():
    """name -> (extension, factory returning a backend). Imports stay lazy: each venv has only its own."""
    def splunk():
        from sigma.backends.splunk import SplunkBackend
        from sigma.pipelines.splunk import splunk_windows_pipeline
        return SplunkBackend(splunk_windows_pipeline())

    def kql(service=None):
        # Sentinel: ASIM normalised tables first; else the Log Analytics tables Sentinel keeps raw
        # Windows events in (azure_monitor pipeline; the Security log forced to SecurityEvent).
        from sigma.backends.kusto import KustoBackend
        from sigma.pipelines.azuremonitor import azure_monitor_pipeline
        from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
        # Security-log rules go to SecurityEvent only: ASIM would remap e.g. 4656 handle requests
        # onto imRegistry and lose their meaning.
        if service == "security":
            return [("azure_monitor SecurityEvent", lambda: KustoBackend(azure_monitor_pipeline(query_table="SecurityEvent")))]
        return [("sentinel_asim", lambda: KustoBackend(sentinel_asim_pipeline())),
                ("azure_monitor", lambda: KustoBackend(azure_monitor_pipeline()))]

    def lucene():
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.pipelines.elasticsearch.windows import ecs_windows
        return LuceneBackend(ecs_windows())

    def esql():
        from sigma.backends.elasticsearch import ESQLBackend
        from sigma.pipelines.elasticsearch.windows import ecs_windows
        return ESQLBackend(ecs_windows())  # the CLI's pipeline check is not applied in the Python API

    def qradar():
        from sigma.backends.QRadarAQL import QRadarAQLBackend
        from sigma.pipelines.QRadarAQL import QRadarAQL_fields_pipeline
        return QRadarAQLBackend(QRadarAQL_fields_pipeline())

    return {"splunk": (".spl", splunk), "kql": (".kql", kql), "lucene": (".lucene", lucene),
            "esql": (".esql", esql), "qradar": (".aql", qradar)}


def convert(names):
    rules = sorted((ROOT / "rules").rglob("*.yml"))
    for name in names:
        ext, factory = targets()[name]
        status = {}
        for path in rules:
            rel = path.relative_to(ROOT / "rules").with_suffix("")
            dest = OUT / name / rel.with_suffix(ext)
            text = path.read_text(encoding="utf-8")
            if name == "kql":
                chain = factory(SigmaCollection.from_yaml(text).rules[0].logsource.service)
            else:
                chain = [(None, factory)]
            dest.unlink(missing_ok=True)
            for label, make in chain:
                try:
                    queries = make().convert(SigmaCollection.from_yaml(text))
                    if not queries:
                        raise ValueError("backend returned no query")
                    if name == "kql" and any(KQL_LITERAL_STAR.search(str(q)) for q in queries):
                        # seen with ASIM on registry rules: contains -> endswith "...*", which KQL
                        # matches literally, so the query could never fire
                        raise ValueError("pipeline left a literal * inside a KQL string match")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text("\n".join(str(q) for q in queries) + "\n", encoding="utf-8")
                    status[rel.as_posix()] = "ok" + (f" ({label})" if label else "")
                    break
                except Exception as e:  # recorded per rule, never silent; the last attempt's error is kept
                    status[rel.as_posix()] = f"{type(e).__name__}: {str(e).splitlines()[0][:200]}"
        (OUT / name).mkdir(parents=True, exist_ok=True)
        (OUT / name / "_status.json").write_text(json.dumps(status, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        ok = sum(v.startswith("ok") for v in status.values())
        print(f"{name}: {ok}/{len(status)} converted")


def report():
    names = ["splunk", "kql", "lucene", "esql", "qradar"]
    status = {n: json.loads((OUT / n / "_status.json").read_text(encoding="utf-8")) for n in names if (OUT / n / "_status.json").exists()}
    validated = {}
    for n in ("kql", "lucene"):
        p = OUT / n / "_validated.json"  # written by the CI parser step
        if p.exists():
            validated[n] = json.loads(p.read_text(encoding="utf-8"))
    rules = sorted({r for s in status.values() for r in s})
    head = {"splunk": "Splunk SPL", "kql": "Sentinel KQL", "lucene": "Elastic Lucene", "esql": "Elastic ES|QL", "qradar": "QRadar AQL"}
    lines = ["# Converted queries", "",
             "Generated by `scripts/convert.py` from `rules/`; do not edit. Splunk SPL, QRadar AQL and ES|QL are",
             "**converted** (no parser run). KQL and Lucene are **syntax-validated** where the CI parser step passed",
             "(`tools/kql-validate`, Microsoft Kusto.Language; `luqum` for Lucene); syntax only, not run against a SIEM.",
             "KQL uses the Sentinel ASIM pipeline where it applies, else azure_monitor (SecurityEvent for the Security",
             "log); the pipeline used per rule is in `kql/_status.json`. A KQL query with a literal `*` inside a",
             "string match is counted as a failure (it could never match).",
             "The three brute-force correlations use fixed 5-minute bins in Splunk and ES|QL (backend output), but",
             "a sliding 5-minute window in the offline evaluator, so counts near a bin edge can differ.", "",
             "| Target | Converted | Syntax-validated |", "|---|---|---|"]
    for n, s in status.items():
        ok = sum(v.startswith("ok") for v in s.values())
        val = validated.get(n)
        vtxt = f"{sum(v == 'ok' for v in val.values())}/{ok}" if val is not None else ("n/a" if n not in ("kql", "lucene") else "not run")
        lines.append(f"| {head[n]} | {ok}/{len(s)} | {vtxt} |")
    lines += ["", "Failures (rule: reason):", ""]
    fails = [f"- `{r}` ({head[n]}): {s[r]}" for n, s in status.items() for r in rules if not s.get(r, "missing").startswith("ok")]
    fails += [f"- `{r}` ({head[n]} parser): {v[r]}" for n, v in validated.items() for r in sorted(v) if v[r] != "ok"]
    lines += fails or ["- none"]
    (OUT / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(line for line in lines if line.startswith("|")))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--targets", default="splunk,kql,lucene,esql")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    report() if a.report else convert(a.targets.split(","))
