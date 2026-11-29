"""Syntax-check every generated Lucene query with luqum; writes <dir>/_validated.json.

    py -3.10 scripts/validate_lucene.py queries/lucene      # exit 1 if any query fails to parse
"""
import json
import sys
from pathlib import Path

from luqum.parser import parser

d = Path(sys.argv[1] if len(sys.argv) > 1 else "queries/lucene")
results = {}
for f in sorted(d.rglob("*.lucene")):
    rel = f.relative_to(d).with_suffix("").as_posix()
    try:
        for q in filter(None, f.read_text(encoding="utf-8").splitlines()):
            parser.parse(q)
        results[rel] = "ok"
    except Exception as e:  # luqum raises ParseError / IllegalCharacterError
        results[rel] = f"{type(e).__name__}: {e}"
(d / "_validated.json").write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
bad = [r for r, v in results.items() if v != "ok"]
print(f"Lucene syntax: {len(results) - len(bad)}/{len(results)} parse without errors")
for r in bad:
    print(f"  {r}: {results[r]}")
sys.exit(1 if bad else 0)
