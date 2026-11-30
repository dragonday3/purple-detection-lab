"""Write ATT&CK Navigator layers from the rule tags and the registered held-out run.

    py -3.10 scripts/navigator_layer.py

  layers/coverage.json           score = number of our rules tagged with the technique (sub-techniques
                                 as tagged; a parent also counts the rules tagged with its subs)
  layers/heldout_detection.json  score = our held-out detection rate (%) per parent technique, from
                                 the registered run; comment shows files detected and SigmaHQ's rate

ATT&CK version 18 (pre-v19 IDs, PREREG section 3). Open in https://mitre-attack.github.io/attack-navigator/
(Open Existing Layer -> Upload from local, or #layerURL=<raw URL>).
"""
import collections
import glob
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "layers"
NAMES = {"T1003": "OS Credential Dumping", "T1021": "Remote Services", "T1047": "Windows Management Instrumentation",
         "T1053": "Scheduled Task/Job", "T1059": "Command and Scripting Interpreter", "T1070": "Indicator Removal",
         "T1098": "Account Manipulation", "T1110": "Brute Force", "T1136": "Create Account",
         "T1543": "Create or Modify System Process", "T1547": "Boot or Logon Autostart Execution",
         "T1558": "Steal or Forge Kerberos Tickets", "T1562": "Impair Defenses"}


def base(name, description, gradient, legend):
    return {
        "name": name, "versions": {"attack": "18", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack", "description": description,
        "filters": {"platforms": ["Windows"]}, "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False, "gradient": gradient, "legendItems": legend,
        "showTacticRowBackground": False, "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False, "selectVisibleTechniques": False, "techniques": [],
    }


def rule_tags():
    """-> {rule file stem: [technique ids as tagged]} for alerting rules (correlation base rules excluded)."""
    out = {}
    for path in sorted((ROOT / "rules").rglob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            techs = [t[len("attack."):].upper() for t in (doc or {}).get("tags") or [] if t.startswith("attack.t")]
            if techs:
                out[path.stem] = techs
    return out


def coverage():
    by = collections.defaultdict(set)
    for rule, techs in rule_tags().items():
        for t in techs:
            by[t].add(rule)
            by[t.split(".")[0]].add(rule)  # parent counts its sub-technique rules too
    layer = base("purple-detection-lab: rule coverage",
                 "Score = number of our Sigma rules tagged with the technique (50 original rules, dev data only). "
                 "Coverage means a rule exists, not that it detects: see heldout_detection.json and RESULTS.md.",
                 {"colors": ["#e8f1fb", "#1f6fc5"], "minValue": 0, "maxValue": max(len(v) for v in by.values())},
                 [{"label": "rules tagged", "color": "#1f6fc5"}])
    for t, rules in sorted(by.items()):
        layer["techniques"].append({"techniqueID": t, "score": len(rules), "enabled": True, "showSubtechniques": "." not in t,
                                    "comment": "; ".join(sorted(rules)),
                                    "metadata": [{"name": "rules", "value": str(len(rules))}]})
    return layer


def heldout():
    run = json.loads(Path(sorted(glob.glob(str(ROOT / "results/runs/*Z-registered/run.json")))[0]).read_text(encoding="utf-8"))
    own = run["summary"]["heldout-own"]["per_technique"]
    sq = run["summary"]["heldout-sigmahq"]["per_technique"]
    layer = base("purple-detection-lab: held-out detection rate",
                 "Score = % of held-out files (public EVTX-to-MITRE-Attack dataset, 160 files) our rules detected per "
                 "parent technique, from the pre-registered run 20261130T131359Z-registered. Comment: SigmaHQ 794-rule rate.",
                 {"colors": ["#f8d7d3", "#fbe9a8", "#bfe3b4"], "minValue": 0, "maxValue": 100},
                 [{"label": "0% detected", "color": "#f8d7d3"}, {"label": "100% detected", "color": "#bfe3b4"}])
    for t in sorted(own):
        d, n = own[t]["detected"], own[t]["scored"]
        s = sq[t]["detected"]
        layer["techniques"].append({"techniqueID": t, "score": round(100 * d / n), "enabled": True, "showSubtechniques": False,
                                    "comment": f"ours {d}/{n} ({100 * d / n:.0f}%); SigmaHQ {s}/{n} ({100 * s / n:.0f}%)",
                                    "metadata": [{"name": "ours", "value": f"{d}/{n}"}, {"name": "SigmaHQ (794 rules)", "value": f"{s}/{n}"}]})
    return layer


def main():
    OUT.mkdir(exist_ok=True)
    for name, layer in (("coverage", coverage()), ("heldout_detection", heldout())):
        (OUT / f"{name}.json").write_text(json.dumps(layer, indent=1) + "\n", encoding="utf-8")
        print(f"layers/{name}.json: {len(layer['techniques'])} techniques")


if __name__ == "__main__":
    main()
