# purple-detection-lab

Detection-as-code: Sigma rules mapped to MITRE ATT&CK, converted with pySigma to
Splunk SPL, Microsoft Sentinel KQL, Elastic and QRadar AQL, and evaluated offline
against labelled attack logs (public EVTX datasets plus logs from a self-built
pentest lab).

**Status: pre-registered.** No rules or results yet. The evaluation protocol is in
[PREREG.md](PREREG.md): 13 techniques, 160 scored held-out files, true/false-positive definitions,
the dev vs held-out split, a synthetic benign baseline and a stock SigmaHQ comparison. It was
committed and pushed before any rule was written; the push date on GitHub shows the order.

## Scope and honesty notes

- Offline only: rules run over log files, not inside a SIEM. Converted queries are
  described as "converted" (Splunk, QRadar, ES|QL) or "syntax-validated" (KQL, Lucene,
  where a parser runs in CI), never as deployed.
- Held-out results are reported once, with every miss explained. Any rule change
  made after seeing held-out data is disclosed and the number re-labelled
  "after tuning". All runs, including failed or early ones, stay in the repo.

## Licensing

Code: MIT. Data: not redistributed, see [DATA_LICENSES.md](DATA_LICENSES.md).
Rules adapted from SigmaHQ keep the Detection Rule License 1.1.
