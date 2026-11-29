# Data sources and licences

No third-party log data is committed to this repository. A fetch script
(`scripts/fetch_data.py`, Phase 1, not yet written) will download each file at a
pinned commit and check its sha256 against `data/manifest.yml`. Licences below
were read from each repository's GitHub metadata on 2026-11-29 and will be
re-checked against the LICENSE file at the pinned commit when the manifest is
written.

| Source | Licence | Role | Notes |
|---|---|---|---|
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | dev | Fetched per file; the full repo is ~830 MB and is never cloned. |
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | dev | Fetched at run time only, never redistributed here. |
| [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | CC0-1.0 | held-out | Different author and lab from the dev sets. |
| [splunk/attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | reserve | Used only to fill technique or benign-data gaps. |
| Own pentest lab logs (Docker lab, sibling project) | own | held-out + benign baseline | Lab-only container IPs. The seeded lab credential is replaced with `<REDACTED_LAB_CRED>` before commit. |

## Code and rule licences

- Code in this repository: MIT (see `LICENSE`).
- Any Sigma rule adapted from [SigmaHQ](https://github.com/SigmaHQ/sigma) stays
  under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
  keeps its original author and id/reference, and is listed in `NOTICE`.
