# Benign baselines

## `windows/runner-baseline-1.jsonl.gz`: synthetic CI-runner baseline (server, scripted admin workload, ~10 min)

This baseline was produced as pre-registered in [PREREG.md](../PREREG.md) section 6.

**The run**
- Workflow run [46289508174](https://github.com/dragonday3/purple-detection-lab/actions/runs/46289508174), started by tag `baseline-run-1`.
- The tag-push trigger was added after PREREG. Only the trigger changed; the steps are as pre-registered.
- Runner: Windows Server 2022 Datacenter 10.0.20348, image win22 20261123.376.1, Sysmon 15.22.

**What is evaluated**
- Window: 2026-11-29 17:25:40Z to 17:36:20Z (10.7 min), from `logging_enabled_utc` to `exported_utc`.
- 116,997 of 141,196 exported events fall in the window; only those are evaluated.
- Per-channel counts and every sha256 are in `data/manifest.yml` under `benign:`.
- The raw EVTX is not committed. Its hashes are in `windows/runner-baseline-1/sha256.txt` (the workflow artifact expires after 7 days).

**Workload**
- `windows/runner-baseline-1/workload.log` records every step.
- All steps succeeded except `port checks`. Test-NetConnection's ping part timed out on every pass (4 error records each). The TCP checks and the other localhost "lateral" steps (admin shares, WinRM, remote SCM/schtasks) succeeded.

**Redaction**, by `scripts/redact_baseline.py`, applied exactly as pre-registered:
- 28 distinct public IPv4 values and 2 public IPv6 values were mapped to documentation ranges.
- 21 of the 28 IPv4 values are real endpoints: GitHub, Azure, Akamai and NTP, mostly in Sysmon DNS `QueryResults` and `DestinationIp`.
- The other 7 are version strings that are also valid public IPv4 addresses (`1.0.0.0`, `2.0.0.0`, `2.5.8.0`, `3.0.0.0`, `4.0.0.0`, `6.2.0.0`, `6.2.1.0`, e.g. `Version=4.0.0.0` in .NET assembly names). They were rewritten too, because the rule matches substrings. This only matters to a rule keyed on such a version string; none of ours is.

**Checks run on the redacted file**
- No public IPv4 address remains outside the documentation ranges.
- No token or key patterns (GitHub tokens, JWTs, SAS signatures, private keys).
- Host `runnervmmklod`. Accounts: `runneradmin`, built-in service accounts, and the workload's throwaway `baseline_user`/`baseline_user2`.
