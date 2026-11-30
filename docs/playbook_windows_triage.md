# SOC triage playbook: Windows alerts from this rule set

For L1/L2 analysts handling alerts from the 50 rules in `rules/windows/`. The converted queries for
each rule are in `queries/<siem>/windows/<technique>/<rule>`.

Where this playbook says a benign cause was "seen", it was observed in this project's own data:
the synthetic CI-runner baseline ([RESULTS.md](../RESULTS.md)) and the hunts in [`hunts/`](../hunts).
Everything else is general guidance. This playbook has not been exercised in a production SOC.

The Linux/container lab-chain playbook is added with those rules in Phase 5.

## 1. Common workflow (every alert)

| Step | What to do | Done when |
|---|---|---|
| 1. Validate | Open the raw event behind the alert. Check host, user, process, command line and time. | You can say what happened in one sentence. |
| 2. Scope the identity | Who is the subject account (human, service, machine `$`)? Logon type and source: 4624 for the same LogonId, or Sysmon ProcessGuid. | Account owner and source host known. |
| 3. Scope the host | Process tree ±15 min (Sysmon 1 / 4688 by ParentProcessGuid / NewProcessId). Network connections (Sysmon 3). Files written (Sysmon 11). | Parent chain back to explorer, services or a remote session. |
| 4. Check the baseline | Has this host, user and parent → child pair been seen before? Use the H2-style stack over 30 days. Is there a change ticket? | Novel or known. |
| 5. Decide | **TP**: malicious. **Benign TP**: real activity, authorised (admin, scanner, red team). **FP**: the rule matched something it should not have. | Closure code + one-line reason. |
| 6. Escalate / contain | Use the escalation column per family below. If L1 can't decide within the SLA, escalate to L2. | Ticket updated with evidence. |

Severity comes from the rule's `level`, and the SLA for first response depends on it:

| Level | SLA (first response) |
|---|---|
| high | 15 min |
| medium | 1 h |
| low | 4 h, or batch review |

Raise severity one step if any of these hold:
- the host is a domain controller, an identity server, or a backup or management server;
- the account is privileged;
- two or more families alert on the same host within 1 h.

**Evidence to attach on escalation:**
- raw events;
- the process tree;
- the account's logon sessions (4624/4634, source IP);
- related alerts in ±1 h;
- the host's role and owner.

## 2. Alert families

### 2.1 LSASS / credential dumping (T1003)

**Rules:**
- `lsass_memory_access_sysmon`
- `lsass_handle_request_security`
- `credential_dump_commandline`
- `credential_dump_powershell`
- `sam_registry_handle_security`
- `dcsync_replication_request`

**What it means:** a process read LSASS memory, a SAM hive or NTDS, or a non-DC account requested
directory replication. These are credential theft.

**Triage questions:**
- Which process? Use the H1 stack: is this (process, GrantedAccess) pair rare in your estate?
- Is it signed, and from where (`C:\Users\…`, `\Temp\`)?
- Did a dump file appear (Sysmon 11 `*.dmp`; comsvcs `MiniDump`)?
- For DCSync, is the subject an Entra/AAD Connect `MSOL_*` account (benign TP) or a user?

**Known benign:**
- EDR/AV agents, backup agents, Task Manager "Create dump file" used by support;
- seen on dev, ignored by the rule because there is no VM_READ: svchost, VBoxService and the
  Azure guest agent at `0x1000`/`0x1400`;
- seen on dev, **matched** by `lsass_memory_access_sysmon`: the Azure guest agent
  `C:\WindowsAzure\GuestAgent_*\CollectGuestLogs.exe` at `0x1410` (6 events in 4 files, hunt H1).
  Close it as benign on Azure VMs and request an allow-list entry.

**TP indicators:**
- `mimikatz`, `procdump -ma lsass`, `comsvcs.dll MiniDump`, `ppldump`, `dumpert`, Python dumpers;
- VM_READ access from a process seen on 1–2 hosts;
- DCSync from a workstation IP.

**Escalate:** always (high).

**Contain:**
- isolate the host;
- reset passwords for every account with a session on the host;
- if DCSync: krbtgt double reset; assume the domain is compromised.

### 2.2 Directory and account manipulation (T1098)

**Rules:**
- `privileged_group_member_added`
- `ad_sensitive_attribute_modified`
- `ad_acl_abuse_rights_granted`
- `account_security_change`
- `rid_hijack_registry`

**What it means:** privilege was added, rights were granted on AD objects, or account properties
were changed in ways attackers use for persistence.

**Triage questions:**
- Who made the change, from which host and logon?
- Is there a change ticket?
- For group adds: which group, which member, was the member created recently (4720)?
- For 5136/4662: which attribute — SPN, msDS-KeyCredentialLink, delegation, AdminSDHolder?

**Known benign:**
- approved onboarding;
- Windows Hello for Business writing msDS-KeyCredentialLink;
- seen in baseline: 4724 logged when an admin creates a user with a password (account
  `account_security_change`, 2 events).

**TP indicators:**
- change by a non-admin or by a recently created account;
- DCSync rights granted (WRITE_DAC on the domain root);
- SPN added to a user account (targeted Kerberoasting);
- Guest RID changed.

**Escalate:** high for domain-level changes, medium for local groups.

**Contain:** revert the change, disable the actor account, review the actor's other changes in
±24 h.

### 2.3 Account creation (T1136)

**Rules:**
- `user_account_created`
- `hidden_or_computer_like_account_created`
- `net_user_add_commandline`
- `local_account_created_registry`

**Triage questions:**
- Who created it, and is the name convention-compliant?
- Hidden `$` suffix?
- Added to a group within minutes (2.2)?
- Used for logon since (4624 for the new name)?

**Known benign:**
- helpdesk provisioning;
- seen in baseline: the workload's `net user /add` and New-LocalUser for its two test users.
  Low/medium alerts, 2–8 events per rule across Security, Sysmon and the registry.

**TP indicators:**
- a `$`-suffixed user;
- computer account (4741) created by a user (RBCD/relay prep);
- creation on a server with no ticket;
- immediate admin group membership.

**Escalate:** medium; high for hidden or `$` accounts.

### 2.4 Lateral movement and remote execution (T1021, T1047)

**Rules:**
- `admin_share_access_remote`
- `remote_exec_named_pipes`
- `rdp_remote_interactive_logon`
- `winrm_remote_shell_child`
- `dcom_mmc_child_process`
- `wmiprvse_spawns_shell`
- `wmic_remote_process_create`

**What it means:** a remote host reached this one through SMB admin shares, service/task RPC pipes,
RDP, WinRM, DCOM or WMI, and ran something.

**Triage questions:**
- Source IP/host. Is it an admin jump host or a management server?
- Which account, and does it normally administer this host?
- What ran (child process, service, task)?
- Did the same source touch other hosts in the last hour (spread)?

**Known benign:**
- management tools, PsExec by IT, SCCM, monitoring;
- seen in baseline: WinRM `Invoke-Command` (`wsmprovhost → hostname.exe`, 44 events) and WMI
  process create (`wmiprvse → cmd`) from admin scripts (H2).
- Loopback access is already excluded from the SMB rules.

**TP indicators:**
- source is a workstation;
- account is unusual for the target;
- `PSEXESVC` or random service names;
- `cmd /Q /c … 1> \\127.0.0.1\ADMIN$\…` (wmiexec/smbexec);
- several hosts in a short time.

**Escalate:** medium; high if the source is a user workstation or more than one target.

**Contain:**
- block the source host;
- reset the account;
- hunt the same source across the estate.

### 2.5 Scheduled tasks (T1053.005)

**Rules:**
- `scheduled_task_suspicious_action`
- `schtasks_create_commandline`

**Triage questions:**
- Who created or updated the task? **Start here (H3).**
  - Machine account `HOST$` updating a `\Microsoft\Windows\…` task is OS maintenance.
  - A user or service account is a lead.
- What does `<Command>` run, and from where?
- Remote creation (`/s`, ATSVC pipe, 5145)?

**Known benign:**
- **Seen in baseline:** Windows Defender platform tasks updated by the machine account, with
  action `C:\ProgramData\Microsoft\Windows Defender\Platform\…\MpCmdRun.exe` (6 of 8 benign alerts).
  Close as FP.
- Per-user OneDrive update tasks created by the user.
- Admin maintenance tasks with a ticket.

**TP indicators:**
- random task names;
- action in `\Users\Public\`, `\Temp\`, `\AppData\`;
- a `\Microsoft\Windows\` task created or changed by a user (masquerading, e.g. `EventCacheManager`
  on dev);
- a hidden PowerShell action that decodes a payload stored in the registry
  (`-W hidden -c IEX(… FromBase64String((gp HKLM:\…).…))`, the Empire tasks seen on dev);
- remote creation followed by quick deletion (4698 → 4699, atexec).

**Escalate:** medium; high if the action runs a LOLBin from a writable path or the task was
created remotely.

### 2.6 Services (T1543.003)

**Rules:**
- `service_install_suspicious_path_system`
- `service_install_suspicious_path_security`
- `sc_create_or_config_binpath`
- `service_imagepath_modified_registry`

**Triage questions:**
- Service name: random 8-character or known product?
- ImagePath: `%COMSPEC%`, `cmd /c`, PowerShell, `\\127.0.0.1\ADMIN$`, `\Temp\`?
- Installed by which account and from which session (remote 4624 type 3 just before)?

**Known benign:**
- installers;
- `sc create` by admins — seen in baseline (2 events).

**TP indicators:**
- PsExec, Impacket (`%COMSPEC% /Q /c echo … > \\127.0.0.1\ADMIN$\__…`) or Metasploit (random name,
  PowerShell payload);
- an existing service's binPath changed to a new binary.

**Escalate:** high for PowerShell/cmd payload services; medium otherwise.

### 2.7 PowerShell (T1059.001)

**Rules:**
- `powershell_encoded_command`
- `powershell_scriptblock_offensive`

**Triage questions:**
- Decode the `-EncodedCommand` (Base64, UTF-16LE). What does it do?
- Parent process: Office, browser, wmiprvse or services means high. An admin console or a
  management agent is lower.
- Is there a 4104 script block for the same time?

**Known benign:**
- management agents and installers passing encoded scripts;
- seen in baseline: a benign `-EncodedCommand` run in every loop pass (44 events across Sysmon 1
  and 4688).

**TP indicators:**
- decoded content with download cradles (`DownloadString`, `IEX`), reflection, `VirtualAlloc`;
- hidden window flags (`-w hidden -nop`) from a non-admin parent.

**Escalate:** medium; high if the decoded payload downloads or injects.

### 2.8 Indicator removal and defense impairment (T1070, T1562)

**Rules:**
- `security_log_cleared`
- `event_log_cleared_system`
- `log_clear_commandline`
- `logging_or_firewall_tampering_commandline`
- `logging_tampering_registry`
- `logging_tampering_registry_security`
- `logging_tampering_powershell`
- `audit_policy_or_eventlog_tampering_security`
- `defender_tampering_commandline`
- `defender_tampering_scriptblock`

**What it means:** someone cleared logs, disabled logging or auditing, opened or turned off the
firewall, or weakened Defender. This is usually done right before or after other activity.

**Triage questions:**
- What was disabled, and by whom?
- What happened on the host in the 30 min before (the tampering often hides it)?
- Was the setting restored?

**Known benign:**
- GPO or hardening changes;
- build servers adding Defender exclusions — seen in baseline (exclusion add/remove, 2 events);
- 1100 on a normal shutdown.

**TP indicators:**
- 1102 or 104 outside maintenance windows;
- `MiniNt` key;
- EventLog service disabled;
- 4688 command-line logging turned off;
- Defender real-time protection disabled by a non-admin or from a script;
- exclusions for `C:\Users\…` or `\Temp\`.

**Escalate:** high (assume other activity was hidden); collect what logs remain plus EDR telemetry.

### 2.9 Brute force and Kerberos attacks (T1110, T1558)

**Rules:**
- `failed_logon_burst`
- `kerberos_preauth_failure_burst`
- `ntlm_validation_failure_burst`
- `kerberoasting_rc4_service_ticket`
- `asrep_roasting_no_preauth`
- `kerberos_ticket_tool_commandline`

**Triage questions:**
- Source IP and the number of distinct target accounts:
  - one account with many tries is brute force;
  - many accounts with few tries each is spraying.
- Any success (4624/4768 status 0) from the same source after the failures?
- For Kerberoasting: the service accounts requested, and whether the client normally uses RC4.

**Known benign:**
- services with stale passwords;
- devices after a password change;
- legacy RC4-only applications.

**TP indicators:**
- spraying across many users;
- a success after failures;
- RC4 TGS requests for many SPNs from one workstation;
- AS-REP for accounts with pre-auth disabled;
- Rubeus or Impacket names on command lines.

**Escalate:**
- medium for failures only;
- high on a success after failures, or on roasting of privileged service accounts. In that case,
  reset those service account passwords.

### 2.10 Autostart persistence (T1547)

**Rules:**
- `autorun_registry_modified`
- `autorun_registry_modified_security`
- `autorun_registry_commandline`
- `startup_folder_file_created`

**Triage questions:**
- What value or file was written, and does it point to a signed binary in Program Files or to
  user-writable paths?
- Which process wrote it: an installer, or cmd/reg/powershell?

**Known benign:**
- software updaters;
- seen in baseline: a Run key added and removed by the admin workload (1 event).

**TP indicators:**
- a Run value pointing to `\AppData\`, `\Temp\` or `\Users\Public\`;
- a Winlogon `Shell`/`Userinit` change;
- a Startup-folder file written by `mstsc.exe` (tsclient drop) or by a script host.

**Escalate:** medium; high for Winlogon changes or an unsigned target.

## 3. Closure codes

| Code | Use when | Required note |
|---|---|---|
| TP | malicious or unauthorised | incident ticket number |
| Benign TP | real activity, authorised (admin, scanner, red team) | approver or ticket |
| FP | the rule matched something outside its intent (e.g. Defender task updates for 2.5) | the pattern, sent to detection engineering as a tuning request |

Tuning requests change rules. In this repo, any rule change after the registered run is evaluated
as a new, labelled "after tuning" run (PREREG section 8). The registered numbers are never
overwritten.
