# AD Attack → Detect Lab

Home lab where I attack my own Active Directory domain from Kali, check what Wazuh actually sees, write a detection for the gap, and retest it.

**Status:** stage 1 (lab build) done · stage 2 (attacks): 4 done (spraying, Kerberoasting, DCSync, honeytokens) · stage 3 (packaging) in progress.

## Detections

| # | Technique | MITRE | Out-of-the-box Wazuh | My rule | Retest |
|---|---|---|---|---|---|
| 0 | Bulk account creation | [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | ~990 separate level-8 alerts, no correlation | [`100130`](rules/local_rules.xml) | 25 accounts → 1 alert |
| 1 | Password spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | ~1,970 separate level-5 alerts, brute-force rule silent | [`100140`](rules/local_rules.xml) | 123 alerts → 1 (after adding `ignore`) |
| 2 | Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | events received & decoded, but stock rule `92651` downgrades remote 4769 to **level 0** → no alert | [`100150`](rules/local_rules.xml) | 0 alerts → 49 (level 12) |
| 3 | DCSync | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | no stock rule matches 4662 at all — thousands of replication events received, **0 alerts** | [`100160`](rules/local_rules.xml) + [`100161`](rules/local_rules.xml) | ~1,800 level-3 events → **1** level-13 alert |
| 4 | Honeytoken — decoy SPN | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Kerberoast pulls the decoy too; behavioural `100150` fires on all ~50 SPNs | [`100170`](rules/local_rules.xml) | **1** level-14 alert (decoy only), names the attacker |
| 4 | Honeytoken — decoy admin | [T1078](https://attack.mitre.org/techniques/T1078/) | failed logon to the decoy is lost in generic 4625 noise | [`100180`](rules/local_rules.xml) | **1** level-14 alert, names the attacker |
| 4 | Ghost SPN (SPN change) | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | **5136 never generated** — a GPO forced the audit subcategory to No Auditing | [`100190`](rules/local_rules.xml) | **1** level-14 alert after fixing the GPO |

Write-ups: [`attacks/`](attacks/) — [DCSync](attacks/03-dcsync.md), [Honeytokens](attacks/04-honeytokens.md).

Rules: [`rules/local_rules.xml`](rules/local_rules.xml) · Sigma: [`rules/sigma/`](rules/sigma/) · Screenshots: [`images/`](images/)

**Sigma version of `100140`:** [`password_spraying_same_source.yml`](rules/sigma/password_spraying_same_source.yml) — a base rule for 4625 plus a `value_count` correlation (8+ distinct `TargetUserName` per `IpAddress` in 1 minute). Validated with pySigma 2.2.0 (0 issues). Converted to Splunk it becomes:

```
EventID=4625
| bin _time span=1m
| stats dc(TargetUserName) as value_count by _time IpAddress
| search value_count >= 8
```

Wazuh `ignore="300"` (one alert per spray) has no equivalent in the Sigma correlation spec, so suppression has to be set in the SIEM that runs the converted rule.

![Rule 100140: 123 alerts without ignore, 1 alert with it](images/spray-100140-histogram-123-to-1.png)

## Lab (built 22.11.2026)

| VM | Role | Network |
|---|---|---|
| DC01 — Windows Server 2022 | Domain controller + DNS for `lab.local` | 10.10.10.10 (static) |
| WS01 — Windows 11 Enterprise | Domain-joined workstation | DHCP, DNS → DC01 |
| Wazuh 4.14.10 | SIEM (manager, indexer, dashboard) | 10.10.10.5 (ADLab) + home LAN for the dashboard |
| Kali | Attacker | 10.10.10.6 (ADLab) |

- Isolated VirtualBox NAT network `ADLab` (10.10.10.0/24): the vulnerable domain is not on my home LAN.
- Audit via a dedicated GPO `LAB-Audit-Policy` (not Default Domain Policy): 8 advanced audit subcategories (Kerberos 4768/4769, credential validation 4776, logon 4624/4625, account and group management, DS access 4662, process creation 4688 with command line).
- Sysmon (SwiftOnSecurity config) + Wazuh agent on DC01 and WS01, own agent group `ad`.
- BadBlood (code reviewed before running, SHA-256 pinned, LAPS binaries signed by Microsoft): 993 users, 247 groups, 51 computers, 50 accounts with SPNs, 72 without Kerberos pre-auth.

## What I found while building it

- **Blind spot (Kerberoasting):** the DC logs every 4769 and Wazuh *receives and decodes all of them* (confirmed via `logall_json` → archives) — yet no alert fires. Root cause is not a missing rule: a stock Wazuh rule (`92651`, level 0) matches any successful **remote** 4769 and silences it to level 0, below the alert threshold. So the attack hides because a built-in rule actively masks it. My rule `100150` re-escalates RC4 service tickets (`0x17`), excluding machine accounts (`$`) and `krbtgt`, back to level 12.
- **Blind spot (DCSync):** a non-DC account with replication rights (a common misconfiguration) ran `secretsdump` and pulled every NTLM hash, including `krbtgt`, without touching LSASS. The DC logged 5,000+ 4662 replication events and Wazuh received them all, but **no stock rule matches 4662** (the only one is FortiMail `44662`) → 0 alerts. `100160` (level 3) flags any replication by a non-`$` account; `100161` (level 13) escalates a burst to one alert. Stock rule `92652` did flag the attacker's NTLM logons as *possible pass-the-hash* (level 6) — it saw the login, not the replication.
- **Honeytokens (identity vs behaviour):** a decoy SPN account (`svc_sql_honey`) and a decoy admin (`backup_admin`) turn detection around — nothing legitimate touches them, so any touch is an attack. Where the behavioural Kerberoast rule `100150` fired on all ~50 SPNs in the domain, the honey SPN `100170` fired **once**, on the decoy, naming the attacker's IP. Near-zero false positives, and it answers *who*.
- **Blind spot (Ghost SPN) — a GPO silently killed the audit:** detecting an SPN added to a normal account (`100190`) needs event 5136, which never appeared even with the SACL in place. Root cause: the `LAB-Audit-Policy` GPO sets `SCENoApplyLegacyAuditPolicy=1`, making its `audit.csv` authoritative — and "Directory Service Changes" wasn't in it, so every `gpupdate` reset the subcategory to No Auditing. `auditpol /set` worked for seconds, then was reverted; `auditpol /get` even reported `Success` transiently. The rule was never the problem — the telemetry it depended on didn't exist. Fixed by adding the subcategory to the GPO.
- **No correlation:** BadBlood created ~990 accounts in 5 minutes → 990 separate alerts, none of them saying "this is unusual". → rule `100130`.
- **Noise:** most 4624 / 4769 events are the DC's own machine account (`DC01$`); detections must exclude `$` accounts and `krbtgt`.
- **Host problem:** VMs hung (Windows 11 setup stuck at 51%, a live snapshot froze). Root cause in `VBox.log`: `fall back to NEM: AMD-V is not available` — VBS / Windows Hello Enhanced Sign-in Security on the host kept Hyper-V running. `hypervisorlaunchtype off` alone was not enough; VBS had to be disabled too.

## Lessons so far

- A correlation rule without a cooldown (`ignore`) becomes a noise source itself — `100130`, `100140`, and DCSync's `100160` all fired thousands of times for one attack.
- But don't apply that cooldown blindly: for DCSync a single replication by a non-DC account is already malicious, so the per-event rule stays active (it catches a stealthy krbtgt-only dump) and only the bulk escalation (`100161`) is throttled. Spraying needs correlation because one failed login is benign; DCSync does not.
- Spraying is the mirror image of brute force: one failure on many accounts instead of many failures on one. A rule built for one is blind to the other.
- `same_field` on a nested `win.eventdata.*` field does not always group events in the correlation engine — it worked for `ipAddress` (`100140`) but not for `subjectUserName` (`100161`). Verify grouping per field, don't assume.
- A detection rule is only as good as the telemetry under it. `100190` was syntactically perfect and still caught nothing, because a GPO was forcing the audit subcategory off. Before debugging a rule, confirm the event actually reaches the SIEM — `auditpol /get` can even lie transiently when a GPO is reverting it.
- Honeytokens are high-fidelity *because* they are identity-based, but only while nothing legitimate touches them. `100190` (SPN-change) is the opposite — behavioural, so it needs an allow-list of provisioning accounts in production. Know which kind you're writing.

## Known lab trade-offs

- Self-signed certificate on the Wazuh dashboard; the dashboard is reachable only from my home LAN.
- Domain lockout policy disabled for the lab.
- Host VBS / Memory integrity disabled during lab sessions and restored afterwards.
