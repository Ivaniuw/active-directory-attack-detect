# Attack 3 — DCSync (T1003.006)

A non-DC account replicates the domain and pulls every secret, including `krbtgt`, without touching LSASS on the DC.

## Setup

- **Rights, not admin.** DCSync needs the two replication extended rights, not Domain Admin:
  `DS-Replication-Get-Changes` (`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`) and
  `-Get-Changes-All` (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`). I granted them to
  `SOFIA_ESTRADA` — a normal user already compromised via password spraying — to simulate a
  common misconfiguration (replication rights over-granted to a non-DC account).
- **Audit prep.** `Directory Service Access` (4662) was already on via the `LAB-Audit-Policy`
  GPO. On top of that I added a **SACL** on the domain root object auditing the two
  replication rights for `Everyone` (Success). Without the SACL the DC does not emit 4662 for
  replication → there is nothing to detect. Enabling that audit is itself part of the fix.

## Attack (from Kali)

```bash
impacket-secretsdump 'lab.local/SOFIA_ESTRADA:Autumn2026!'@10.10.10.10 -just-dc-ntlm -outputfile dcsync
```

Every account's NTLM hash is dumped over DRSUAPI replication, including `Administrator:500` and
`krbtgt:502` (the key to a Golden Ticket) — all without code execution on the DC.

## What Wazuh saw

- `logall_json` → `archives.json`: **5,000+** event 4662 carrying the replication GUIDs
  (`1131f6aa` ×3,579, `1131f6ad` ×1,788). The manager **received and decoded all of them**.
- `alerts.json`: **0** DCSync alerts. The only stock rule referencing 4662 is FortiMail
  `44662` — there is **no Windows DCSync detection out of the box** (not a silencer like
  Kerberoasting's `92651`, just nothing).
- Bonus: stock rule `92652` flagged the attacker's NTLM logons as *"Successful Remote Logon …
  possible pass-the-hash"* (level 6). Wazuh saw the **login**, but not the **replication**.

## Detection

| Rule | Level | Role |
|---|---|---|
| `100160` | 3 | Building block: 4662 + replication GUID in `properties` + `subjectUserName` not a machine account (`$`). A single replication by a normal user is already malicious, so this stays active to catch a stealthy krbtgt-only dump. |
| `100161` | 13 | `if_matched_sid 100160`, `frequency 6 / timeframe 40 / ignore 300`. A burst = a full domain dump → one loud alert. |

## Retest

- Out of the box: **0** DCSync alerts.
- After the rules: ~1,800 level-3 `100160` (audit trail) + **1** level-13 `100161` per attack.
  High-severity queue: **~1,800 → 1**.

## Limits / honesty

- The compromised account's password was seeded for the lab, and the replication rights were
  granted deliberately to simulate the misconfiguration.
- In a real domain, service accounts (Azure AD Connect / `MSOL_*`) replicate legitimately and
  must be whitelisted; here only `$` machine accounts are excluded.
- Don't copy the spraying cooldown blindly: for DCSync a single replication is already an
  attack, so the per-event rule is **not** suppressed — only the bulk escalation is throttled.
- `same_field win.eventdata.subjectUserName` did **not** group events in the Wazuh correlation
  engine (nested eventchannel field; it worked for `ipAddress` in `100140`). `100161` therefore
  has no per-user grouping — fine for a single attacker, needs revisiting for multiple accounts.
