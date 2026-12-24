# Attack 4 — Honeytokens (identity-based detection)

Every rule so far is **behavioural** — it recognises a technique (RC4 tickets, replication,
spraying) and therefore also fires on legitimate activity it has to be tuned against.
Honeytokens flip the model: plant something no legitimate user ever touches, and **any**
touch is an attack. The result is near-zero false positives and an alert that names *who*,
not just *what*.

Three detections:

| Rule | What it watches | Type |
|---|---|---|
| `100170` | decoy SPN account `svc_sql_honey` | honeytoken (identity-based) |
| `100180` | decoy admin account `backup_admin` | honeytoken (identity-based) |
| `100190` | any change to `servicePrincipalName` | behavioural (Ghost-SPN gap) |

---

## 1. Honey SPN — `svc_sql_honey`

### Setup
A service account with an SPN that backs no real service:

```powershell
New-ADUser -Name "svc_sql_honey" -SamAccountName "svc_sql_honey" `
  -AccountPassword $strongRandom -Enabled $true -PasswordNeverExpires $true `
  -Description "SQL Server service account (backup instance)"
setspn -s MSSQLSvc/sqlhoney.lab.local:1433 lab\svc_sql_honey
```

The password is **long and random on purpose** — the honeytoken exists to detect the
*request*, not to be cracked.

### Attack
A Kerberoast run enumerates every SPN in the domain and requests a ticket for each — the
decoy included:

```bash
impacket-GetUserSPNs lab.local/JILLIAN_MILLER:'Password1' -dc-ip 10.10.10.10 -request
```

### Detection — `100170`
Event **4769** (Kerberos service ticket requested) where `serviceName` is the decoy.
Child of stock rule `92651` (which silences 4769 to level 0), matched regardless of
encryption type so it also catches an AES request.

```
Honeytoken hit: Kerberos ticket requested for decoy account svc_sql_honey from 10.10.10.6
```

![Honey-SPN alert 100170 in Wazuh: serviceName svc_sql_honey, RC4 0x17, attacker IP](../images/honeytoken-100170-eventdata.png)

**One** level-14 alert, naming the attacker's IP. The behavioural Kerberoast rule
(`100150`) fired on *every* SPN in the domain; the honeytoken fired once — on the one
object no human should ever touch.

---

## 2. Honey admin — `backup_admin`

### Setup
A decoy account with a tempting name and a password-hint description:

```powershell
New-ADUser -Name "backup_admin" -SamAccountName "backup_admin" `
  -AccountPassword $strongRandom -Enabled $true -PasswordNeverExpires $true `
  -Description "Backup domain admin - password in KeePass (IT)"
```

### Attack
An attacker who found the "KeePass password" lure tries to log in:

```bash
nxc smb 10.10.10.10 -u backup_admin -p 'Haslo123!'   # STATUS_LOGON_FAILURE
```

### Detection — `100180`
Event **4625** (failed logon) where `targetUserName` is the decoy. Child of stock rule
`60122`.

```
Honeytoken hit: login attempt for decoy admin account backup_admin from 10.10.10.6
```

One level-14 alert, naming the attacker's IP.

---

## 3. Ghost SPN — watching the *change*, not a decoy

A honey SPN can't catch everything: an attacker with write access can add an SPN to a
**normal** account, Kerberoast it, then remove the SPN (the "Ghost SPN" technique,
described by Trellix). The decoy never sees it. So this rule watches the *modification*.

### Setup
Enable auditing of directory-service changes and audit `servicePrincipalName` writes:

```powershell
auditpol /set /subcategory:"Directory Service Changes" /success:enable
# + a SACL auditing WriteProperty on servicePrincipalName for user objects
```

### Attack
Add an SPN to a normal account:

```powershell
Set-ADUser -Identity <normal_user> -ServicePrincipalNames @{Add="HTTP/ghost.lab.local"}
```

### The blind spot — a GPO silently killed the audit
The rule was ready and the SACL was correct, yet **event 5136 never appeared**.

Root cause: the `LAB-Audit-Policy` GPO sets `SCENoApplyLegacyAuditPolicy=1` ("force audit
policy subcategory settings"). That makes the GPO's `audit.csv` authoritative — and
"Directory Service Changes" was not in it. So every background `gpupdate` reset the
subcategory to **No Auditing**. `auditpol /set` worked for seconds, then was silently
reverted; `auditpol /get` even reported `Success` transiently. 4662 (DCSync) worked only
because it *was* in the GPO.

> **The detection rule was never the problem. The telemetry it depended on didn't exist.**

Fix: add the subcategory to the GPO's `audit.csv` (so it's enforced, not fought):

```
,System,Audit Directory Service Changes,{0cce923c-69ae-11d9-bed3-505054503030},Success,,1
```

Then `gpupdate /force` — and 5136 started flowing.

### Detection — `100190`
Event **5136** (directory service object modified) where
`attributeLDAPDisplayName = servicePrincipalName`. Child of stock rule `60229` (level 4).

```
Possible Ghost SPN: servicePrincipalName modified on CN=...,OU=ServiceAccounts,... by Administrator
```

![Ghost-SPN alert 100190: attributeLDAPDisplayName servicePrincipalName, value HTTP/ghost.lab.local](../images/honeytoken-100190-ghostspn-eventdata.png)

One level-14 alert, naming the modified object and who changed it.

---

## Honesty / limits

- **"Near-zero" FP, not zero.** The honeytokens are high-fidelity *only* as long as nothing
  legitimate ever touches them (no monitoring tool, no admin typo). Microsoft's own
  guidance on identity honeytokens still says to test and tune.
- **The honey SPN must be unique** — not copied from a real service, or a legitimate client
  could request it.
- **`100190` is behavioural, not a honeytoken.** SPN changes happen legitimately
  (service-account provisioning), so in production this needs an allow-list of admin /
  provisioning accounts. It is the one rule here that trades fidelity for coverage.
- **SACL inheritance was blocked.** The domain-wide audit SACL did not reach the victim
  object — BadBlood's tiered OUs protect descendants from inheritance. For the lab the
  audit was applied explicitly; a real rollout must ensure the audit SACL actually
  inherits to every user object.

## Result

Three decoys/watches, three single high-severity alerts, each naming the attacker. The
contrast with the behavioural rules is the whole point: a honeytoken answers **who**, with
almost no noise — and the Ghost-SPN rule closes the gap the decoy itself can't see.

![Three honeytoken hits in Wazuh, all level 14, each naming the decoy and the attacker IP](../images/honeytokens-3-alerts-level14.png)
