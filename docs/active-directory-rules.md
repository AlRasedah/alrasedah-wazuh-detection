# Active Directory rules

`rules/0940-active_directory_rules.xml`, IDs 119120–119158 (range 119120–119169). 39 rules, written only where stock Wazuh 4.14 gives no alert, or one too low or too vague to act on.

Tested on Wazuh 4.14.7 by sending synthetic Windows event XML to the manager's agent queue. Every rule has a positive and a benign case in `tests/test_active_directory_rules.py` (for 119125 the benign case is the one that stops at 119124). Not tested against a live domain, so the noise column is an estimate: run each rule for a week before tying a response to it.

## Coverage

"Stock" is the rule and level the same event gets without this file.

| ID | Level | Detects | Stock | Audit subcategory | Expected noise |
|---|---|---|---|---|---|
| 119120 | 12 | Key credential added (shadow credentials) | 60229 L4 | Directory Service Changes | AD FS or device registration accounts: exclude them by name |
| 119121 | 12 | Resource-based constrained delegation set | 60229 L4 | Directory Service Changes | Rare, planned delegation work |
| 119122 | 10 | Constrained delegation target added | 60229 L4 | Directory Service Changes | Rare |
| 119123 | 14 | AdminSDHolder permissions changed | 60229 L4 | Directory Service Changes | Exchange setup |
| 119124 | 10 | Domain root permissions changed | 60229 L4 | Directory Service Changes | Exchange or Entra Connect setup |
| 119125 | 13 | Same, and a custom account holds the DCSync right | 60229 L4 | Directory Service Changes | Every root change if Entra Connect already has the right |
| 119126 | 10 | SPN added to a user (targeted Kerberoasting) | 60229 L4 | Directory Service Changes | New service accounts |
| 119127 | 12 | Logon script or GPO path outside SYSVOL | 60229 L4 | Directory Service Changes | Scripts kept on file servers |
| 119128 | 10 | Default Domain or Domain Controllers Policy edited | 60229 L4 | Directory Service Changes | One alert per saved change |
| 119129 | 12 | GPO now deploys scheduled tasks or scripts | 60229 L4 | Directory Service Changes | Planned GPO work |
| 119130 | 10 | GPO links changed on the domain root or Domain Controllers | 60229 L4 | Directory Service Changes | Rare |
| 119131 | 12 | Kerberos pre-authentication disabled | 60110 L8 | User Account Management | Rare |
| 119132 | 12 | Kerberos delegation enabled on an account | 60110 L8, 60121 L5 | User and Computer Account Management | Rare, new domain controllers excluded |
| 119133 | 13 | SID history added or attempted | none, 60104 L5 | User Account Management | Migrations only |
| 119134 | 13 | DSRM password set | none | User Account Management | Planned rotation |
| 119135 | 14 | Computer renamed without `$` (CVE-2021-42278) | 60110 L8 | User or Computer Account Management | None expected |
| 119136 | 10 | Computer created through the machine account quota | 60121 L5 | Computer Account Management | One per PC joined by a non-delegated user |
| 119137 | 12 | Password reset on Administrator or krbtgt | none | User Account Management | krbtgt rotation, manual local admin resets |
| 119138 | 12 | Member added to Key Admins or Enterprise Key Admins | 60141, 60151 L5 | Security Group Management | Rare |
| 119139 | 12 | Member added to DnsAdmins | 60144 L5 | Security Group Management | Rare |
| 119140 | 10 | Member removed from Protected Users | 60142 L5 | Security Group Management | Rare |
| 119141 | 12 | Replication SPN on a computer (DCShadow) | 60121 L5 | Computer Account Management | New domain controllers |
| 119142 | 12 | TGT without pre-authentication (AS-REP roasting) | none | Kerberos Authentication Service | Every logon of accounts that have pre-authentication off: fix or exclude them |
| 119143 | 12 | Certificate logon by the built-in Administrator | none | Kerberos Authentication Service | None expected |
| 119144 | 10 | Logon type 9 through seclogo | 67022 L3 | Logon | Admins using `runas /netonly` |
| 119145 | 12 | Kerberos spraying or user enumeration, 8 in 4 minutes | 60205 L10 | Kerberos Authentication Service | Shared addresses such as VPN or terminal servers |
| 119146 | 12 | NTLM spraying or user enumeration, 8 in 4 minutes | 60104 L5 | Credential Validation | Mail or RADIUS servers |
| 119147 | 12 | 5 accounts locked from one host in 10 minutes | 60115 L9 | User Account Management | Mail or RADIUS servers |
| 119148 | 12 | Security log cleared | 63103 L5 | None, always logged | None expected |
| 119149 | 12 | Auditing turned off by a user | 60112 L8 | Audit Policy Change | Rare, Group Policy refresh excluded |
| 119150 | 10 | Domain trust created or modified | none | Authentication Policy Change | Rare |
| 119151 | 8 | Domain password, lockout or Kerberos policy changed | none | Authentication Policy Change | Rare |
| 119152 | 12 | Scheduled task with a suspicious command | 60228 L4 | Other Object Access Events | Software installers |
| 119153 | 12 | Certificate issued with a requester-supplied UPN (ESC6) | none | Certification Services | Rare |
| 119154 | 10 | CA permissions, audit filter, manager settings or database changed | none | Certification Services | Rare |
| 119155 | 10 | Certificate template or its permissions changed (ESC4) | none | Certification Services | Planned template work |
| 119156 | 14 | DCSync by an account that is not a computer | none | Directory Service Access | Sync accounts not named `MSOL_*`: exclude them by name |
| 119157 | 3 | RC4 ticket for a service account | none | Kerberos Service Ticket Operations | Input for 119158, high where RC4 is still common |
| 119158 | 12 | RC4 tickets for 6 service accounts in 2 minutes (Kerberoasting) | none | Kerberos Service Ticket Operations | Scanners, monitoring tools |

## Extra setup

- 4662 needs an auditing entry on the domain root: Everyone, Success, Replicating Directory Changes and Replicating Directory Changes All.
- 5136 needs auditing entries on the objects to watch. Check that AdminSDHolder, `CN=Policies` and the domain root are covered.
- AD CS: `certutil -setreg CA\AuditFilter 127`. For 4899 and 4900 also `certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD`. Restart `certsvc`.
- An agent query filter on the Security channel must let these event IDs through: 1102, 4624 (type 9), 4662, 4698, 4706, 4713, 4716, 4719, 4724, 4728, 4729, 4732, 4738, 4739, 4740, 4741, 4742, 4756, 4765, 4766, 4768, 4769, 4771, 4776, 4781, 4794, 4882, 4885, 4887, 4890, 4896, 4899, 4900, 5136.

## Limits

- 119145, 119146, 119147 and 119158 compare earlier events with the current one, not with each other: seven failures by one user and then one by another also fires 119145.
- Those four are silent for 60 seconds after firing, for every source.
- Changes made by computer accounts are excluded in 119120 and 119156, so relayed or stolen computer accounts are missed there. Policy changes made as SYSTEM stay at stock level 8 (119149).
- 119126 ignores `MSSQLSvc/` SPNs, because SQL Server registers its own.
- 119158 needs RC4. Kerberoasting with AES tickets is not detected.
- 119136 relies on `SeMachineAccountPrivilege` in the event's privilege list, which Microsoft documents as a possible value but not specifically for quota joins. Confirm it with one test join.

## Left out

| Detection | Reason |
|---|---|
| Domain Admins, Enterprise Admins, Schema Admins, Administrators and the operator groups | Stock 60154 to 60193 already alert at level 8 to 12 |
| Spraying over 4625, and success after failures | Stock 60204 and rules 119110 to 119112 |
| Pass-the-hash on 4624 type 3 | Stock 92652 and 92657 |
| Service installed (7045, 4697) | Stock 61138 and 92650 |
| Golden and silver tickets | Need a missing event on another host, which Wazuh rules can't express |
| ESC1 | Needs a comparison of requester and certificate name in one event, which Wazuh rules can't do |
| RC4 TGT (overpass-the-hash), 4648, 4672, 4799 | Too noisy without a baseline: use as hunting searches |
| Log service stopped (1100), deleted accounts, ordinary GPO edits | Normal activity, stock rules record the last two |
