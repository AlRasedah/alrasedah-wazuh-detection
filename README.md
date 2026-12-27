# AlRasedah Wazuh Detection

Sysmon configuration, Wazuh decoders, detection rules, and integrations maintained by Al-Rasedah Technology.

## Contents

| Path | What it is |
|------|------------|
| `sysmon/sysmon_config.xml` | Sysmon configuration (schema 4.90, Sysmon 15+) tuned for Wazuh |
| `rules/0910-sysmon_enhanced_rules.xml` | Wazuh rules for the detections the Sysmon config enables (IDs 102300–102349) |
| `rules/0920-windows_auth_correlation_rules.xml` | Successful Windows logon after repeated failures from the same source, escalated for RDP and elevated logons (IDs 119110–119112) |
| `rules/0415-sophos_central_rules.xml` | Sophos Central (API/JSON) rules, replacing the stock on-prem Sophos ruleset |
| `decoders/0295-sonicwall_decoders_override.xml` | Full replacement for the stock SonicWall decoder, extracting 37 `sonicwall.*` fields the compiled plugin drops |
| `decoders/0930-erp_decoders.xml` | Multi-ERP decoders covering Odoo native/syslog logs, ERPNext/Frappe, SAP (CEF & SAL), CEF from Oracle, Dynamics 365, Infor, Epicor, Sage, Workday, IFS, Acumatica and other ERP-labelled sources, canonical webhook/API JSON (`erp-audit`), and generic custom ERP `erp-kv` logs |
| `rules/0930-erp_rules.xml` | Companion ERP detection & correlation rules (IDs 119200–119351): brute-force & takeover, password spraying, concurrent multi-IP login, BEC vendor-fraud chains, ZATCA/tax & SoD tampering, SSTI/SQLi/webshell, mass data harvesting, and post-escalation impact |
| `integrations/erp_collector/` | Zero-dependency Python 3 webhook receiver (HMAC-SHA256 / Bearer / API-Key) & incremental API poller (Generic REST, Odoo JSON-RPC, ERPNext REST) that normalizes any custom ERP into `alrasedah.erp.v1` |
| `tests/test_erp_detection.py` | Validation & end-to-end test suite for ERP XML decoders, rules, correlation chains, and collector bridge |
| `tests/emulate_erp_attacks.py` | 12-scenario purple-team ERP attack & insider-fraud emulator CLI (verified 31/31 rules on live Wazuh 4.14.9) |

## Sysmon configuration

Based on [paolokappa/Sysmon_Config_for_Wazuh](https://github.com/paolokappa/Sysmon_Config_for_Wazuh) v2025.1.0 (MIT). Main changes:

- Fixed conflicting rule groups that silently reduced coverage for CreateRemoteThread (8), WMI (19–21) and FileExecutableDetected (29)
- Fixed 85 filters that compared full paths against bare filenames and never matched
- Closed exclusion gaps: masquerading `svchost.exe`, Task Manager LSASS dumps, PowerShell under ManageEngine, WHCP-signed drivers, name-only vendor exclusions
- Removed environment-specific account exclusions from the upstream file
- Added coverage: LSASS access, comsvcs MiniDump, hive dumping, tunneling and exfiltration tools, RMM tools, AD recon, Kerberos abuse, registry tampering (AMSI, LSA, UAC, COR_PROFILER), raw disk reads, event log deletion
- Wazuh agent traffic excluded; hashes set to `MD5,SHA256,IMPHASH`

Install or update:

```
sysmon64.exe -accepteula -i sysmon_config.xml
sysmon64.exe -c sysmon_config.xml
```

## Wazuh agent

The Sysmon channel must not be filtered down to a few event IDs, or most of these detections never reach the manager:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## ERP monitoring (Odoo, ERPNext, SAP, Oracle, Dynamics 365 & Custom ERPs)

`decoders/0930-erp_decoders.xml` and `rules/0930-erp_rules.xml` (IDs `119200–119351`) monitor both native ERP server logs and custom-made ERPs via webhooks or APIs:

- **Native logs**: Odoo (`/var/log/odoo/odoo-server.log` or syslog), ERPNext/Frappe (`frappe.log`; `web.log` access lines go through the stock web-accesslog decoder), SAP Security Audit Log (`SAP_SAL:` / `CEF:0|SAP|...`), Oracle & Dynamics 365 (raw Purview/OCI JSON or CEF), and CEF from Infor, Epicor, Sage, Workday, IFS and Acumatica. CEF from an unlisted ERP is tagged by rule 119324.
- **Custom ERPs (Webhook / REST API / JSON-RPC)**: Deploy `integrations/erp_collector/erp_collector.py` using `integrations/erp_collector/erp_collector.example.json` and `integrations/erp_collector/alrasedah-erp-collector.service`. It verifies HMAC-SHA256 / Bearer / API-Key credentials, maps arbitrary custom ERP JSON payloads via dot-path `field_map` + `action_map` into canonical `alrasedah.erp.v1` events, and writes rotation-safe `erp-audit: {...}` lines for Wazuh (`integrations/erp_collector/ossec-erp-snippet.xml`).
- **Flat-file fallback**: Legacy/in-house ERPs without JSON support can log single-line `erp-kv: vendor=myerp action=invoice_delete user=ahmed src=10.0.5.12 entity=invoice record_id=INV-9921 amount=45000 currency=SAR` directly to a monitored file.

Run the validation test suite or replay the 12 purple-team ERP attack emulations:

```bash
python3 -m unittest discover -s tests -v
python3 tests/emulate_erp_attacks.py --list
```

On a manager with the ERP files deployed, the same samples (`tests/erp_regression_cases.py` included) can be replayed through `wazuh-logtest`:

```bash
/var/ossec/framework/python/bin/python3 tests/logtest_replay.py tests TestERPDecodersAndRules TestERPRegressionCases
```

## Wazuh rules

Copy rule files to `/var/ossec/etc/rules/` and decoders to `/var/ossec/etc/decoders/` on the manager, then:

```
/var/ossec/bin/wazuh-logtest -t
systemctl restart wazuh-manager
```

Rules chain on the built-in Sysmon base rules (`0595-win-sysmon_rules.xml`, Wazuh 4.x). Check the ID range against your own custom rules before deploying.

The Sophos Central rules and SonicWall decoder replace stock files, so exclude the originals in `ossec.conf`:

```xml
<ruleset>
  <rule_exclude>0415-sophos_rules.xml</rule_exclude>
  <decoder_exclude>ruleset/decoders/0295-sonicwall_decoders.xml</decoder_exclude>
</ruleset>
```

## License

MIT, see [LICENSE](LICENSE). `sysmon/sysmon_config.xml` is a derivative of work by Paolo Kappa (Paolo Caparrelli), MIT, see [sysmon/LICENSE-upstream](sysmon/LICENSE-upstream).
