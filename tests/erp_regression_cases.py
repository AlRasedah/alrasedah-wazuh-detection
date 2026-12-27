"""Regression samples for the ERP decoders and rules, checked by
test_erp_detection.py and replayable through wazuh-logtest.

Each case runs in a fresh session: a list of (log line, decoder, rule id).
A decoder or rule of None is not checked for that line.
All data is synthetic (RFC 5737 addresses, .test domains).
"""

from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple

Step = Tuple[str, Optional[str], Optional[int]]

TRANSPORTS = ("erp-audit", "erp-audit-syslog", "json-schema", "json-vendor", "erp-kv")

# Canonical rule -> rule id per transport, in TRANSPORTS order. Rules that count
# toward frequency correlations have one copy per transport (single parent each).
SPLIT = {
    119212: [119212, 119329, 119330, 119331, 119332],
    119229: [119229, 119336, 119337, 119338, 119339],
    119254: [119254, 119343, 119344, 119345, 119346],
    119312: [119312, 119348, 119349, 119350, 119351],
}

DECODER = {
    "erp-audit": "erp-audit",
    "erp-audit-syslog": "erp-audit-syslog",
    "json-schema": "json",
    "json-vendor": "json",
    "erp-kv": "erp-kv",
}


def canon(transport: str, erp: Dict[str, str]) -> str:
    erp = {"vendor": "acme_erp", **erp}
    if transport == "erp-kv":
        pairs = []
        for k, v in erp.items():
            key = {"srcip": "src"}.get(k, k)
            pairs.append(f'{key}="{v}"' if " " in v else f"{key}={v}")
        return "erp-kv: " + " ".join(pairs)
    if transport == "json-vendor":
        return json.dumps({"erp": erp})
    doc = json.dumps({"schema": "alrasedah.erp.v1", "srcip": erp.get("srcip", ""), "srcuser": erp.get("user", ""), "erp": erp})
    if transport == "erp-audit":
        return "erp-audit: " + doc
    if transport == "erp-audit-syslog":
        return "Dec 27 20:00:00 erp01 erp-audit[42]: " + doc
    return doc


def rid(rule: int, transport: str) -> int:
    return SPLIT[rule][TRANSPORTS.index(transport)] if rule in SPLIT else rule


SINGLE_ACTIONS = [
    ("login_success", 119211),
    ("login_failed", 119212),
    ("mfa_failed", 119217),
    ("mfa_disabled", 119218),
    ("api_key_created", 119219),
    ("user_created", 119225),
    ("role_assigned", 119227),
    ("password_reset", 119228),
    ("access_denied", 119229),
    ("script_modified", 119239),
    ("audit_disabled", 119240),
    ("config_changed", 119241),
    ("payment_approve", 119252),
    ("payroll_modify", 119253),
    ("bulk_export", 119254),
    ("bulk_delete", 119255),
    ("webhook_auth_failed", 119270),
    ("api_rate_limited", 119272),
    ("admin_endpoint_access", 119274),
    ("credit_note_created", 119295),
    ("smtp_config_modified", 119312),
]


def odoo(msg: str, logger: str = "odoo.addons.base.models.res_users") -> str:
    return f"2026-12-27 20:00:00,100 4242 INFO prod {logger}: {msg}"


def werkzeug(ip: str, method: str, path: str, status: int) -> str:
    return odoo(f'{ip} - - [27/Dec/2026 20:00:00] "{method} {path} HTTP/1.1" {status} - 3 0.002 0.010', "werkzeug")


def odoo_syslog(msg: str, logger: str = "odoo.addons.base.models.res_users") -> str:
    return f"Dec 27 20:00:00 erp01 odoo[4242]: INFO prod {logger}: {msg}"


def clf(ip: str, method: str, path: str, status: int) -> str:
    return f'{ip} - - [27/Dec/2026:20:00:00 +0000] "{method} {path} HTTP/1.1" {status} 512'


def build_cases() -> Dict[str, List[Step]]:
    cases: Dict[str, List[Step]] = {}

    for t in TRANSPORTS:
        for action, rule in SINGLE_ACTIONS:
            line = canon(t, {"action": action, "user": "clerk1", "srcip": "198.51.100.20", "entity": "res.partner", "record_id": "R-1"})
            cases[f"canonical {action} via {t}"] = [(line, DECODER[t], rid(rule, t))]

        ip = "198.51.100.30"
        spray = [canon(t, {"action": "login_failed", "user": f"user{i}", "srcip": ip}) for i in range(6)]
        cases[f"spraying via {t} fires on the 6th account"] = (
            [(line, DECODER[t], rid(119212, t)) for line in spray[:5]] + [(spray[5], DECODER[t], 119300)]
        )
        brute = [canon(t, {"action": "login_failed", "user": "clerk2", "srcip": "198.51.100.31"}) for _ in range(8)]
        cases[f"brute force via {t} fires on the 8th failure"] = (
            [(line, DECODER[t], rid(119212, t)) for line in brute[:7]]
            + [(brute[7], DECODER[t], 119213)]
            + [(canon(t, {"action": "login_success", "user": "clerk2", "srcip": "198.51.100.31"}), DECODER[t], 119214)]
        )
        denied = [canon(t, {"action": "access_denied", "user": "clerk3", "srcip": "198.51.100.32", "entity": "hr.payslip"}) for _ in range(10)]
        cases[f"access denied burst via {t} fires on the 10th"] = (
            [(line, DECODER[t], rid(119229, t)) for line in denied[:9]] + [(denied[9], DECODER[t], 119230)]
        )
        export = [canon(t, {"action": "bulk_export", "user": "clerk4", "srcip": "198.51.100.33", "entity": "res.partner"}) for _ in range(5)]
        cases[f"mass export via {t} fires on the 5th"] = (
            [(line, DECODER[t], rid(119254, t)) for line in export[:4]] + [(export[4], DECODER[t], 119320)]
        )
        hooks = [canon(t, {"action": "webhook_auth_failed", "srcip": "198.51.100.34"}) for _ in range(5)]
        cases[f"webhook auth failures via {t} fire on the 5th"] = (
            [(line, DECODER[t], 119270) for line in hooks[:4]] + [(hooks[4], DECODER[t], 119271)]
        )

    fails = [odoo(f"Login failed for db:prod login:user{i} from 198.51.100.40") for i in range(6)]
    cases["odoo spraying fires on the 6th account"] = [(l, "erp-odoo", 119224) for l in fails[:5]] + [(fails[5], "erp-odoo", 119300)]
    sfails = [odoo_syslog(f"Login failed for db:prod login:user{i} from 198.51.100.41") for i in range(6)]
    cases["odoo syslog spraying fires on the 6th account"] = [(l, "erp-odoo-syslog", 119333) for l in sfails[:5]] + [(sfails[5], "erp-odoo-syslog", 119300)]
    ffails = [f"2026-12-27 20:00:00,100 WARNING frappe erp.example.test: Login failed for user user{i}@example.test from 198.51.100.42" for i in range(6)]
    cases["frappe spraying fires on the 6th account"] = [(l, "erp-frappe", 119334) for l in ffails[:5]] + [(ffails[5], "erp-frappe", 119300)]
    sap = [f"CEF:0|SAP|NetWeaver|7.50|AU2|Logon failed|7|src=198.51.100.43 suser=USER{i} cs1=100 outcome=failure" for i in range(6)]
    cases["SAP CEF spraying fires on the 6th account"] = [(l, "erp-cef", 119273) for l in sap[:5]] + [(sap[5], "erp-cef", 119300)]
    sal = [f"SAP_SAL: client=100 user=USER{i} event=AU2 tcode=SU01 src=198.51.100.44 outcome=failure" for i in range(6)]
    cases["SAP SAL spraying fires on the 6th account"] = [(l, "erp-sap-sal", 119335) for l in sal[:5]] + [(sal[5], "erp-sap-sal", 119300)]
    infor = [f"CEF:0|Infor|CloudSuite|1.0|4625|Login failed|5|src=198.51.100.45 suser=user{i} outcome=failure" for i in range(6)]
    cases["Infor CEF spraying fires on the 6th account"] = [(l, "erp-cef", 119327) for l in infor[:5]] + [(infor[5], "erp-cef", 119300)]

    ip = "198.51.100.46"
    mixed = [
        canon("erp-audit", {"action": "login_failed", "user": "m1", "srcip": ip}),
        canon("erp-kv", {"action": "login_failed", "user": "m2", "srcip": ip}),
        odoo(f"Login failed for db:prod login:m3 from {ip}"),
        f"CEF:0|SAP|NetWeaver|7.50|AU2|Logon failed|7|src={ip} suser=M4 cs1=100 outcome=failure",
        canon("json-vendor", {"action": "login_failed", "user": "m5", "srcip": ip}),
        f"CEF:0|Workday|Workday HCM|1|1|Login|5|src={ip} suser=m6 outcome=failure",
    ]
    cases["spraying across ERP sources fires on the 6th account"] = [(l, None, None) for l in mixed[:5]] + [(mixed[5], "erp-cef", 119300)]

    cases["odoo syslog 403 is access denied"] = [(werkzeug_syslog, "erp-odoo-syslog", 119342) for werkzeug_syslog in [
        'Dec 27 20:00:00 erp01 odoo[4242]: INFO prod werkzeug: 198.51.100.47 - - [27/Dec/2026 20:00:00] "POST /web/dataset/call_kw HTTP/1.1" 403 - 1 0.001 0.002'
    ]]
    cases["odoo 403 is access denied"] = [(werkzeug("198.51.100.58", "POST", "/web/dataset/call_kw", 403), "erp-odoo", 119232)]
    cases["odoo syslog AccessError is access denied"] = [
        (odoo_syslog("AccessError: uid 7 not allowed to access 'hr.payslip'", "odoo.http"), "erp-odoo-syslog", 119340)
    ]
    cases["odoo syslog export endpoint"] = [
        ('Dec 27 20:00:00 erp01 odoo[4242]: INFO prod werkzeug: 198.51.100.59 - - [27/Dec/2026 20:00:00] "POST /web/export/xlsx HTTP/1.1" 200 - 9 0.020 0.300', "erp-odoo-syslog", 119347)
    ]
    cases["odoo 5xx burst fires on the 15th"] = (
        [(werkzeug("198.51.100.48", "POST", "/web/dataset/call_kw", 500), "erp-odoo", 119268)] * 14
        + [(werkzeug("198.51.100.48", "POST", "/web/dataset/call_kw", 500), "erp-odoo", 119269)]
    )
    cases["odoo SQL errors repeat fires on the 6th"] = (
        [(odoo("bad query: SELECT 1", "odoo.sql_db"), "erp-odoo", 119266)] * 5
        + [(odoo("bad query: SELECT 1", "odoo.sql_db"), "erp-odoo", 119267)]
    )
    cases["odoo API key change"] = [(odoo("API key created for user:clerk5", "odoo.addons.base.models.res_users_apikeys"), "erp-odoo", 119284)]
    cases["SAP SAL logon success"] = [("SAP_SAL: client=100 user=CLERK6 event=AU1 tcode=SU01 src=198.51.100.49 outcome=success", "erp-sap-sal", 119223)]
    cases["SAP user master change"] = [("CEF:0|SAP|NetWeaver|7.50|DUA|User master changed|8|src=198.51.100.50 suser=BASIS1 cs1=100 cs2=SU01 outcome=success", "erp-cef", 119279)]
    cases["SAP SAL audit stopped"] = [("SAP_SAL: client=100 user=BASIS1 event=AU6 tcode=SM19 src=198.51.100.51 outcome=success", "erp-sap-sal", 119242)]

    cases["frappe export via access log"] = [(clf("198.51.100.52", "GET", "/api/method/frappe.desk.reportview.export_query?doctype=Customer", 200), "web-accesslog", 119285)]
    cases["frappe 403 via access log"] = [(clf("198.51.100.53", "GET", "/api/resource/Salary%20Slip", 403), "web-accesslog", 119287)]
    cases["frappe 5xx burst fires on the 15th"] = (
        [(clf("198.51.100.54", "POST", "/api/method/erpnext.accounts.utils.get_balance", 500), "web-accesslog", 119325)] * 14
        + [(clf("198.51.100.54", "POST", "/api/method/erpnext.accounts.utils.get_balance", 500), "web-accesslog", 119326)]
    )
    cases["frappe SQLi via access log"] = [(clf("198.51.100.55", "GET", "/api/resource/User?filters=1%20union%20select%20name%20from%20tabUser", 400), "web-accesslog", 119314)]

    cases["unlisted ERP CEF is tagged"] = [("CEF:0|Example Labs|Example ERP|2.0|E1|Record changed|4|src=198.51.100.56 suser=clerk7 outcome=success", "erp-cef", 119324)]
    cases["Workday CEF login success"] = [("CEF:0|Workday|Workday HCM|1|1|Login|3|src=198.51.100.57 suser=clerk8 outcome=success", "erp-cef", 119328)]

    for line in [
        "CEF:0|Microsoft|Microsoft Windows|10|4625|An account failed to log on|5|src=198.51.100.60 suser=clerk9",
        "CEF:0|Oracle|Database|19c|LOGON|Logon|3|src=198.51.100.61 suser=SYS",
        "CEF:0|Fortinet|FortiGate|7.2|0001|traffic|3|src=198.51.100.62 dst=198.51.100.63",
        clf("198.51.100.64", "GET", "/index.html", 200),
        "Dec 27 20:00:00 web01 sshd[1234]: Failed password for invalid user clerk from 198.51.100.65 port 51234 ssh2",
        json.dumps({"type": "Event::Endpoint::Threat::Detected", "dhost": "PC01", "suser": "clerk"}),
    ]:
        cases[f"non-ERP line stays out: {line[:40]}"] = [(line, "!erp", None)]

    return cases


CASES = build_cases()
