#!/usr/bin/env python3
"""AlRasedah ERP Purple-Team Attack Emulator for Wazuh 4.x.

Generates realistic multi-stage ERP attack & insider-fraud emulations across
Odoo, ERPNext/Frappe, SAP, Dynamics 365, Oracle, and Custom ERP webhooks/KV
to validate decoders/0930-erp_decoders.xml, rules/0930-erp_rules.xml, and
integrations/erp_collector/erp_collector.py on a live Wazuh manager.

Usage:
  python3 tests/emulate_erp_attacks.py --list
  python3 tests/emulate_erp_attacks.py --scenario all --mode stdout
  python3 tests/emulate_erp_attacks.py --scenario all --mode docker --container single-node-wazuh.manager-1
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "integrations" / "erp_collector"))
import erp_collector  # noqa: E402


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_odoo() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S,123")


def now_clf() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")


def now_werkzeug() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y %H:%M:%S")


def canonical_line(erp: Dict[str, Any], srcip: str = "", srcuser: str = "") -> str:
    ev = {
        "schema": "alrasedah.erp.v1",
        "timestamp": now_iso(),
        "srcip": srcip or erp.get("srcip", ""),
        "srcuser": srcuser or erp.get("user", ""),
        "erp": erp,
    }
    return "erp-audit: " + json.dumps(ev, separators=(",", ":"))


# Each scenario returns: (target_stream, list_of_lines_or_webhooks)
# Streams: "erp-audit.log", "odoo-server.log", "erp-raw.json", "webhook_hmac", "webhook_odoo"
SCENARIOS: Dict[str, Dict[str, Any]] = {
    "01_password_spray": {
        "title": "Odoo Password Spraying across 7 distinct corporate accounts from one IP",
        "expected_rules": [119224, 119300],
        "mitre": ["T1110.003"],
        "build": lambda: [
            (
                "odoo-server.log",
                f"{now_odoo()} 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login failed for db:alrasedah_prod login:{u} from 198.51.100.201",
            )
            for u in [
                "khalid@corp.sa",
                "noura@corp.sa",
                "faisal@corp.sa",
                "reem@corp.sa",
                "tariq@corp.sa",
                "salma@corp.sa",
                "omar@corp.sa",
            ]
        ],
    },
    "02_admin_brute_takeover": {
        "title": "Odoo Privileged Account Brute Force -> Account Takeover (Level 15)",
        "expected_rules": [119216, 119289, 119221],
        "mitre": ["T1110.001", "T1078.003"],
        "build": lambda: [
            (
                "odoo-server.log",
                f"{now_odoo()} 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login failed for db:alrasedah_prod login:admin from 198.51.100.77",
            )
            for _ in range(9)
        ]
        + [
            (
                "odoo-server.log",
                f"{now_odoo()} 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login successful for db:alrasedah_prod login:admin from 198.51.100.77",
            )
        ],
    },
    "03_bec_vendor_fraud_chain": {
        "title": "3-Stage BEC Vendor Fraud Chain (Create Vendor -> Change IBAN -> Approve 250k SAR Payment)",
        "expected_rules": [119292, 119293, 119294],
        "mitre": ["T1565.001"],
        "build": lambda: [
            (
                "webhook_hmac",
                {
                    "event_type": "vendor.created",
                    "result": "success",
                    "risk_level": "medium",
                    "actor": {"email": "ap_insider@corp.sa"},
                    "request": {"client_ip": "10.0.5.44"},
                    "resource": {"type": "supplier", "id": "VND-9099"},
                    "detail": "Created shell vendor Al-Wahm Trading LLC",
                },
            ),
            (
                "webhook_hmac",
                {
                    "event_type": "bank.iban.changed",
                    "result": "success",
                    "risk_level": "high",
                    "actor": {"email": "ap_insider@corp.sa"},
                    "request": {"client_ip": "10.0.5.44"},
                    "resource": {"type": "vendor_bank_account", "id": "VND-9099"},
                    "financial": {"amount": "250000.00", "currency": "SAR"},
                    "detail": "Set vendor IBAN to offshore account SA99...7741",
                },
            ),
            (
                "webhook_hmac",
                {
                    "event_type": "payment.approved",
                    "result": "success",
                    "risk_level": "high",
                    "actor": {"email": "treasury_mgr@corp.sa"},
                    "request": {"client_ip": "10.0.5.50"},
                    "resource": {"type": "wire_payment", "id": "VND-9099"},
                    "financial": {"amount": "250000.00", "currency": "SAR"},
                    "detail": "Approved urgent wire transfer to VND-9099",
                },
            ),
        ],
    },
    "04_zatca_and_closed_period": {
        "title": "ZATCA Phase-2 Tax/Certificate Tampering & Closed Fiscal Period Unlock",
        "expected_rules": [119290, 119296],
        "mitre": ["T1565.001"],
        "build": lambda: [
            (
                "webhook_odoo",
                [
                    {
                        "_model": "l10n_sa_edi.certificate",
                        "_action": "write",
                        "_id": "ZATCA-CSID-01",
                        "write_uid": [3, "tax_admin@corp.sa"],
                    }
                ],
            ),
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "financial",
                        "action": "closed_period_modified",
                        "outcome": "success",
                        "severity": "high",
                        "srcip": "10.0.5.61",
                        "user": "acct_lead@corp.sa",
                        "entity": "fiscal_period",
                        "record_id": "FY2025-Q4",
                        "reason": "Reopened locked Q4 ledger for backdated adjustment",
                    }
                ),
            ),
        ],
    },
    "05_sod_self_approval": {
        "title": "Segregation of Duties (SoD) Maker-Checker Self-Approval & Write-Off",
        "expected_rules": [119291, 119295],
        "mitre": ["T1565.001", "T1078"],
        "build": lambda: [
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "financial",
                        "action": "self_approval",
                        "outcome": "success",
                        "severity": "critical",
                        "srcip": "10.0.5.70",
                        "user": "procurement01@corp.sa",
                        "entity": "purchase_order",
                        "record_id": "PO-2026-4410",
                        "amount": "185000.00",
                        "currency": "SAR",
                        "reason": "Creator and approver user_id identical",
                    }
                ),
            ),
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "financial",
                        "action": "inventory_writeoff",
                        "outcome": "success",
                        "severity": "warning",
                        "srcip": "10.0.5.71",
                        "user": "wh_clerk@corp.sa",
                        "entity": "stock_scrap",
                        "record_id": "WRT-881",
                        "amount": "62000.00",
                        "currency": "SAR",
                    }
                ),
            ),
        ],
    },
    "06_concurrent_multi_ip_ato": {
        "title": "Concurrent Multi-IP Login / Session Hijacking for Same ERP User",
        "expected_rules": [119222, 119301],
        "mitre": ["T1078", "T1550.004"],
        "build": lambda: [
            (
                "odoo-server.log",
                f"{now_odoo()} 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login successful for db:alrasedah_prod login:cfo@corp.sa from 10.0.10.15",
            ),
            (
                "odoo-server.log",
                f"{now_odoo()} 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login successful for db:alrasedah_prod login:cfo@corp.sa from 203.0.113.199",
            ),
        ],
    },
    "07_sso_hijack_and_impersonation": {
        "title": "SSO / OAuth Provider Hijack & User Impersonation",
        "expected_rules": [119303, 119302, 119312],
        "mitre": ["T1556", "T1134", "T1567"],
        "build": lambda: [
            (
                "webhook_odoo",
                [
                    {
                        "_model": "auth.oauth.provider",
                        "_action": "write",
                        "_id": "OAUTH-AZURE-1",
                        "write_uid": [1, "it_admin@corp.sa"],
                    },
                    {
                        "_model": "ir.mail_server",
                        "_action": "create",
                        "_id": "SMTP-EXT-9",
                        "write_uid": [1, "it_admin@corp.sa"],
                    },
                ],
            ),
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "authentication",
                        "action": "user_impersonated",
                        "outcome": "success",
                        "severity": "high",
                        "srcip": "10.0.5.80",
                        "user": "support_eng@corp.sa",
                        "target_user": "ceo@corp.sa",
                        "reason": "Impersonated executive account via admin panel",
                    }
                ),
            ),
        ],
    },
    "08_ssti_sqli_and_webshell_upload": {
        "title": "ERP SSTI/SQLi Exploitation Payload & Malicious Webshell Attachment Upload",
        "expected_rules": [119310, 119326, 119314, 119311],
        "mitre": ["T1190", "T1059", "T1505.003"],
        "build": lambda: [
            (
                "odoo-server.log",
                f'{now_odoo()} 12345 INFO alrasedah_prod werkzeug: 203.0.113.91 - - [{now_werkzeug()}] "GET /web/report?q=__class__.__mro__[1].os.system(id) HTTP/1.1" 500 - 2 0.003 0.011',
            ),
            (
                "odoo-server.log",
                f'203.0.113.91 - - [{now_clf()}] "GET /api/resource/User?filters=1%20union%20select%20password%20from%20tabAuth HTTP/1.1" 400 512',
            ),
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "odoo",
                        "instance": "odoo-prod-01",
                        "category": "data_access",
                        "action": "file_uploaded",
                        "outcome": "success",
                        "severity": "high",
                        "srcip": "203.0.113.91",
                        "user": "portal_user@external.net",
                        "entity": "ir.attachment",
                        "record_id": "ATT-9912",
                        "filename": "invoice_viewer.php",
                    }
                ),
            ),
        ],
    },
    "09_privesc_to_impact_killchain": {
        "title": "Privilege Escalation -> Immediate Server Script Backdoor (Post-Escalation Impact)",
        "expected_rules": [119226, 119321],
        "mitre": ["T1098", "T1059", "T1565.001"],
        "build": lambda: [
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "iam",
                        "action": "role_assigned",
                        "outcome": "success",
                        "severity": "high",
                        "srcip": "198.51.100.145",
                        "user": "compromised_ops@corp.sa",
                        "target_user": "backdoor_svc@corp.sa",
                        "role": "System Administrator",
                        "entity": "res.groups",
                    }
                ),
            ),
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "configuration",
                        "action": "script_modified",
                        "outcome": "success",
                        "severity": "critical",
                        "srcip": "198.51.100.145",
                        "user": "backdoor_svc@corp.sa",
                        "entity": "ir.actions.server",
                        "record_id": "ACT-SHELL-01",
                        "reason": "Injected reverse shell Python action",
                    }
                ),
            ),
        ],
    },
    "10_apikey_and_mass_harvesting": {
        "title": "API Key Mint -> Rapid Mass Data Harvesting (5 Bulk Exports)",
        "expected_rules": [119219, 119313, 119320],
        "mitre": ["T1098.001", "T1530", "T1005"],
        "build": lambda: [
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "authentication",
                        "action": "api_key_created",
                        "outcome": "success",
                        "severity": "warning",
                        "srcip": "198.51.100.160",
                        "user": "departing_sales@corp.sa",
                        "entity": "api_key",
                        "record_id": "KEY-772",
                    }
                ),
            )
        ]
        + [
            (
                "erp-audit.log",
                canonical_line(
                    {
                        "vendor": "custom_erp",
                        "instance": "inhouse-erp-prod",
                        "category": "data_access",
                        "action": "bulk_export",
                        "outcome": "success",
                        "severity": "high",
                        "srcip": "198.51.100.160",
                        "user": "departing_sales@corp.sa",
                        "entity": tbl,
                        "record_id": f"EXP-{i}",
                    }
                ),
            )
            for i, tbl in enumerate(
                ["customers", "price_lists", "sales_orders", "vendor_contracts", "employee_salaries", "gl_entries"], 1
            )
        ],
    },
    "11_sap_oracle_dynamics_enterprise": {
        "title": "Enterprise ERP: SAP Audit Stop (AU6) + SE16N + Dynamics 365 Role + Oracle Fusion IAM",
        "expected_rules": [119242, 119281, 119277, 119278],
        "mitre": ["T1562.001", "T1078", "T1098"],
        "build": lambda: [
            (
                "odoo-server.log",
                "CEF:0|SAP|NetWeaver|7.50|AU6|Audit log stopped|10|src=10.0.10.5 suser=BASISADM cs1=100 cs2=SM19 outcome=success msg=Security audit disabled",
            ),
            (
                "odoo-server.log",
                'SAP_SAL: client=100 user=FIN_AUD event=AUW tcode=SE16N src=10.0.10.9 outcome=success msg="Direct table browse BKPF"',
            ),
            (
                "erp-raw.json",
                json.dumps(
                    {
                        "Workload": "Dynamics365",
                        "RecordType": 15,
                        "Operation": "DisableAudit",
                        "UserId": "d365_admin@corp.sa",
                        "ClientIP": "10.0.20.14",
                    }
                ),
            ),
            (
                "erp-raw.json",
                json.dumps(
                    {
                        "eventType": "com.oraclecloud.fusion.iam.role.assign",
                        "data": {"identity": {"principalName": "ora_secadmin", "ipAddress": "10.0.20.5"}},
                    }
                ),
            ),
        ],
    },
    "12_rpc_scrape_and_webhook_spoof": {
        "title": "Automated Odoo XML-RPC Enumeration Burst + Webhook HMAC Spoofing Burst",
        "expected_rules": [119323, 119271],
        "mitre": ["T1087", "T1190"],
        "build": lambda: [
            (
                "odoo-server.log",
                f'{now_odoo()} 12345 INFO alrasedah_prod werkzeug: 203.0.113.210 - - [{now_werkzeug()}] "POST /xmlrpc/2/object HTTP/1.1" 200 - 4 0.002 0.009',
            )
            for _ in range(13)
        ]
        + [
            ("webhook_bad_sig", {"event_type": "bank.iban.changed", "attempt": i})
            for i in range(6)
        ],
    },
}


def run_webhooks_through_collector(
    webhook_items: List[Tuple[str, Any]],
) -> List[str]:
    """Run live HTTP webhook requests through a real local erp_collector.py server."""
    if not webhook_items:
        return []
    import tempfile

    secret = "emulation-hmac-secret"
    bearer = "emulation-odoo-bearer"
    sources = {
        "custom-erp-prod": {
            "id": "custom-erp-prod",
            "vendor": "custom_erp",
            "instance": "inhouse-erp-prod",
            "preset": "generic",
            "auth": {"type": "hmac_sha256", "header": "X-ERP-Signature", "secret": secret},
            "field_map": {
                "action": "event_type",
                "outcome": "result",
                "severity": "risk_level",
                "srcip": "request.client_ip",
                "user": "actor.email",
                "target_user": "target.email",
                "role": "target.role",
                "entity": "resource.type",
                "record_id": "resource.id",
                "amount": "financial.amount",
                "currency": "financial.currency",
                "reason": "detail",
            },
            "action_map": {
                "vendor.created": "vendor_created",
                "bank.iban.changed": "vendor_bank_update",
                "payment.approved": "payment_approve",
            },
        },
        "odoo-automation": {
            "id": "odoo-automation",
            "vendor": "odoo",
            "instance": "odoo-prod-01",
            "preset": "odoo",
            "auth": {"type": "bearer", "token": bearer},
            "field_map": {"entity": "_model", "record_id": "_id", "action": "_action", "user": "write_uid"},
        },
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / "erp-audit.log"
        writer = erp_collector.RotatingEventWriter(str(out_path))
        handler = erp_collector.make_webhook_handler(sources, writer, trust_proxy=True)
        httpd = erp_collector.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        try:
            for kind, payload in webhook_items:
                body = json.dumps(payload).encode("utf-8")
                if kind == "webhook_hmac":
                    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/webhook/custom-erp-prod",
                        data=body,
                        headers={"Content-Type": "application/json", "X-ERP-Signature": sig},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as resp:
                        resp.read()
                elif kind == "webhook_bad_sig":
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/webhook/custom-erp-prod",
                        data=body,
                        headers={
                            "Content-Type": "application/json",
                            "X-ERP-Signature": "sha256=badbeef0000",
                            "X-Forwarded-For": "203.0.113.215",
                        },
                        method="POST",
                    )
                    try:
                        urllib.request.urlopen(req)
                    except urllib.error.HTTPError:
                        pass
                elif kind == "webhook_odoo":
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/webhook/odoo-automation",
                        data=body,
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as resp:
                        resp.read()
        finally:
            httpd.shutdown()
            httpd.server_close()
            writer.close()

        return out_path.read_text(encoding="utf-8").splitlines()


def main() -> int:
    parser = argparse.ArgumentParser(description="AlRasedah ERP Purple-Team Attack Emulator")
    parser.add_argument("--list", action="store_true", help="List available emulation scenarios")
    parser.add_argument("--scenario", default="all", help="Scenario key or 'all'")
    parser.add_argument(
        "--mode",
        choices=("stdout", "local-files", "docker"),
        default="stdout",
        help="Delivery target",
    )
    parser.add_argument("--log-dir", default="/var/log/alrasedah", help="Target directory for local-files/docker")
    parser.add_argument("--container", default="single-node-wazuh.manager-1", help="Docker container name for docker mode")
    args = parser.parse_args()

    if args.list:
        for k, sc in SCENARIOS.items():
            print(f"{k:<34} expected={sc['expected_rules']} mitre={sc['mitre']} | {sc['title']}")
        return 0

    selected = list(SCENARIOS.keys()) if args.scenario == "all" else [args.scenario]
    for s in selected:
        if s not in SCENARIOS:
            print(f"Unknown scenario: {s}", file=sys.stderr)
            return 2

    buffers: Dict[str, List[str]] = {"erp-audit.log": [], "odoo-server.log": [], "erp-raw.json": []}
    for key in selected:
        sc = SCENARIOS[key]
        items = sc["build"]()
        wh_items = [(st, pl) for st, pl in items if st.startswith("webhook_")]
        file_items = [(st, pl) for st, pl in items if not st.startswith("webhook_")]
        if wh_items:
            emitted = run_webhooks_through_collector(wh_items)
            buffers["erp-audit.log"].extend(emitted)
        for st, line in file_items:
            buffers[st].append(line)
        print(f"[EMULATED] {key}: {sc['title']} (expected rules: {sc['expected_rules']})")

    if args.mode == "stdout":
        for fname, lines in buffers.items():
            for ln in lines:
                print(ln)
    elif args.mode == "local-files":
        base = Path(args.log_dir)
        base.mkdir(parents=True, exist_ok=True)
        for fname, lines in buffers.items():
            if not lines:
                continue
            with open(base / fname, "a", encoding="utf-8") as fh:
                for ln in lines:
                    fh.write(ln + "\n")
    elif args.mode == "docker":
        for fname, lines in buffers.items():
            if not lines:
                continue
            payload = "\n".join(lines) + "\n"
            subprocess.run(
                ["docker", "exec", "-i", args.container, "bash", "-c", f"cat >> {args.log_dir}/{fname}"],
                input=payload,
                text=True,
                check=True,
            )
            print(f"  -> Streamed {len(lines)} lines to {args.container}:{args.log_dir}/{fname}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
