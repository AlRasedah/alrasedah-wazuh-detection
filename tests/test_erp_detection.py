#!/usr/bin/env python3
"""Validation and end-to-end test suite for AlRasedah ERP Wazuh decoders,
detection rules, and webhook/API collector bridge.

Run:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import socketserver
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DECODERS_XML = REPO_ROOT / "decoders" / "0930-erp_decoders.xml"
RULES_XML = REPO_ROOT / "rules" / "0930-erp_rules.xml"
COLLECTOR_DIR = REPO_ROOT / "integrations" / "erp_collector"
sys.path.insert(0, str(COLLECTOR_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import erp_collector  # noqa: E402


# ---------------------------------------------------------------------------
# Lightweight Wazuh 4.x Decoder + Rule Engine Simulator (for XML verification)
# ---------------------------------------------------------------------------

# Stand-ins for the stock web-accesslog decoder (0375) and access-log rules (0245),
# which load before etc/decoders and etc/rules on a real manager.
STOCK_ACCESSLOG_RE = re.compile(r'^(\S+) \S+ \S+ .*\[\S+ \S\d+\] "(\w+) (\S+) HTTP\S+" (\d+) ')
STOCK_WEB_RULES: List[Dict[str, Any]] = [
    {"id": 31100, "level": 0, "if_sids": [], "decoded_as": "web-accesslog", "id_pat": None},
    {"id": 31101, "level": 5, "if_sids": [31100], "decoded_as": None, "id_pat": "^4"},
    {"id": 31120, "level": 5, "if_sids": [31100], "decoded_as": None, "id_pat": "^50"},
    {"id": 31122, "level": 5, "if_sids": [31120], "decoded_as": None, "id_pat": "^500"},
]

SYSLOG_PREFIX_RE = re.compile(
    r"^(?:<\d+>\s*)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)\s+(\S+)\s+([A-Za-z0-9_.-]+)(?:\[\d+\])?:\s+(.*)$"
)


def parse_wazuh_xml(path: Path) -> ET.Element:
    text = path.read_text(encoding="utf-8")
    return ET.fromstring(f"<root>\n{text}\n</root>")


def flatten_json(obj: Any, prefix: str = "") -> Dict[str, str]:
    out: Dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                out.update(flatten_json(v, full))
            elif isinstance(v, list):
                out[full] = json.dumps(v)
            elif v is None:
                out[full] = "null"
            elif isinstance(v, bool):
                out[full] = "true" if v else "false"
            else:
                out[full] = str(v)
    return out


class WazuhSimulator:
    """Faithful subset of Wazuh 4.x analysisd decoder & rule evaluation."""

    def __init__(self, decoder_path: Path, rule_path: Path) -> None:
        self.decoder_root = parse_wazuh_xml(decoder_path)
        self.rule_root = parse_wazuh_xml(rule_path)
        self.parents: List[Dict[str, Any]] = []
        self.children_by_parent: Dict[str, List[Dict[str, Any]]] = {}
        self.rules: List[Dict[str, Any]] = []
        self.rules_by_id: Dict[int, Dict[str, Any]] = {}
        self.history: List[Tuple[int, List[str], Dict[str, str]]] = []
        self._load_decoders()
        self._load_rules()

    def _load_decoders(self) -> None:
        for el in self.decoder_root.findall("decoder"):
            d: Dict[str, Any] = {
                "name": el.attrib["name"],
                "parent": el.findtext("parent"),
                "program_name": el.findtext("program_name"),
                "prematch": el.findtext("prematch"),
                "regex": el.findtext("regex"),
                "order": [x.strip() for x in (el.findtext("order") or "").split(",") if x.strip()],
                "plugin_decoder": el.findtext("plugin_decoder"),
                "plugin_offset": (
                    el.find("plugin_decoder").attrib.get("offset")
                    if el.find("plugin_decoder") is not None
                    else None
                ),
            }
            if d["parent"]:
                self.children_by_parent.setdefault(d["parent"], []).append(d)
            else:
                self.parents.append(d)

    def _load_rules(self) -> None:
        for grp in self.rule_root.findall("group"):
            grp_names = [g.strip() for g in grp.attrib.get("name", "").split(",") if g.strip()]
            for rel in grp.findall("rule"):
                rid = int(rel.attrib["id"])
                level = int(rel.attrib["level"])
                frequency = int(rel.attrib["frequency"]) if "frequency" in rel.attrib else None
                timeframe = int(rel.attrib["timeframe"]) if "timeframe" in rel.attrib else None
                if_sids = [
                    int(x.strip())
                    for x in (rel.findtext("if_sid") or "").replace(" ", ",").split(",")
                    if x.strip()
                ]
                if_group = (rel.findtext("if_group") or "").strip() or None
                if_matched_sid = int(rel.findtext("if_matched_sid")) if rel.findtext("if_matched_sid") else None
                if_matched_group = (rel.findtext("if_matched_group") or "").strip() or None
                same_field = (rel.findtext("same_field") or "").strip() or (
                    "srcip" if rel.find("same_source_ip") is not None else None
                )
                different_field = (rel.findtext("different_field") or "").strip() or None
                decoded_as = (rel.findtext("decoded_as") or "").strip() or None
                url_pat = (rel.findtext("url") or "").strip() or None
                id_pat = (rel.findtext("id") or "").strip() or None
                fields = []
                for fel in rel.findall("field"):
                    fields.append(
                        {
                            "name": fel.attrib["name"],
                            "pattern": fel.text or "",
                            "negate": fel.attrib.get("negate", "no").lower() == "yes",
                        }
                    )
                extra_groups = [g.strip() for g in (rel.findtext("group") or "").split(",") if g.strip()]
                rule = {
                    "id": rid,
                    "level": level,
                    "frequency": frequency,
                    "timeframe": timeframe,
                    "if_sids": if_sids,
                    "if_group": if_group,
                    "if_matched_sid": if_matched_sid,
                    "if_matched_group": if_matched_group,
                    "same_field": same_field,
                    "different_field": different_field,
                    "decoded_as": decoded_as,
                    "url_pat": url_pat,
                    "id_pat": id_pat,
                    "fields": fields,
                    "groups": grp_names + extra_groups,
                    "description": rel.findtext("description") or "",
                }
                self.rules.append(rule)
                self.rules_by_id[rid] = rule
        for stock in STOCK_WEB_RULES:
            rule = {
                "frequency": None, "timeframe": None, "if_group": None, "if_matched_sid": None,
                "if_matched_group": None, "same_field": None, "different_field": None, "url_pat": None,
                "fields": [], "groups": ["web", "accesslog"], "description": "stock", "stock": True,
            }
            rule.update(stock)
            self.rules.insert(0, rule)
            self.rules_by_id[rule["id"]] = rule

    def predecode(self, raw_line: str) -> Tuple[str, str]:
        m = SYSLOG_PREFIX_RE.match(raw_line)
        if m:
            return m.group(2), m.group(3)
        return "", raw_line

    def _run_parent(self, parent: Dict[str, Any], log_body: str, pm_match: Optional[re.Match]) -> Tuple[str, Dict[str, str]]:
        fields: Dict[str, str] = {}
        if parent["plugin_decoder"] == "JSON_Decoder":
            text = log_body[pm_match.end() :] if (parent["plugin_offset"] == "after_prematch" and pm_match) else log_body
            parsed = json.loads(text)
            fields.update(flatten_json(parsed))
            return parent["name"], fields

        for child in self.children_by_parent.get(parent["name"], []):
            if child["plugin_decoder"] == "JSON_Decoder":
                text = log_body[pm_match.end() :] if (child["plugin_offset"] == "after_parent" and pm_match) else log_body
                parsed = json.loads(text)
                fields.update(flatten_json(parsed))
                continue
            if child["regex"]:
                rm = re.search(child["regex"], log_body)
                if rm:
                    for fname, val in zip(child["order"], rm.groups()):
                        if val is not None and fname not in fields:
                            fields[fname] = val
        return parent["name"], fields

    def decode(self, raw_line: str) -> Tuple[Optional[str], Dict[str, str]]:
        program_name, log_body = self.predecode(raw_line)

        # Phase 1: In Wazuh 4.x analysisd, program_name decoders run FIRST when program_name is present
        if program_name:
            for parent in self.parents:
                if not parent["program_name"]:
                    continue
                if not re.search(parent["program_name"], program_name):
                    continue
                pm_match = None
                if parent["prematch"]:
                    pm_match = re.search(parent["prematch"], log_body)
                    if not pm_match:
                        continue
                return self._run_parent(parent, log_body, pm_match)

        # Phase 2: Built-in prematch-only 0006-json_decoders.xml runs before custom prematch decoders
        if re.match(r'^\s*\{\s*"', log_body):
            try:
                parsed = json.loads(log_body)
                if isinstance(parsed, dict):
                    return "json", flatten_json(parsed)
            except json.JSONDecodeError:
                pass

        sm = STOCK_ACCESSLOG_RE.match(log_body)
        if sm:
            return "web-accesslog", dict(zip(("srcip", "protocol", "url", "id"), sm.groups()))

        # Phase 3: Custom prematch-only decoders
        for parent in self.parents:
            if parent["program_name"]:
                continue
            pm_match = None
            if parent["prematch"]:
                pm_match = re.search(parent["prematch"], log_body)
                if not pm_match:
                    continue
            return self._run_parent(parent, log_body, pm_match)

        return None, {}

    def _rule_matches(self, rule: Dict[str, Any], decoder_name: str, fields: Dict[str, str], matched_ids: set) -> bool:
        if rule["decoded_as"] and rule["decoded_as"] != decoder_name:
            return False
        if rule["if_sids"] and not any(sid in matched_ids for sid in rule["if_sids"]):
            return False
        if rule["if_group"]:
            matched_groups = {g for sid in matched_ids for g in self.rules_by_id[sid]["groups"]}
            if rule["if_group"] not in matched_groups:
                return False
        if rule["url_pat"] and not re.search(rule["url_pat"], fields.get("url", "")):
            return False
        if rule["id_pat"] and not re.search(rule["id_pat"], fields.get("id", "")):
            return False
        for fc in rule["fields"]:
            val = fields.get(fc["name"], "")
            hit = bool(re.search(fc["pattern"], val)) if val != "" or fc["negate"] else False
            if fc["negate"]:
                if val != "" and re.search(fc["pattern"], val):
                    return False
            else:
                if not hit:
                    return False

        # Correlation check
        if rule["if_matched_sid"] or rule["if_matched_group"]:
            needed = (rule["frequency"] - 1) if rule["frequency"] else 1
            same_f = rule["same_field"]
            diff_f = rule["different_field"]
            cur_same_val = fields.get(same_f, "") if same_f else None
            cur_diff_val = fields.get(diff_f, "") if diff_f else None
            seen_diff = set()
            count = 0
            for prev_id, prev_groups, prev_fields in self.history:
                if rule["if_matched_sid"] and prev_id != rule["if_matched_sid"]:
                    continue
                if rule["if_matched_group"] and rule["if_matched_group"] not in prev_groups:
                    continue
                if same_f:
                    if not cur_same_val or prev_fields.get(same_f) != cur_same_val:
                        continue
                if diff_f:
                    pv = prev_fields.get(diff_f, "")
                    if not cur_diff_val or not pv or pv == cur_diff_val or pv in seen_diff:
                        continue
                    seen_diff.add(pv)
                count += 1
            if count < needed:
                return False

        return True

    def _child_sort_key(self, rule_with_idx: Tuple[int, Dict[str, Any]]) -> Tuple[int, int, int]:
        idx, r = rule_with_idx
        # Wazuh 4.x analysisd evaluates level-0 ignore rules first, then higher levels descending
        is_level_zero = 0 if r["level"] == 0 else 1
        return (is_level_zero, -r["level"], idx)

    def evaluate(self, raw_line: str) -> Tuple[Optional[str], Dict[str, str], Optional[Dict[str, Any]]]:
        decoder_name, fields = self.decode(raw_line)
        if not decoder_name:
            return None, {}, None

        matched_ids: set = set()
        final_rule: Optional[Dict[str, Any]] = None

        # Step 1: evaluate base rules (no if_sid, no if_matched_*)
        for r in self.rules:
            if not r["if_sids"] and not r["if_group"] and not r["if_matched_sid"] and not r["if_matched_group"]:
                if self._rule_matches(r, decoder_name, fields, matched_ids):
                    matched_ids.add(r["id"])
                    final_rule = r
                    break

        # Step 2: descend strictly into direct children of final_rule (Wazuh 4.x tree semantics)
        while final_rule is not None:
            current_id = final_rule["id"]
            candidates = [
                (i, r)
                for i, r in enumerate(self.rules)
                if r["id"] not in matched_ids
                and (current_id in r["if_sids"] or (r["if_group"] and r["if_group"] in final_rule["groups"]))
            ]
            candidates.sort(key=self._child_sort_key)
            advanced = False
            for _, r in candidates:
                if self._rule_matches(r, decoder_name, fields, matched_ids):
                    matched_ids.add(r["id"])
                    final_rule = r
                    advanced = True
                    break
            if not advanced:
                break

        # Step 3: evaluate standalone frequency correlation rules (if_matched_* with no if_sid)
        # Sorted by level descending (matching Wazuh 4.x) and only triggered when current event matches source.
        if final_rule and final_rule["level"] > 0:
            cur_id = final_rule["id"]
            cur_groups = list(final_rule["groups"])
            self.history.append((cur_id, cur_groups, dict(fields)))
            corr_candidates = [
                (i, r)
                for i, r in enumerate(self.rules)
                if r["id"] not in matched_ids and not r["if_sids"] and (r["if_matched_sid"] or r["if_matched_group"])
            ]
            corr_candidates.sort(key=self._child_sort_key)
            for _, r in corr_candidates:
                if r["if_matched_sid"] and cur_id != r["if_matched_sid"]:
                    continue
                if r["if_matched_group"] and r["if_matched_group"] not in cur_groups:
                    continue
                needed = r["frequency"] or 1
                same_f = r["same_field"]
                diff_f = r["different_field"]
                cur_same_val = fields.get(same_f, "") if same_f else None
                field_ok = True
                for fc in r["fields"]:
                    val = fields.get(fc["name"], "")
                    if fc["negate"]:
                        if val != "" and re.search(fc["pattern"], val):
                            field_ok = False
                    elif not re.search(fc["pattern"], val):
                        field_ok = False
                if not field_ok:
                    continue
                seen_diff = set()
                count = 0
                for prev_id, prev_groups, prev_fields in self.history:
                    if r["if_matched_sid"] and prev_id != r["if_matched_sid"]:
                        continue
                    if r["if_matched_group"] and r["if_matched_group"] not in prev_groups:
                        continue
                    if same_f and (not cur_same_val or prev_fields.get(same_f) != cur_same_val):
                        continue
                    if diff_f:
                        pv = prev_fields.get(diff_f, "")
                        if not pv or pv in seen_diff:
                            continue
                        seen_diff.add(pv)
                    count += 1
                if count >= needed:
                    final_rule = r
                    self.history.append((r["id"], list(r["groups"]), dict(fields)))
                    break

        return decoder_name, fields, final_rule


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


class TestXMLIntegrity(unittest.TestCase):
    def test_decoders_xml_well_formed_and_groups_match_order(self) -> None:
        root = parse_wazuh_xml(DECODERS_XML)
        decoders = root.findall("decoder")
        self.assertGreater(len(decoders), 20)

        parents = set()
        for d in decoders:
            if d.find("parent") is None:
                parents.add(d.attrib["name"])

        for d in decoders:
            name = d.attrib["name"]
            parent = d.findtext("parent")
            if parent is not None:
                self.assertIn(parent, parents, f"Decoder {name} references unknown parent {parent}")

            for tag in ("program_name", "prematch", "regex"):
                el = d.find(tag)
                if el is not None and el.text:
                    compiled = re.compile(el.text)
                    if tag == "regex":
                        order_text = d.findtext("order") or ""
                        order_fields = [x.strip() for x in order_text.split(",") if x.strip()]
                        self.assertEqual(
                            compiled.groups,
                            len(order_fields),
                            f"Decoder {name} regex has {compiled.groups} groups but order has {len(order_fields)}: {el.text}",
                        )

    def test_rules_xml_well_formed_unique_ids_and_valid_references(self) -> None:
        # Check no ID collision across ALL rule files in repo
        all_ids: Dict[int, str] = {}
        for xml_file in sorted((REPO_ROOT / "rules").glob("*.xml")):
            rroot = parse_wazuh_xml(xml_file)
            for rel in rroot.findall(".//rule"):
                rid = int(rel.attrib["id"])
                self.assertNotIn(rid, all_ids, f"Duplicate rule ID {rid} in {xml_file.name} and {all_ids.get(rid)}")
                all_ids[rid] = xml_file.name

        sim = WazuhSimulator(DECODERS_XML, RULES_XML)
        erp_ids = {r["id"] for r in sim.rules if not r.get("stock")}
        self.assertGreaterEqual(len(erp_ids), 60)

        active_groups = set()
        for r in sim.rules:
            if r.get("stock"):
                continue
            self.assertTrue(119200 <= r["id"] <= 119399, f"Rule ID {r['id']} outside 119200-119399")
            if r["level"] >= 1:
                active_groups.update(r["groups"])
            for fc in r["fields"]:
                re.compile(fc["pattern"])

        for r in sim.rules:
            if r.get("stock"):
                continue
            for sid in r["if_sids"]:
                self.assertIn(sid, erp_ids, f"Rule {r['id']} if_sid {sid} missing")
            if r["if_matched_sid"]:
                self.assertIn(r["if_matched_sid"], erp_ids)
                self.assertGreaterEqual(
                    sim.rules_by_id[r["if_matched_sid"]]["level"],
                    1,
                    f"Rule {r['id']} if_matched_sid {r['if_matched_sid']} must have level >= 1",
                )
            if r["if_matched_group"]:
                self.assertIn(r["if_matched_group"], active_groups)


class TestERPDecodersAndRules(unittest.TestCase):
    def setUp(self) -> None:
        self.sim = WazuhSimulator(DECODERS_XML, RULES_XML)

    def assertRule(self, line: str, expected_decoder: str, expected_rule_id: int) -> Dict[str, str]:
        dec, fields, rule = self.sim.evaluate(line)
        self.assertEqual(dec, expected_decoder, f"Decoder mismatch for: {line}")
        self.assertIsNotNone(rule, f"No rule matched for: {line} (fields={fields})")
        assert rule is not None
        self.assertEqual(rule["id"], expected_rule_id, f"Rule mismatch for: {line} (got {rule['id']}, fields={fields})")
        return fields

    def test_odoo_native_logs(self) -> None:
        # Login success (normal user)
        f = self.assertRule(
            "2026-08-04 10:43:44,123 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login successful for db:alrasedah_prod login:ahmed@corp.sa from 10.0.10.25",
            "erp-odoo",
            119222,
        )
        self.assertEqual(f["erp.user"], "ahmed@corp.sa")
        self.assertEqual(f["erp.srcip"], "10.0.10.25")
        self.assertEqual(f["srcip"], "10.0.10.25")

        # Login success via syslog-forwarded Odoo
        self.assertRule(
            "Aug  4 10:43:44 odoo01 odoo[12345]: 2026-08-04 10:43:44,123 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login successful for db:alrasedah_prod login:admin from 10.0.10.25",
            "erp-odoo-syslog",
            119215,
        )

        # Failed login for normal user & admin user
        self.assertRule(
            "2026-08-04 10:43:45,456 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login failed for db:alrasedah_prod login:sara@corp.sa from 203.0.113.50",
            "erp-odoo",
            119224,
        )
        self.assertRule(
            "2026-08-04 10:43:46,456 12345 INFO alrasedah_prod odoo.addons.base.models.res_users: Login failed for db:alrasedah_prod login:admin from 203.0.113.50",
            "erp-odoo",
            119216,
        )

        # TOTP fail & disable
        self.assertRule(
            "2026-08-04 10:44:00,100 12345 WARNING alrasedah_prod odoo.addons.auth_totp.models.res_users: TOTP verification failed for login:admin from 203.0.113.50",
            "erp-odoo",
            119282,
        )
        self.assertRule(
            "2026-08-04 10:44:05,100 12345 WARNING alrasedah_prod odoo.addons.auth_totp.models.res_users: 2FA disabled for login:admin from 10.0.10.25",
            "erp-odoo",
            119283,
        )

        # DB operations
        self.assertRule(
            "2026-08-04 10:45:10,222 12345 INFO ? odoo.service.db: DROP DATABASE alrasedah_prod",
            "erp-odoo",
            119235,
        )
        self.assertRule(
            "2026-08-04 10:45:11,222 12345 INFO ? odoo.service.db: DUMP DB: alrasedah_prod",
            "erp-odoo",
            119236,
        )
        self.assertRule(
            "2026-08-04 10:45:12,222 12345 INFO ? odoo.service.db: CREATE DATABASE staging_db",
            "erp-odoo",
            119237,
        )
        self.assertRule(
            "2026-08-04 10:45:13,222 12345 WARNING ? odoo.service.db: AccessDenied: wrong master password",
            "erp-odoo",
            119220,
        )

        # Module install & AccessError
        self.assertRule(
            "2026-08-04 10:46:00,111 12345 INFO alrasedah_prod odoo.modules.loading: module custom_backdoor: installing",
            "erp-odoo",
            119238,
        )
        self.assertRule(
            "2026-08-04 10:46:05,111 12345 WARNING alrasedah_prod odoo.addons.base.models.ir_model: AccessError: uid=14 not allowed to access 'account.move' operation 'unlink'",
            "erp-odoo",
            119231,
        )

        # Werkzeug sensitive endpoints & SQL error
        self.assertRule(
            '2026-08-04 10:47:00,012 12345 INFO ? werkzeug: 203.0.113.50 - - [04/Aug/2026 10:47:00] "GET /web/database/manager HTTP/1.1" 200 - 3 0.002 0.015',
            "erp-odoo",
            119265,
        )
        self.assertRule(
            '2026-08-04 10:47:05,012 12345 INFO alrasedah_prod werkzeug: 10.0.10.25 - - [04/Aug/2026 10:47:05] "POST /web/export/xlsx HTTP/1.1" 200 - 18 0.120 0.450',
            "erp-odoo",
            119256,
        )
        self.assertRule(
            "2026-08-04 10:47:10,012 12345 ERROR alrasedah_prod odoo.sql_db: bad query: SELECT * FROM res_users WHERE id='1'",
            "erp-odoo",
            119266,
        )

    def test_brute_force_and_post_brute_force_takeover_correlation(self) -> None:
        attacker = "198.51.100.77"
        for i in range(7):
            _, _, r = self.sim.evaluate(
                f"2026-08-04 10:50:0{i},000 12345 INFO prod odoo.addons.base.models.res_users: Login failed for db:prod login:admin from {attacker}"
            )
            assert r is not None
            self.assertEqual(r["id"], 119216)

        # 8th admin failure fires privileged brute force (119289)
        _, _, r8 = self.sim.evaluate(
            f"2026-08-04 10:50:08,000 12345 INFO prod odoo.addons.base.models.res_users: Login failed for db:prod login:admin from {attacker}"
        )
        assert r8 is not None
        self.assertEqual(r8["id"], 119289)

        # Subsequent successful admin login from SAME attacker IP fires 119221 (level 15)!
        _, _, r_win = self.sim.evaluate(
            f"2026-08-04 10:51:00,000 12345 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:admin from {attacker}"
        )
        assert r_win is not None
        self.assertEqual(r_win["id"], 119221)
        self.assertEqual(r_win["level"], 15)

    def test_erpnext_frappe_native_logs(self) -> None:
        self.assertRule(
            "2026-08-04 10:46:12,345 WARNING frappe erp.corp.sa: Login failed for user finance@corp.sa from 203.0.113.50",
            "erp-frappe",
            119334,
        )
        self.assertRule(
            "2026-08-04 10:46:15,345 ERROR frappe erp.corp.sa: PermissionError: Not permitted to read doctype='Salary Slip' user=intern@corp.sa",
            "erp-frappe",
            119341,
        )
        # CLF access lines belong to the stock web-accesslog decoder
        self.assertRule(
            '203.0.113.50 - - [04/Aug/2026:10:46:20 +0000] "POST /api/method/frappe.desk.reportview.export_query HTTP/1.1" 200 45210',
            "web-accesslog",
            119285,
        )
        self.assertRule(
            '203.0.113.50 - - [04/Aug/2026:10:46:21 +0000] "GET /api/method/frappe.utils.backups.fetch_latest_backups HTTP/1.1" 200 812',
            "web-accesslog",
            119286,
        )
        self.assertRule(
            '203.0.113.50 - - [04/Aug/2026:10:46:22 +0000] "DELETE /api/resource/Sales%20Invoice/SINV-001 HTTP/1.1" 403 128',
            "web-accesslog",
            119287,
        )
        self.assertRule(
            '203.0.113.50 - - [04/Aug/2026:10:46:23 +0000] "POST /api/method/erpnext.accounts.utils.get_balance HTTP/1.1" 500 97',
            "web-accesslog",
            119325,
        )
        # 15 HTTP 5xx responses from the same IP escalate to burst rule 119326
        for i in range(13):
            self.assertRule(
                f'203.0.113.50 - - [04/Aug/2026:10:46:{24 + i:02d} +0000] "POST /api/method/erpnext.accounts.utils.get_balance HTTP/1.1" 500 97',
                "web-accesslog",
                119325,
            )
        self.assertRule(
            '203.0.113.50 - - [04/Aug/2026:10:46:38 +0000] "POST /api/method/erpnext.accounts.utils.get_balance HTTP/1.1" 500 97',
            "web-accesslog",
            119326,
        )
        self.assertRule(
            '203.0.113.91 - - [04/Aug/2026:10:46:24 +0000] "GET /api/resource/User?filters=1%20union%20select%20password%20from%20tabAuth HTTP/1.1" 400 512',
            "web-accesslog",
            119314,
        )
        _, _, plain = self.sim.evaluate('10.0.0.5 - - [04/Aug/2026:10:46:25 +0000] "GET /index.html HTTP/1.1" 200 612')
        self.assertTrue(plain is None or plain.get("stock"), f"Non-ERP access line hit ERP rule {plain}")

    def test_sap_oracle_dynamics_and_custom_erp(self) -> None:
        # SAP CEF
        self.assertRule(
            "CEF:0|SAP|NetWeaver|7.50|AU2|Logon failed|7|src=203.0.113.50 suser=DDIC cs1=100 cs2=SU01 outcome=failure msg=Wrong password",
            "erp-cef",
            119216,
        )
        self.assertRule(
            "CEF:0|SAP|NetWeaver|7.50|AU6|Audit log stopped|10|src=10.0.10.5 suser=BASISADM cs1=100 cs2=SM19 outcome=success msg=Security audit disabled",
            "erp-cef",
            119242,
        )
        self.assertRule(
            "CEF:0|SAP|NetWeaver|7.50|EU1|ABAP debug|9|src=10.0.10.5 suser=DEV01 cs1=100 cs2=SE38 outcome=success msg=Debugger activated",
            "erp-cef",
            119276,
        )

        # Other ERP vendors on CEF (active auth-failure detection via 119327)
        for idx, (vendor, product) in enumerate(
            (
                ("Infor", "CloudSuite"), ("Epicor", "Kinetic"), ("Sage", "Sage X3"),
                ("Workday", "Workday HCM"), ("IFS", "IFS Cloud"), ("Acumatica", "Acumatica Cloud ERP"),
            )
        ):
            f = self.assertRule(
                f"CEF:0|{vendor}|{product}|1.0|4625|Login failed|5|src=203.0.113.{60 + idx} suser=fin.user outcome=failure",
                "erp-cef",
                119327,
            )
            self.assertEqual(f["erp.vendor"], vendor)

        # Microsoft / Oracle only on ERP products (including case-insensitive vendor names)
        self.assertRule(
            "CEF:0|Microsoft|Dynamics 365 Finance|10.0|RoleAssigned|Role assigned|6|src=10.0.20.5 suser=admin@corp.sa outcome=success",
            "erp-cef",
            119208,
        )
        self.assertRule(
            "CEF:0|Oracle|E-Business Suite|12.2|FND_LOGIN|Login|3|src=10.0.20.6 suser=SYSADMIN outcome=success",
            "erp-cef",
            119215,
        )
        self.assertRule(
            "CEF:0|oracle|Oracle Fusion|24B|FND_LOGIN|Login|3|src=10.0.20.7 suser=finance.user outcome=success",
            "erp-cef",
            119328,
        )
        self.assertRule(
            "CEF:0|INFOR|CloudSuite|1.0|4625|Login failed|5|src=203.0.113.70 suser=admin outcome=failure",
            "erp-cef",
            119216,
        )
        for line in (
            "CEF:0|Microsoft|Microsoft Windows|10|4625|An account failed to log on|5|src=10.0.0.9 suser=bob",
            "CEF:0|Microsoft|Azure AD|1.0|SignIn|Sign-in|3|src=10.0.0.9 suser=bob",
            "CEF:0|Oracle|Database|19c|LOGON|Logon|3|src=10.0.0.9 suser=SYS",
            "CEF:0|Fortinet|FortiGate|7.2|0001|traffic|3|src=10.0.0.9 dst=10.0.0.10",
        ):
            dec, _, _ = self.sim.evaluate(line)
            self.assertIsNone(dec, f"Non-ERP CEF decoded as ERP: {line}")

        # Unlisted vendor that labels itself as ERP is kept and tagged by 119324
        f = self.assertRule(
            "CEF:0|Acme Corp|Acme ERP|3.1|LOGIN_FAIL|Login failed|5|src=203.0.113.77 suser=j.doe outcome=failure",
            "erp-cef",
            119324,
        )
        self.assertEqual(f["erp.vendor"], "Acme Corp")

        # Extension values keep their spaces, and empty values do not bleed into the next key
        f = self.assertRule(
            "CEF:0|SAP|S/4HANA|2023|AU2|Logon failed|7|src=203.0.113.50 suser=John Smith cs1=100 cs2=SU01 cs3=Vendor Master Data outcome=failure msg=Wrong password entered request=/sap/bc/gui/sap/its/webgui",
            "erp-cef",
            119273,
        )
        self.assertEqual(f["erp.user"], "John Smith")
        self.assertEqual(f["srcuser"], "John Smith")
        self.assertEqual(f["erp.entity"], "Vendor Master Data")
        self.assertEqual(f["erp.reason"], "Wrong password entered")
        self.assertEqual(f["erp.client"], "100")
        self.assertEqual(f["url"], "/sap/bc/gui/sap/its/webgui")

        f_empty = self.assertRule(
            "CEF:0|SAP|S/4HANA|2023|AU2|Logon failed|7|src=203.0.113.51 suser= cs1=100 cs2=SU01 outcome=failure",
            "erp-cef",
            119273,
        )
        self.assertNotIn("erp.user", f_empty)
        self.assertNotIn("srcuser", f_empty)
        self.assertEqual(f_empty["erp.client"], "100")
        self.assertEqual(f_empty["erp.tcode"], "SU01")

        # SAP SAL (KV and pipe)
        self.assertRule(
            'SAP_SAL: client=100 user=FIN01 event=AUW tcode=SE16N src=10.0.10.9 outcome=success msg="Table display started"',
            "erp-sap-sal",
            119281,
        )
        self.assertRule(
            "SAP_SAL|20260804|104344|100|RFCUSER|AU5|SM59|203.0.113.50|RFC logon failed",
            "erp-sap-sal",
            119275,
        )

        # Dynamics 365 raw JSON
        self.assertRule(
            json.dumps(
                {
                    "Workload": "Dynamics365",
                    "RecordType": 15,
                    "Operation": "AssignUserRoles",
                    "UserId": "admin@corp.sa",
                    "ClientIP": "203.0.113.50",
                }
            ),
            "json",
            119277,
        )

        # Oracle Fusion raw JSON
        self.assertRule(
            json.dumps(
                {
                    "eventType": "com.oraclecloud.fusion.iam.role.assign",
                    "data": {"identity": {"principalName": "ora_admin", "ipAddress": "10.0.20.5"}},
                }
            ),
            "json",
            119278,
        )

        # Custom ERP prefixed JSON, syslog JSON, raw JSON, and erp-kv
        canonical_payload = json.dumps(
            {
                "schema": "alrasedah.erp.v1",
                "srcip": "10.0.5.12",
                "srcuser": "ahmed@corp.sa",
                "erp": {
                    "vendor": "custom_erp",
                    "instance": "erp-prod-01",
                    "category": "financial",
                    "action": "vendor_bank_update",
                    "outcome": "success",
                    "severity": "high",
                    "srcip": "10.0.5.12",
                    "user": "ahmed@corp.sa",
                    "entity": "vendor_bank_account",
                    "record_id": "VND-1042",
                },
            }
        )
        self.assertRule("erp-audit: " + canonical_payload, "erp-audit", 119250)
        self.assertRule("Dec 11 21:00:00 erp01 erp-audit[42]: " + canonical_payload, "erp-audit-syslog", 119250)
        self.assertRule(canonical_payload, "json", 119250)

        self.assertRule(
            'erp-kv: vendor=myerp instance=prod-01 category=financial action=invoice_delete outcome=success user=ahmed src=10.0.5.12 entity=invoice record_id=INV-9921 amount=45000 currency=SAR reason="Manual purge"',
            "erp-kv",
            119251,
        )

        # Custom ERP unknown action with elevated severity -> catch-all 119280
        self.assertRule(
            'erp-kv: vendor=myerp instance=prod-01 category=configuration action=zatca_cert_rotated outcome=success severity=warning user=ops src=10.0.5.12',
            "erp-kv",
            119280,
        )

        # Generic custom ERP action="disabled" must NOT falsely trigger MFA disabled (119218)
        self.assertRule(
            'erp-kv: vendor=myerp instance=prod-01 category=configuration action=disabled outcome=success severity=info user=ops src=10.0.5.12',
            "erp-kv",
            119210,  # stays at level-0 base, no false positive!
        )

    def test_advanced_fraud_ato_rce_and_killchain_use_cases(self) -> None:
        def canon(erp: Dict[str, Any]) -> str:
            return "erp-audit: " + json.dumps(
                {"schema": "alrasedah.erp.v1", "srcip": erp.get("srcip", ""), "srcuser": erp.get("user", ""), "erp": erp}
            )

        # 1. ZATCA / Tax tampering (119290) & SoD self-approval (119291) & Closed period (119296)
        self.assertRule(
            canon({"vendor": "odoo", "action": "zatca_config_changed", "user": "tax_admin", "srcip": "10.0.5.1", "entity": "l10n_sa_edi.certificate"}),
            "erp-audit",
            119290,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "self_approval", "user": "buyer1", "srcip": "10.0.5.2", "entity": "po", "record_id": "PO-1", "amount": "90000", "currency": "SAR"}),
            "erp-audit",
            119291,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "closed_period_modified", "user": "acct1", "srcip": "10.0.5.3", "entity": "fiscal_period", "record_id": "FY25"}),
            "erp-audit",
            119296,
        )

        # 2. 3-Stage BEC Vendor Fraud Chain: Create Vendor (119292) -> Change IBAN (119293) -> Approve Payment (119294)
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "vendor_created", "user": "insider1", "srcip": "10.0.5.44", "entity": "supplier", "record_id": "VND-9099"}),
            "erp-audit",
            119292,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "vendor_bank_update", "user": "insider1", "srcip": "10.0.5.44", "entity": "vendor_bank_account", "record_id": "VND-9099"}),
            "erp-audit",
            119293,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "payment_approve", "user": "treasury1", "srcip": "10.0.5.50", "entity": "wire", "record_id": "VND-9099", "amount": "250000", "currency": "SAR"}),
            "erp-audit",
            119294,
        )

        # 3. Password spraying across 6 different users from one IP (119300)
        for i, u in enumerate(["u1@c.sa", "u2@c.sa", "u3@c.sa", "u4@c.sa", "u5@c.sa", "u6@c.sa"]):
            expected = 119300 if i == 5 else 119224
            self.assertRule(
                f"2026-12-11 18:10:0{i},100 12345 INFO prod odoo.addons.base.models.res_users: Login failed for db:prod login:{u} from 198.51.100.201",
                "erp-odoo",
                expected,
            )

        # 4. Concurrent multi-IP login for same user (119301)
        self.assertRule(
            "2026-12-11 18:11:01,100 12345 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:cfo@corp.sa from 10.0.10.15",
            "erp-odoo",
            119222,
        )
        self.assertRule(
            "2026-12-11 18:11:10,100 12345 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:cfo@corp.sa from 203.0.113.199",
            "erp-odoo",
            119301,
        )

        # 5. SSO hijack (119303), Impersonation (119302), SSTI payload (119310), Webshell upload (119311)
        self.assertRule(
            canon({"vendor": "odoo", "action": "sso_config_modified", "user": "it_admin", "srcip": "10.0.5.8", "entity": "auth.oauth.provider"}),
            "erp-audit",
            119303,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "user_impersonated", "user": "support", "target_user": "ceo", "srcip": "10.0.5.9"}),
            "erp-audit",
            119302,
        )
        self.assertRule(
            '2026-12-11 18:12:00,100 12345 INFO prod werkzeug: 203.0.113.91 - - [11/Dec/2026 18:12:00] "GET /web/report?q=__class__.__mro__[1].os.system(id) HTTP/1.1" 500 - 2 0.002 0.01',
            "erp-odoo",
            119310,
        )
        self.assertRule(
            'erp-kv: vendor=myerp action=file_uploaded user=portal1 src=203.0.113.91 entity=attachment filename=shell.php',
            "erp-kv",
            119311,
        )

        # 6. Post-privilege-escalation impact (119226 -> 119321)
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "role_assigned", "user": "ops", "target_user": "svc", "role": "System Administrator", "srcip": "198.51.100.145"}),
            "erp-audit",
            119226,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "script_modified", "user": "svc", "entity": "ir.actions.server", "srcip": "198.51.100.145"}),
            "erp-audit",
            119321,
        )

        # 7. API key mint -> immediate bulk export (119219 -> 119313) & mass harvesting (119320)
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "api_key_created", "user": "sales_ex", "srcip": "198.51.100.160"}),
            "erp-audit",
            119219,
        )
        self.assertRule(
            canon({"vendor": "custom_erp", "action": "bulk_export", "user": "sales_ex", "entity": "customers", "srcip": "198.51.100.160"}),
            "erp-audit",
            119313,
        )

        # 8. Odoo external RPC enumeration burst (119322 -> 119323)
        for i in range(12):
            expected = 119323 if i == 11 else 119322
            self.assertRule(
                '2026-12-11 18:13:00,100 12345 INFO prod werkzeug: 203.0.113.210 - - [11/Dec/2026 18:13:00] "POST /xmlrpc/2/object HTTP/1.1" 200 - 4 0.002 0.009',
                "erp-odoo",
                expected,
            )

    def test_negative_non_erp_logs_do_not_match(self) -> None:
        non_erp_samples = [
            "Dec 11 21:00:00 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 51234 ssh2",
            '10.0.0.5 - - [04/Aug/2026:10:43:44 +0000] "GET /index.html HTTP/1.1" 200 612 "-" "Mozilla/5.0"',
            'id=firewall sn=0040AABBCC01 time="2026-08-04 10:43:44" fw=192.0.2.1 pri=1 c=0 m=1099 msg="DNS rebind attack blocked"',
            '{"type":"Event::Endpoint::Threat::Detected","dhost":"PC01","suser":"alice"}',
        ]
        for line in non_erp_samples:
            dec, _, rule = self.sim.evaluate(line)
            if dec in ("json", "web-accesslog"):
                self.assertTrue(rule is None or rule.get("stock"), f"Non-ERP line falsely matched ERP rule: {line}")
            else:
                self.assertFalse(dec and dec.startswith("erp-"), f"Non-ERP line falsely matched ERP decoder {dec}: {line}")
                self.assertTrue(rule is None or rule.get("stock"), f"Non-ERP line falsely matched ERP rule: {line}")


class TestERPRegressionCases(unittest.TestCase):
    def test_regression_cases(self) -> None:
        from erp_regression_cases import CASES

        for name, steps in CASES.items():
            sim = WazuhSimulator(DECODERS_XML, RULES_XML)
            for i, (line, want_dec, want_rule) in enumerate(steps):
                dec, _, rule = sim.evaluate(line)
                with self.subTest(case=name, step=i):
                    if want_dec == "!erp":
                        self.assertFalse(dec and dec.startswith("erp-"), f"{name}: decoded as {dec}")
                        self.assertTrue(rule is None or rule.get("stock") or not 119200 <= rule["id"] <= 119399, f"{name}: hit {rule and rule['id']}")
                        continue
                    if want_dec is not None:
                        self.assertEqual(dec, want_dec, f"{name} step {i}")
                    if want_rule is not None:
                        self.assertEqual(rule and rule["id"], want_rule, f"{name} step {i}")

    def test_frequency_sources_have_one_parent(self) -> None:
        # analysisd records an event once per tree position of the rule that matched it,
        # so a source with several if_sid parents is counted several times.
        sim = WazuhSimulator(DECODERS_XML, RULES_XML)
        erp = [r for r in sim.rules if not r.get("stock")]

        def positions(r: Dict[str, Any]) -> int:
            if r["if_sids"]:
                return sum(positions(sim.rules_by_id[p]) for p in r["if_sids"])
            return 1

        for corr in erp:
            if not (corr["frequency"] and corr["if_matched_group"]):
                continue
            for src in erp:
                if src["if_group"] or corr["if_matched_group"] not in src["groups"]:
                    continue
                self.assertEqual(positions(src), 1, f"Rule {src['id']} feeds {corr['id']} from more than one parent")


class TestERPCollectorEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmpdir.name, "erp-audit.log")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.writer = erp_collector.RotatingEventWriter(self.log_path, output_format="prefixed_json")
        self.state = erp_collector.StateStore(self.state_path)
        self.sim = WazuhSimulator(DECODERS_XML, RULES_XML)

    def tearDown(self) -> None:
        self.writer.close()
        self.tmpdir.cleanup()

    def test_webhook_server_hmac_bearer_batch_and_injection_defense(self) -> None:
        secret = "super-secret-hmac-key"
        bearer = "odoo-bearer-token-123"
        sources = {
            "custom-erp": {
                "id": "custom-erp",
                "vendor": "custom_erp",
                "instance": "inhouse-prod",
                "preset": "generic",
                "auth": {"type": "hmac_sha256", "header": "X-ERP-Signature", "secret": secret},
                "field_map": {
                    "action": "event_type",
                    "user": "actor.email",
                    "srcip": "request.ip",
                    "entity": "resource.type",
                    "record_id": "resource.id",
                },
                "action_map": {"bank.iban.changed": "vendor_bank_update"},
            },
            "odoo-hook": {
                "id": "odoo-hook",
                "vendor": "odoo",
                "instance": "odoo-prod",
                "preset": "odoo",
                "auth": {"type": "bearer", "token": bearer},
                "field_map": {"entity": "_model", "action": "_action", "user": "write_uid"},
            },
        }
        handler = erp_collector.make_webhook_handler(sources, self.writer)
        httpd = erp_collector.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        try:
            # 1. Health endpoint
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz") as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode())["status"], "ok")

            # 2. Signed custom ERP webhook with newline injection attempt
            body = json.dumps(
                {
                    "event_type": "bank.iban.changed",
                    "actor": {"email": "ahmed@corp.sa\nerp-audit: {\"forged\":true}"},
                    "request": {"ip": "10.0.5.12"},
                    "resource": {"type": "vendor_bank_account", "id": "VND-42"},
                }
            ).encode("utf-8")
            sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/custom-erp",
                data=body,
                headers={"Content-Type": "application/json", "X-ERP-Signature": sig},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 202)
                self.assertEqual(json.loads(resp.read().decode())["ingested"], 1)

            # 3. Invalid HMAC signature -> 401 + emits webhook_auth_failed
            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/custom-erp",
                data=body,
                headers={"Content-Type": "application/json", "X-ERP-Signature": "sha256=deadbeef"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req)
            self.assertEqual(ctx.exception.code, 401)

            # 4. Odoo Bearer webhook batch array
            odoo_body = json.dumps(
                [
                    {"_model": "res.partner.bank", "_action": "write", "write_uid": "finance@corp.sa", "id": 9},
                    {"_model": "ir.actions.server", "_action": "create", "write_uid": "dev@corp.sa", "id": 10},
                ]
            ).encode("utf-8")
            odoo_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/odoo-hook",
                data=odoo_body,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"},
                method="POST",
            )
            with urllib.request.urlopen(odoo_req) as resp:
                self.assertEqual(resp.status, 202)
                self.assertEqual(json.loads(resp.read().decode())["ingested"], 2)
        finally:
            httpd.shutdown()
            httpd.server_close()

        lines = Path(self.log_path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4, f"Expected exactly 4 sanitized lines, got {len(lines)}")

        # Feed EVERY emitted line through our Wazuh XML decoder + rule simulator!
        dec0, f0, r0 = self.sim.evaluate(lines[0])
        self.assertEqual(dec0, "erp-audit")
        self.assertEqual(r0["id"], 119250)  # vendor_bank_update
        self.assertNotIn("\n", f0["erp.user"])

        dec1, _, r1 = self.sim.evaluate(lines[1])
        self.assertEqual(dec1, "erp-audit")
        self.assertEqual(r1["id"], 119270)  # webhook_auth_failed

        dec2, _, r2 = self.sim.evaluate(lines[2])
        self.assertEqual(dec2, "erp-audit")
        self.assertEqual(r2["id"], 119250)  # Odoo res.partner.bank write -> vendor_bank_update

        dec3, _, r3 = self.sim.evaluate(lines[3])
        self.assertEqual(dec3, "erp-audit")
        self.assertEqual(r3["id"], 119239)  # Odoo ir.actions.server create -> script_modified

    def test_api_pollers_rest_odoo_jsonrpc_and_erpnext_incremental(self) -> None:
        rest_events = [
            {"id": 101, "type": "privilege_escalated", "actor": {"username": "ops", "ip": "10.0.1.5"}, "role": "System Administrator", "target_user": "bob"},
            {"id": 102, "type": "bulk_export", "actor": {"username": "sales1", "ip": "10.0.1.6"}, "entity": "customers"},
        ]

        class MockERPAPIHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/v1/audit"):
                    data = json.dumps({"events": rest_events}).encode()
                elif self.path.startswith("/api/resource/Activity"):
                    data = json.dumps(
                        {
                            "data": [
                                {
                                    "name": "ACT-1",
                                    "modified": "2026-08-04 10:00:00",
                                    "user": "finance@corp.sa",
                                    "operation": "Login",
                                    "status": "Failed",
                                    "ip_address": "203.0.113.50",
                                }
                            ]
                        }
                    ).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode())
                params = payload.get("params", {})
                if params.get("service") == "common":
                    resp = {"jsonrpc": "2.0", "id": 1, "result": 2}
                else:
                    domain = params["args"][5][0]
                    last_id = domain[0][2]
                    recs = [
                        {
                            "id": 55,
                            "create_date": "2026-08-04 10:05:00",
                            "user_id": [2, "admin"],
                            "model_id": [99, "account.move"],
                            "res_id": 778,
                            "method": "unlink",
                            "name": "INV/2026/00778",
                        }
                    ]
                    resp = {"jsonrpc": "2.0", "id": 2, "result": [r for r in recs if r["id"] > last_id]}
                data = json.dumps(resp).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        mock_server = erp_collector.ThreadingHTTPServer(("127.0.0.1", 0), MockERPAPIHandler)
        mport = mock_server.server_address[1]
        threading.Thread(target=mock_server.serve_forever, daemon=True).start()

        poll_sources = [
            {
                "id": "custom-rest",
                "type": "rest",
                "vendor": "custom_erp",
                "url": f"http://127.0.0.1:{mport}/v1/audit",
                "items_path": "events",
                "cursor_field": "id",
                "since_param": "after_id",
                "field_map": {"action": "type", "user": "actor.username", "srcip": "actor.ip"},
            },
            {
                "id": "odoo-rpc",
                "type": "odoo_jsonrpc",
                "url": f"http://127.0.0.1:{mport}",
                "database": "alrasedah_prod",
                "username": "siem",
                "api_key": "secret",
            },
            {
                "id": "erpnext-api",
                "type": "erpnext_rest",
                "url": f"http://127.0.0.1:{mport}",
                "doctype": "Activity Log",
                "auth": {"type": "frappe_token", "api_key": "k", "api_secret": "s"},
            },
        ]

        try:
            # First cycle pulls all 4 events across 3 sources
            r1 = erp_collector.run_poll_cycle(poll_sources, self.state, self.writer)
            self.assertEqual(r1, {"custom-rest": 2, "odoo-rpc": 1, "erpnext-api": 1})

            # Second cycle pulls 0 duplicates for custom-rest and odoo-rpc
            r2 = erp_collector.run_poll_cycle(poll_sources[:2], self.state, self.writer)
            self.assertEqual(r2, {"custom-rest": 0, "odoo-rpc": 0})
        finally:
            mock_server.shutdown()
            mock_server.server_close()

        lines = Path(self.log_path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        evaluated = [self.sim.evaluate(line) for line in lines]
        matched_rules = [ev[2]["id"] for ev in evaluated]
        self.assertEqual(matched_rules, [119226, 119254, 119251, 119212])
        self.assertEqual(evaluated[2][1]["erp.user"], "admin")


if __name__ == "__main__":
    unittest.main()
