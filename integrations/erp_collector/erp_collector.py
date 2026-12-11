#!/usr/bin/env python3
"""AlRasedah ERP Webhook & API Collector Bridge for Wazuh 4.x.

Zero-dependency Python 3 (stdlib only) collector that bridges ERP webhooks and
REST / JSON-RPC APIs into canonical single-line logs consumed by Wazuh's
decoders/0930-erp_decoders.xml and rules/0930-erp_rules.xml.

Modes:
  - webhook : Listen for HTTP(S) webhooks from Odoo, ERPNext, Dynamics 365,
              Oracle, or any custom-made ERP (with HMAC-SHA256 / Bearer auth
              and configurable dot-path field mapping).
  - poll    : Poll configured ERP APIs (Generic REST, Odoo JSON-RPC,
              ERPNext/Frappe REST) incrementally using a persistent state file.
  - both    : Run webhook server and API pollers concurrently.

Output formats:
  - prefixed_json (default): "erp-audit: {...}" -> decoded by 'erp-audit'
  - raw_json               : "{...}"            -> decoded by 'json' (rule 119202)
  - kv                     : "erp-kv: k=v ..."  -> decoded by 'erp-kv'
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import http.server
import json
import logging
import os
import re
import signal
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = "alrasedah.erp.v1"
DEFAULT_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")

LOG = logging.getLogger("alrasedah.erp_collector")


# ---------------------------------------------------------------------------
# Helpers: sanitization, dot-path extraction, canonical normalization
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_scalar(value: Any, max_len: int = 1024) -> str:
    """Flatten any value to a single-line safe string (prevents log injection)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, dict)):
        text = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    else:
        text = str(value)
    text = CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def get_by_path(obj: Any, path: str) -> Any:
    """Resolve a dot-separated path (e.g. 'actor.email' or 'items.0.id')."""
    if not path or not isinstance(obj, dict):
        return None
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def extract_first(payload: Dict[str, Any], spec: Any) -> Any:
    """Extract first non-empty value matching a dot-path string or list of paths."""
    if not spec:
        return None
    paths = [spec] if isinstance(spec, str) else list(spec)
    for p in paths:
        val = get_by_path(payload, p)
        if val is not None and val != "":
            return val
    return None


def resolve_secret(value: Optional[str]) -> str:
    """Resolve literal secrets or 'env:VAR_NAME' references."""
    if not value:
        return ""
    if value.startswith("env:"):
        return os.environ.get(value[4:], "")
    return value


# Default heuristic paths for generic/custom ERPs when no custom field_map is provided
DEFAULT_FIELD_PATHS: Dict[str, List[str]] = {
    "timestamp": ["timestamp", "time", "created_at", "event_time", "occurred_at", "date", "CreationTime"],
    "category": ["erp.category", "category", "event_category", "domain"],
    "action": ["erp.action", "action", "event", "event_type", "eventType", "operation", "Operation", "method", "type"],
    "outcome": ["erp.outcome", "outcome", "result", "status_text", "ResultStatus", "success"],
    "severity": ["erp.severity", "severity", "level", "priority"],
    "srcip": ["erp.srcip", "srcip", "src_ip", "ip", "ip_address", "client_ip", "ClientIP", "remote_addr", "actor.ip", "request.ip"],
    "user": ["erp.user", "user", "srcuser", "username", "login", "actor", "actor.email", "actor.username", "UserId", "user_id", "owner", "create_uid"],
    "target_user": ["erp.target_user", "target_user", "target.user", "affected_user", "duser"],
    "role": ["erp.role", "role", "group", "groups", "privilege", "role_name"],
    "auth_method": ["erp.auth_method", "auth_method", "authentication_method"],
    "database": ["erp.database", "database", "db", "tenant", "site", "company"],
    "module": ["erp.module", "module", "app", "application", "service", "Workload"],
    "entity": ["erp.entity", "entity", "model", "model_name", "doctype", "ref_doctype", "resource", "object_type", "EntityName"],
    "record_id": ["erp.record_id", "record_id", "res_id", "docname", "ref_name", "object_id", "ObjectId", "id"],
    "http_method": ["erp.http_method", "http_method", "request.method"],
    "url": ["erp.url", "url", "path", "endpoint", "request.url", "request.path"],
    "status": ["erp.status", "http_status", "status_code", "status"],
    "amount": ["erp.amount", "amount", "total", "amount_total", "grand_total"],
    "currency": ["erp.currency", "currency", "currency_code"],
    "reason": ["erp.reason", "reason", "message", "msg", "detail", "error", "subject", "description"],
    "correlation_id": ["erp.correlation_id", "correlation_id", "request_id", "trace_id"],
    "filename": ["erp.filename", "filename", "file_name", "attachment_name", "datas_fname"],
}

# Vendor-specific default action synonyms -> canonical alrasedah.erp.v1 actions
BUILTIN_ACTION_MAP: Dict[str, str] = {
    # Auth
    "userloggedin": "login_success",
    "login": "login_success",
    "auth.login.success": "login_success",
    "userloginfailed": "login_failed",
    "auth.login.failed": "login_failed",
    "login_failure": "login_failed",
    "authentication_failed": "login_failed",
    "totp_fail": "mfa_failed",
    "mfa_failure": "mfa_failed",
    "disable_mfa": "mfa_disabled",
    # IAM
    "add user": "user_created",
    "delete user": "user_deleted",
    "assignuserroles": "role_assigned",
    "removeuserroles": "role_modified",
    "createsecurityrole": "role_modified",
    "updatesecurityrole": "role_modified",
    "deletesecurityrole": "role_modified",
    # Data & Financial
    "exporttoexcel": "bulk_export",
    "export": "record_export",
    "bulkdelete": "bulk_delete",
    "disableaudit": "audit_disabled",
    "deleteauditdata": "audit_disabled",
    "updatebankaccount": "vendor_bank_update",
}

CANONICAL_ERP_KEYS = {
    "vendor",
    "instance",
    "database",
    "category",
    "action",
    "outcome",
    "severity",
    "srcip",
    "user",
    "target_user",
    "role",
    "auth_method",
    "module",
    "entity",
    "record_id",
    "http_method",
    "url",
    "status",
    "amount",
    "currency",
    "reason",
    "correlation_id",
    "filename",
    "extra",
}


def infer_category(action: str, entity: str) -> str:
    a = action.lower()
    e = entity.lower()
    if any(k in a for k in ("login", "logout", "mfa", "totp", "2fa", "password", "token", "api_key", "impersonat", "sudo_login")):
        return "authentication"
    if any(k in a for k in ("role", "privilege", "permission", "user_created", "user_deleted", "user_disabled", "sso_", "oauth_", "ldap_")):
        return "iam"
    if "access_denied" in a:
        return "authorization"
    if any(k in a for k in ("db_", "database")):
        return "database"
    if any(k in a for k in ("audit_", "module_", "script_", "cron_", "webhook_modified", "webhook_url", "config_", "debug_", "smtp_", "integration_")):
        return "configuration"
    if any(k in a for k in ("bank", "iban", "invoice", "payment", "journal", "wire", "disbursement", "zatca", "tax_", "sod_", "self_approval", "approval_bypass", "credit_note", "writeoff", "price_override", "closed_period", "fiscal_lock", "backdated", "vendor_created", "supplier_created")) or any(
        k in e for k in ("bank", "invoice", "account.move", "payment", "journal", "account.tax", "l10n_sa")
    ):
        return "financial"
    if any(k in a for k in ("payroll", "salary", "hr_", "employee_created")) or any(k in e for k in ("payslip", "salary", "payroll", "hr.employee")):
        return "hr_payroll"
    if any(k in a for k in ("export", "bulk_delete", "mass_delete", "file_uploaded")):
        return "data_access"
    if any(k in a for k in ("webhook", "api_", "sql_error", "admin_endpoint")):
        return "api"
    return "system"


def normalize_odoo_action(raw_action: str, entity: str, payload: Dict[str, Any]) -> str:
    """Promote Odoo ORM model + CRUD operations into security-meaningful canonical actions."""
    act = raw_action.lower().strip()
    ent = entity.lower().strip()
    if ent == "res.partner.bank" and act in ("create", "write", "update", "unlink"):
        return "vendor_bank_update"
    if ent in ("l10n_sa_edi.certificate", "l10n_sa.edi", "account.edi.format") and act in ("create", "write", "update", "unlink"):
        return "zatca_config_changed"
    if ent == "account.tax" and act in ("create", "write", "update", "unlink"):
        return "tax_config_modified"
    if ent in ("account.move", "account.payment"):
        if act in ("unlink", "delete"):
            return "invoice_delete" if ent == "account.move" else "payment_delete"
        if act in ("write", "update"):
            return "invoice_modify" if ent == "account.move" else "payment_modify"
    if ent in ("hr.payslip", "hr.contract") and act in ("create", "write", "unlink"):
        return "payroll_modify"
    if ent == "hr.employee" and act == "create":
        return "employee_created"
    if ent == "res.partner" and act == "create":
        return "vendor_created"
    if ent in ("ir.actions.server", "ir.cron", "base.automation") and act in ("create", "write", "unlink"):
        return "script_modified" if ent != "ir.cron" else "cron_modified"
    if ent in ("auth.oauth.provider", "res.company.ldap", "auth_saml.provider") and act in ("create", "write", "unlink"):
        return "sso_config_modified"
    if ent == "ir.mail_server" and act in ("create", "write", "unlink"):
        return "smtp_config_modified"
    if ent == "ir.attachment" and act in ("create", "write"):
        return "file_uploaded"
    if ent in ("ir.model.access", "ir.rule") and act in ("create", "write", "unlink"):
        return "permission_modified"
    if ent == "res.groups" and act in ("write", "update"):
        return "role_assigned"
    if ent == "res.users":
        if act == "create":
            return "user_created"
        if act in ("unlink", "delete"):
            return "user_deleted"
        if "groups_id" in json.dumps(payload):
            return "role_assigned"
    if ent == "ir.module.module":
        state = sanitize_scalar(payload.get("state", "")).lower()
        if "install" in state or act == "install":
            return "module_install"
        if "upgrade" in state or act == "upgrade":
            return "module_upgrade"
        if "uninstall" in state or act == "uninstall":
            return "module_uninstall"
    return act


def normalize_erpnext_action(raw_action: str, entity: str, payload: Dict[str, Any]) -> str:
    """Promote ERPNext/Frappe DocTypes & Activity/Access Logs into canonical actions."""
    act = raw_action.lower().strip()
    ent = entity.lower().strip()
    subject = sanitize_scalar(payload.get("subject", "")).lower()
    operation = sanitize_scalar(payload.get("operation", "")).lower()

    if operation == "login" or "logged in" in subject:
        status = sanitize_scalar(payload.get("status", "")).lower()
        return "login_failed" if status == "failed" else "login_success"
    if ent == "access log" or sanitize_scalar(payload.get("export_from", "")):
        return "bulk_export"
    if ent == "bank account" and act in ("create", "update", "write", "on_update", "after_insert"):
        return "vendor_bank_update"
    if ent in ("social login key", "ldap settings", "oauth provider settings"):
        return "sso_config_modified"
    if ent in ("email account", "email domain"):
        return "smtp_config_modified"
    if ent == "file" and act in ("create", "after_insert", "update", "on_update"):
        return "file_uploaded"
    if ent == "supplier" and act in ("create", "after_insert"):
        return "vendor_created"
    if ent == "employee" and act in ("create", "after_insert"):
        return "employee_created"
    if ent in ("period closing voucher", "accounts settings") and act in ("create", "update", "on_update", "on_cancel"):
        return "closed_period_modified"
    if ent in ("sales invoice", "purchase invoice", "journal entry", "payment entry"):
        if act in ("delete", "on_trash", "cancel", "on_cancel"):
            return "invoice_delete" if "invoice" in ent else "journal_modify"
        if act in ("update", "write", "on_update"):
            return "invoice_modify" if "invoice" in ent else "payment_modify"
    if ent in ("salary slip", "payroll entry"):
        return "payroll_modify"
    if ent in ("server script", "scheduled job type", "webhook"):
        return "script_modified" if "script" in ent else ("cron_modified" if "job" in ent else "webhook_modified")
    if ent in ("user", "has role", "role", "custom docperm"):
        if ent == "user" and act in ("create", "after_insert"):
            return "user_created"
        return "role_assigned" if "role" in ent else "permission_modified"
    return act


def normalize_event(
    payload: Dict[str, Any],
    source_cfg: Dict[str, Any],
    peer_ip: str = "",
) -> Dict[str, Any]:
    """Normalize any ERP webhook or API payload into alrasedah.erp.v1."""
    vendor = sanitize_scalar(source_cfg.get("vendor") or payload.get("vendor") or "custom_erp").lower()
    instance = sanitize_scalar(source_cfg.get("instance") or source_cfg.get("id") or "default")
    preset = sanitize_scalar(source_cfg.get("preset") or vendor or "generic").lower()
    field_map: Dict[str, Any] = source_cfg.get("field_map") or {}
    action_map: Dict[str, str] = {
        k.lower(): v for k, v in (source_cfg.get("action_map") or {}).items()
    }

    # Already canonical? Keep fields cleanly sanitized and ensure top-level srcip/srcuser
    if payload.get("schema") == SCHEMA_VERSION and isinstance(payload.get("erp"), dict):
        erp_in = payload["erp"]
        erp_out: Dict[str, Any] = {}
        for k in CANONICAL_ERP_KEYS:
            if k == "extra":
                continue
            val = erp_in.get(k)
            if val is not None and val != "":
                erp_out[k] = sanitize_scalar(val)
        erp_out.setdefault("vendor", vendor)
        erp_out.setdefault("instance", instance)
        if not erp_out.get("srcip") and peer_ip:
            erp_out["srcip"] = sanitize_scalar(peer_ip)
        if isinstance(erp_in.get("extra"), dict) and erp_in["extra"]:
            erp_out["extra"] = {
                sanitize_scalar(ek, 64): sanitize_scalar(ev, 512)
                for ek, ev in list(erp_in["extra"].items())[:24]
            }
        return {
            "schema": SCHEMA_VERSION,
            "timestamp": sanitize_scalar(payload.get("timestamp") or utc_now_iso()),
            "srcip": sanitize_scalar(payload.get("srcip") or erp_out.get("srcip") or ""),
            "srcuser": sanitize_scalar(payload.get("srcuser") or erp_out.get("user") or ""),
            "erp": erp_out,
        }

    extracted: Dict[str, str] = {}
    for canonical_field, default_paths in DEFAULT_FIELD_PATHS.items():
        val = None
        if canonical_field in field_map:
            val = extract_first(payload, field_map[canonical_field])
        if val is None or val == "":
            val = extract_first(payload, default_paths)
        # Unwrap Odoo relational [id, "Display Name"] tuples (user_id, write_uid, model_id, etc.)
        if isinstance(val, list) and len(val) == 2 and isinstance(val[0], int) and isinstance(val[1], str):
            val = val[1]
        if val is not None and val != "":
            extracted[canonical_field] = sanitize_scalar(val)

    # Fallback for Odoo JSON-RPC / auditlog tuple fields not listed in DEFAULT_FIELD_PATHS
    for tuple_key, target_field in (("user_id", "user"), ("create_uid", "user"), ("write_uid", "user"), ("model_id", "entity")):
        raw_val = payload.get(tuple_key)
        if isinstance(raw_val, list) and len(raw_val) >= 2 and not extracted.get(target_field):
            extracted[target_field] = sanitize_scalar(raw_val[1])

    raw_action = extracted.get("action") or "erp_event"
    entity = extracted.get("entity", "")

    # Apply explicit user action_map -> vendor normalizer -> builtin synonym map
    mapped_action = action_map.get(raw_action.lower())
    if not mapped_action:
        if preset == "odoo":
            mapped_action = normalize_odoo_action(raw_action, entity, payload)
        elif preset in ("erpnext", "frappe"):
            mapped_action = normalize_erpnext_action(raw_action, entity, payload)
        else:
            mapped_action = BUILTIN_ACTION_MAP.get(raw_action.lower(), raw_action)
    else:
        mapped_action = sanitize_scalar(mapped_action)

    # Normalize boolean outcomes (e.g. success: true/false)
    outcome = extracted.get("outcome", "").lower()
    if outcome in ("true", "ok", "succeeded", "successful", "200", "201"):
        outcome = "success"
    elif outcome in ("false", "fail", "failed", "401", "403"):
        outcome = "failure"
    elif not outcome:
        outcome = "failure" if "fail" in mapped_action.lower() or "denied" in mapped_action.lower() else "success"

    srcip = extracted.get("srcip") or sanitize_scalar(peer_ip)
    user = extracted.get("user", "")
    category = extracted.get("category") or infer_category(mapped_action, entity)
    severity = extracted.get("severity", "").lower() or (
        "warning" if outcome in ("failure", "denied", "error") else "info"
    )
    timestamp = extracted.get("timestamp") or utc_now_iso()

    erp_obj: Dict[str, Any] = {
        "vendor": vendor,
        "instance": instance,
        "category": category,
        "action": mapped_action,
        "outcome": outcome,
        "severity": severity,
    }
    if srcip:
        erp_obj["srcip"] = srcip
    if user:
        erp_obj["user"] = user
    for optional_key in (
        "database",
        "target_user",
        "role",
        "auth_method",
        "module",
        "entity",
        "record_id",
        "http_method",
        "url",
        "status",
        "amount",
        "currency",
        "reason",
        "correlation_id",
        "filename",
    ):
        if extracted.get(optional_key):
            erp_obj[optional_key] = extracted[optional_key]

    # Preserve selected extra fields (bounded to keep Wazuh dynamic field count safe)
    extra_keys = source_cfg.get("extra_fields") or []
    if extra_keys:
        extra: Dict[str, str] = {}
        for ek in extra_keys[:16]:
            ev = get_by_path(payload, ek)
            if ev is not None and ev != "":
                safe_key = re.sub(r"[^a-zA-Z0-9_]", "_", ek)
                extra[safe_key] = sanitize_scalar(ev, 512)
        if extra:
            erp_obj["extra"] = extra

    return {
        "schema": SCHEMA_VERSION,
        "timestamp": timestamp,
        "srcip": srcip,
        "srcuser": user,
        "erp": erp_obj,
    }


def format_output_line(event: Dict[str, Any], output_format: str = "prefixed_json") -> str:
    """Serialize a normalized event into the configured Wazuh-ready single line."""
    if output_format == "raw_json":
        return json.dumps(event, ensure_ascii=True, separators=(",", ":"))
    if output_format == "kv":
        erp = event.get("erp", {})
        parts = ["erp-kv:"]
        for k in (
            "vendor",
            "instance",
            "database",
            "category",
            "action",
            "outcome",
            "severity",
            "user",
            "target_user",
            "role",
            "srcip",
            "module",
            "entity",
            "record_id",
            "amount",
            "currency",
            "http_method",
            "url",
            "status",
            "reason",
            "correlation_id",
        ):
            v = erp.get(k)
            if v is None or v == "":
                continue
            sv = sanitize_scalar(v)
            if k in ("reason", "role") or " " in sv:
                sv = sv.replace('"', "'")
                parts.append(f'{k}="{sv}"')
            else:
                parts.append(f"{k}={sv}")
        return " ".join(parts)
    # Default: prefixed_json -> matched by decoders/0930-erp_decoders.xml 'erp-audit'
    return "erp-audit: " + json.dumps(event, ensure_ascii=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Rotation-safe log writer
# ---------------------------------------------------------------------------


class RotatingEventWriter:
    """Thread-safe line writer compatible with external logrotate (reopens on inode change)."""

    def __init__(self, path: str, output_format: str = "prefixed_json") -> None:
        self.path = Path(path)
        self.output_format = output_format
        self._lock = threading.Lock()
        self._fh = None
        self._inode: Optional[int] = None
        if str(path) != "-":
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def _ensure_open(self) -> None:
        if str(self.path) == "-":
            return
        try:
            st = os.stat(self.path)
            if self._fh is None or self._inode != st.st_ino:
                if self._fh is not None:
                    self._fh.close()
                self._fh = open(self.path, "a", encoding="utf-8", buffering=1)
                self._inode = os.fstat(self._fh.fileno()).st_ino
        except FileNotFoundError:
            if self._fh is not None:
                self._fh.close()
            self._fh = open(self.path, "a", encoding="utf-8", buffering=1)
            self._inode = os.fstat(self._fh.fileno()).st_ino

    def write_event(self, event: Dict[str, Any]) -> str:
        line = format_output_line(event, self.output_format)
        with self._lock:
            if str(self.path) == "-":
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            else:
                self._ensure_open()
                assert self._fh is not None
                self._fh.write(line + "\n")
                self._fh.flush()
        return line

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
                self._inode = None


# ---------------------------------------------------------------------------
# Webhook Receiver (HTTP / HTTPS)
# ---------------------------------------------------------------------------


def verify_webhook_auth(
    headers: Dict[str, str],
    raw_body: bytes,
    source_cfg: Dict[str, Any],
) -> Tuple[bool, str]:
    """Verify HMAC-SHA256 signature and/or Bearer/API-key auth in constant time."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    auth_cfg = source_cfg.get("auth") or {}
    auth_type = (auth_cfg.get("type") or "none").lower()

    if auth_type == "none":
        return True, ""

    if auth_type in ("hmac_sha256", "hmac"):
        secret = resolve_secret(auth_cfg.get("secret"))
        if not secret:
            return False, "Server misconfiguration: empty HMAC secret"
        header_name = (auth_cfg.get("header") or "X-ERP-Signature").lower()
        provided = lower_headers.get(header_name, "").strip()
        if not provided:
            return False, f"Missing signature header {header_name}"
        if provided.lower().startswith("sha256="):
            provided = provided[7:].strip()
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided.lower(), expected.lower()):
            return False, "Invalid HMAC-SHA256 signature"
        return True, ""

    if auth_type == "bearer":
        token = resolve_secret(auth_cfg.get("token"))
        if not token:
            return False, "Server misconfiguration: empty bearer token"
        auth_hdr = lower_headers.get("authorization", "").strip()
        if not auth_hdr.lower().startswith("bearer "):
            return False, "Missing Bearer authorization header"
        provided = auth_hdr[7:].strip()
        if not hmac.compare_digest(provided, token):
            return False, "Invalid Bearer token"
        return True, ""

    if auth_type == "api_key":
        key = resolve_secret(auth_cfg.get("key"))
        if not key:
            return False, "Server misconfiguration: empty API key"
        header_name = (auth_cfg.get("header") or "X-API-Key").lower()
        provided = lower_headers.get(header_name, "").strip()
        if not provided or not hmac.compare_digest(provided, key):
            return False, f"Invalid API key in header {header_name}"
        return True, ""

    return False, f"Unsupported auth type: {auth_type}"


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_webhook_handler(
    sources: Dict[str, Dict[str, Any]],
    writer: RotatingEventWriter,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    trust_proxy: bool = False,
) -> type:
    class ERPWebhookHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.debug("webhook http: " + fmt, *args)

        def _client_ip(self) -> str:
            if trust_proxy:
                xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                if xff:
                    return sanitize_scalar(xff, 64)
            return sanitize_scalar(self.client_address[0] if self.client_address else "", 64)

        def _send_json(self, code: int, body: Dict[str, Any]) -> None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _emit_auth_failure(self, source_id: str, url_path: str, reason: str, client_ip: str) -> None:
            evt = {
                "schema": SCHEMA_VERSION,
                "timestamp": utc_now_iso(),
                "srcip": client_ip,
                "srcuser": "",
                "erp": {
                    "vendor": "erp_collector",
                    "instance": sanitize_scalar(source_id or "unknown", 64),
                    "category": "api",
                    "action": "webhook_auth_failed",
                    "outcome": "failure",
                    "severity": "high",
                    "srcip": client_ip,
                    "http_method": "POST",
                    "url": sanitize_scalar(url_path, 256),
                    "status": "401",
                    "reason": sanitize_scalar(reason, 256),
                },
            }
            writer.write_event(evt)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/healthz":
                self._send_json(200, {"status": "ok", "schema": SCHEMA_VERSION})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path_parts = [p for p in parsed.path.split("/") if p]
            client_ip = self._client_ip()

            if len(path_parts) != 2 or path_parts[0] != "webhook":
                self._send_json(404, {"error": "not_found"})
                return

            source_id = path_parts[1]
            source_cfg = sources.get(source_id)
            if not source_cfg:
                self._emit_auth_failure(source_id, parsed.path, "Unknown webhook source", client_ip)
                self._send_json(404, {"error": "unknown_source"})
                return

            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return

            if content_len <= 0 or content_len > max_body_bytes:
                self._send_json(413 if content_len > max_body_bytes else 400, {"error": "invalid_body_size"})
                return

            raw_body = self.rfile.read(content_len)
            ok, reason = verify_webhook_auth(dict(self.headers.items()), raw_body, source_cfg)
            if not ok:
                self._emit_auth_failure(source_id, parsed.path, reason, client_ip)
                self._send_json(401, {"error": "unauthorized"})
                return

            try:
                decoded = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return

            items: List[Dict[str, Any]]
            if isinstance(decoded, list):
                items = [x for x in decoded if isinstance(x, dict)]
            elif isinstance(decoded, dict):
                batch_path = source_cfg.get("items_path")
                if batch_path:
                    nested = get_by_path(decoded, batch_path)
                    items = [x for x in nested if isinstance(x, dict)] if isinstance(nested, list) else []
                else:
                    items = [decoded]
            else:
                self._send_json(400, {"error": "unsupported_json_root"})
                return

            ingested = 0
            for item in items:
                event = normalize_event(item, source_cfg, peer_ip=client_ip)
                writer.write_event(event)
                ingested += 1

            self._send_json(202, {"status": "accepted", "ingested": ingested})

    return ERPWebhookHandler


# ---------------------------------------------------------------------------
# API Pollers (Generic REST, Odoo JSON-RPC, ERPNext/Frappe REST)
# ---------------------------------------------------------------------------


class StateStore:
    """Minimal atomic JSON file store for incremental API polling cursors."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._data: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            try:
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception as exc:
                LOG.warning("Could not load state file %s: %s", self.path, exc)
                self._data = {}

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._data[key] = value
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)


def http_json_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
    verify_tls: bool = True,
) -> Any:
    req_headers = {"Accept": "application/json", "User-Agent": "AlRasedah-ERP-Collector/1.0"}
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def build_poll_headers(auth_cfg: Dict[str, Any], timeout: int = 30, verify_tls: bool = True) -> Dict[str, str]:
    auth_type = (auth_cfg.get("type") or "none").lower()
    if auth_type == "bearer":
        return {"Authorization": f"Bearer {resolve_secret(auth_cfg.get('token'))}"}
    if auth_type == "basic":
        user = resolve_secret(auth_cfg.get("username"))
        pwd = resolve_secret(auth_cfg.get("password"))
        encoded = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    if auth_type == "api_key":
        hdr = auth_cfg.get("header") or "X-API-Key"
        return {hdr: resolve_secret(auth_cfg.get("key"))}
    if auth_type == "frappe_token":
        key = resolve_secret(auth_cfg.get("api_key"))
        secret = resolve_secret(auth_cfg.get("api_secret"))
        return {"Authorization": f"token {key}:{secret}"}
    if auth_type == "oauth2_client_credentials":
        token_url = auth_cfg["token_url"]
        form = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": resolve_secret(auth_cfg.get("client_id")),
                "client_secret": resolve_secret(auth_cfg.get("client_secret")),
                "scope": auth_cfg.get("scope", ""),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            token_url,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        ctx = ssl.create_default_context() if token_url.lower().startswith("https://") else None
        if ctx and not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            tok = json.loads(resp.read().decode("utf-8"))
        return {"Authorization": f"Bearer {tok['access_token']}"}
    return {}


def poll_rest_source(
    src: Dict[str, Any],
    state: StateStore,
    writer: RotatingEventWriter,
) -> int:
    """Poll a generic custom ERP REST JSON endpoint with cursor/timestamp watermark."""
    src_id = src["id"]
    base_url = src["url"]
    timeout = int(src.get("timeout_seconds", 30))
    verify_tls = bool(src.get("verify_tls", True))
    headers = build_poll_headers(src.get("auth") or {}, timeout=timeout, verify_tls=verify_tls)
    headers.update(src.get("headers") or {})

    cursor_field = src.get("cursor_field") or "id"
    since_param = src.get("since_param")
    last_cursor = state.get(src_id)

    url = base_url
    if since_param and last_cursor is not None:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urllib.parse.urlencode({since_param: str(last_cursor)})}"

    resp = http_json_request(url, method="GET", headers=headers, timeout=timeout, verify_tls=verify_tls)
    items_path = src.get("items_path")
    if items_path:
        raw_items = get_by_path(resp, items_path)
    elif isinstance(resp, list):
        raw_items = resp
    elif isinstance(resp, dict) and isinstance(resp.get("data"), list):
        raw_items = resp["data"]
    elif isinstance(resp, dict) and isinstance(resp.get("items"), list):
        raw_items = resp["items"]
    else:
        raw_items = []

    if not isinstance(raw_items, list):
        return 0

    count = 0
    max_cursor = last_cursor
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        cur_val = get_by_path(item, cursor_field)
        # Skip already-seen watermark when server returns inclusive boundary
        if last_cursor is not None and cur_val is not None:
            if isinstance(cur_val, int) and isinstance(last_cursor, int) and cur_val <= last_cursor:
                continue
            if str(cur_val) <= str(last_cursor) and not isinstance(cur_val, int):
                continue
        event = normalize_event(item, src)
        writer.write_event(event)
        count += 1
        if cur_val is not None:
            if max_cursor is None:
                max_cursor = cur_val
            elif isinstance(cur_val, int) and isinstance(max_cursor, int):
                max_cursor = max(max_cursor, cur_val)
            elif str(cur_val) > str(max_cursor):
                max_cursor = cur_val

    if max_cursor != last_cursor and max_cursor is not None:
        state.set(src_id, max_cursor)
    return count


def poll_odoo_jsonrpc_source(
    src: Dict[str, Any],
    state: StateStore,
    writer: RotatingEventWriter,
) -> int:
    """Poll an Odoo instance via JSON-RPC (/jsonrpc) incrementally by record ID."""
    src_id = src["id"]
    endpoint = src["url"].rstrip("/")
    if not endpoint.endswith("/jsonrpc"):
        endpoint += "/jsonrpc"
    db = src["database"]
    username = resolve_secret(src.get("username"))
    api_key = resolve_secret(src.get("api_key") or src.get("password"))
    model = src.get("model") or "auditlog.log"
    fields = src.get("fields") or ["id", "create_date", "user_id", "model_id", "res_id", "method", "name"]
    limit = int(src.get("limit", 200))
    timeout = int(src.get("timeout_seconds", 30))
    verify_tls = bool(src.get("verify_tls", True))

    auth_resp = http_json_request(
        endpoint,
        method="POST",
        body={
            "jsonrpc": "2.0",
            "method": "call",
            "id": 1,
            "params": {"service": "common", "method": "authenticate", "args": [db, username, api_key, {}]},
        },
        timeout=timeout,
        verify_tls=verify_tls,
    )
    uid = auth_resp.get("result")
    if not uid:
        raise RuntimeError(f"Odoo JSON-RPC authentication failed for source {src_id}")

    last_id = int(state.get(src_id, 0) or 0)
    domain = [["id", ">", last_id]]
    search_resp = http_json_request(
        endpoint,
        method="POST",
        body={
            "jsonrpc": "2.0",
            "method": "call",
            "id": 2,
            "params": {
                "service": "object",
                "method": "execute_kw",
                "args": [db, uid, api_key, model, "search_read", [domain], {"fields": fields, "order": "id asc", "limit": limit}],
            },
        },
        timeout=timeout,
        verify_tls=verify_tls,
    )
    records = search_resp.get("result") or []
    if not isinstance(records, list):
        return 0

    src_with_defaults = dict(src)
    src_with_defaults.setdefault("vendor", "odoo")
    src_with_defaults.setdefault("preset", "odoo")

    count = 0
    max_id = last_id
    for rec in records:
        if not isinstance(rec, dict):
            continue
        rec_copy = dict(rec)
        rec_copy.setdefault("database", db)
        event = normalize_event(rec_copy, src_with_defaults)
        writer.write_event(event)
        count += 1
        rec_id = rec.get("id")
        if isinstance(rec_id, int) and rec_id > max_id:
            max_id = rec_id

    if max_id > last_id:
        state.set(src_id, max_id)
    return count


def poll_erpnext_rest_source(
    src: Dict[str, Any],
    state: StateStore,
    writer: RotatingEventWriter,
) -> int:
    """Poll ERPNext / Frappe REST API (/api/resource/<DocType>) incrementally by modified timestamp."""
    src_id = src["id"]
    base_url = src["url"].rstrip("/")
    doctype = src.get("doctype") or "Activity Log"
    fields = src.get("fields") or [
        "name",
        "modified",
        "owner",
        "user",
        "operation",
        "status",
        "subject",
        "reference_doctype",
        "reference_name",
        "ip_address",
    ]
    limit = int(src.get("limit", 200))
    timeout = int(src.get("timeout_seconds", 30))
    verify_tls = bool(src.get("verify_tls", True))
    headers = build_poll_headers(src.get("auth") or {}, timeout=timeout, verify_tls=verify_tls)

    last_modified = state.get(src_id)
    params: Dict[str, str] = {
        "fields": json.dumps(fields),
        "order_by": "modified asc",
        "limit_page_length": str(limit),
    }
    if last_modified:
        params["filters"] = json.dumps([[doctype, "modified", ">", str(last_modified)]])

    encoded_dt = urllib.parse.quote(doctype, safe="")
    url = f"{base_url}/api/resource/{encoded_dt}?{urllib.parse.urlencode(params)}"
    resp = http_json_request(url, method="GET", headers=headers, timeout=timeout, verify_tls=verify_tls)
    records = resp.get("data") if isinstance(resp, dict) else []
    if not isinstance(records, list):
        return 0

    src_with_defaults = dict(src)
    src_with_defaults.setdefault("vendor", "erpnext")
    src_with_defaults.setdefault("preset", "erpnext")

    count = 0
    max_mod = last_modified
    for rec in records:
        if not isinstance(rec, dict):
            continue
        rec_copy = dict(rec)
        rec_copy.setdefault("doctype", rec_copy.get("reference_doctype") or doctype)
        rec_copy.setdefault("record_id", rec_copy.get("reference_name") or rec_copy.get("name"))
        event = normalize_event(rec_copy, src_with_defaults)
        writer.write_event(event)
        count += 1
        mod = rec.get("modified")
        if mod and (max_mod is None or str(mod) > str(max_mod)):
            max_mod = str(mod)

    if max_mod and max_mod != last_modified:
        state.set(src_id, max_mod)
    return count


POLLERS: Dict[str, Callable[[Dict[str, Any], StateStore, RotatingEventWriter], int]] = {
    "rest": poll_rest_source,
    "odoo_jsonrpc": poll_odoo_jsonrpc_source,
    "erpnext_rest": poll_erpnext_rest_source,
}


def run_poll_cycle(
    poll_sources: List[Dict[str, Any]],
    state: StateStore,
    writer: RotatingEventWriter,
) -> Dict[str, int]:
    results: Dict[str, int] = {}
    for src in poll_sources:
        if src.get("enabled", True) is False:
            continue
        src_id = src.get("id", "unnamed")
        ptype = (src.get("type") or "rest").lower()
        fn = POLLERS.get(ptype)
        if not fn:
            LOG.error("Unsupported poller type '%s' for source '%s'", ptype, src_id)
            continue
        try:
            n = fn(src, state, writer)
            results[src_id] = n
            if n:
                LOG.info("Polled %d events from %s (%s)", n, src_id, ptype)
        except Exception as exc:
            LOG.error("Poll failed for source '%s' (%s): %s", src_id, ptype, exc)
            results[src_id] = -1
    return results


# ---------------------------------------------------------------------------
# Main runtime / CLI
# ---------------------------------------------------------------------------


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AlRasedah ERP Webhook & API Collector for Wazuh")
    parser.add_argument("-c", "--config", required=True, help="Path to JSON configuration file")
    parser.add_argument(
        "--mode",
        choices=("webhook", "poll", "both"),
        default=None,
        help="Override mode from config file",
    )
    parser.add_argument("--once", action="store_true", help="Run one poll cycle and exit (poll mode)")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    cfg = load_config(args.config)
    mode = args.mode or cfg.get("mode", "both")
    output_cfg = cfg.get("output") or {}
    output_path = output_cfg.get("path", "/var/log/alrasedah/erp-audit.log")
    output_format = output_cfg.get("format", "prefixed_json")
    state_path = cfg.get("state_file", "/var/lib/alrasedah/erp_collector_state.json")

    writer = RotatingEventWriter(output_path, output_format=output_format)
    state = StateStore(state_path)
    stop_event = threading.Event()

    def _handle_sig(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d, shutting down...", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    poll_sources: List[Dict[str, Any]] = cfg.get("poll_sources") or []
    if args.once:
        run_poll_cycle(poll_sources, state, writer)
        writer.close()
        return 0

    poll_thread: Optional[threading.Thread] = None
    if mode in ("poll", "both") and poll_sources:
        interval = max(5, int(cfg.get("poll_interval_seconds", 60)))

        def _poll_loop() -> None:
            while not stop_event.is_set():
                run_poll_cycle(poll_sources, state, writer)
                stop_event.wait(interval)

        poll_thread = threading.Thread(target=_poll_loop, name="erp-poller", daemon=True)
        poll_thread.start()

    httpd: Optional[ThreadingHTTPServer] = None
    if mode in ("webhook", "both"):
        wh_cfg = cfg.get("webhook") or {}
        bind = wh_cfg.get("bind", "127.0.0.1")
        port = int(wh_cfg.get("port", 8787))
        max_body = int(wh_cfg.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES))
        trust_proxy = bool(wh_cfg.get("trust_proxy", False))
        webhook_sources = {
            s["id"]: s for s in (wh_cfg.get("sources") or []) if s.get("enabled", True) is not False
        }

        handler_cls = make_webhook_handler(
            webhook_sources,
            writer,
            max_body_bytes=max_body,
            trust_proxy=trust_proxy,
        )
        httpd = ThreadingHTTPServer((bind, port), handler_cls)
        if wh_cfg.get("tls_cert") and wh_cfg.get("tls_key"):
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_ctx.load_cert_chain(certfile=wh_cfg["tls_cert"], keyfile=wh_cfg["tls_key"])
            httpd.socket = tls_ctx.wrap_socket(httpd.socket, server_side=True)
            LOG.info("Webhook HTTPS server listening on https://%s:%d", bind, port)
        else:
            LOG.info("Webhook HTTP server listening on http://%s:%d", bind, port)

        server_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
        server_thread.start()

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if poll_thread is not None:
            poll_thread.join(timeout=5)
        writer.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
