"""
Closed-Loop Policy-Violation Remediation Workflows & External Connector Dispatcher.

Promotes Chat and MCP policy blocks into tracked violation cases with SLAs, rolling
strike counters, automated playbooks (Legal Hold, Sec. 15 RAG quarantine, Virtual Key
suspension/revocation, RPM clamping), manual incident lifecycle transitions, and
HMAC-SHA256 signed external connectors:
  - generic_webhook
  - slack
  - jira
  - servicenow
  - aws_eventbridge
  - line_messaging_api (LINE Messaging API Flex Message Ops Alert)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

from .. import __version__

VALID_CONNECTOR_TYPES = (
    "generic_webhook",
    "slack",
    "jira",
    "servicenow",
    "aws_eventbridge",
    "line_messaging_api",
)
VALID_VIOLATION_STATUSES = ("open", "acknowledged", "remediating", "resolved", "dismissed")
VALID_PLAYBOOK_MODES = ("enforce", "shadow", "disabled")

_CRITICAL_STATUTES = {
    "THAI_CRIMINAL_CODE_SEC_112",
    "FRONTIER_CBRN_BIO_POLICY",
    "OFFENSIVE_CRYPTO_PQC_HNDL_POLICY",
    "CCA_2560_SEC_14_3_4",
    "CCA_2560_SEC_5_10_13",
}
_CRITICAL_PII_CATEGORIES = {"PRIVATE_KEY_BLOCK", "AWS_ACCESS_KEY", "API_SECRET_TOKEN"}
_HIGH_ACTIONS = {
    "BLOCKED_COMPLIANCE",
    "BLOCKED_OUTPUT_COMPLIANCE",
    "BLOCKED_PII",
    "BLOCKED_TAKEDOWN",
    "MCP_DENY",
    "MCP_RESPONSE_BLOCKED",
}

_ICT_TZ = timezone(timedelta(hours=7))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _ict_str(iso_ts: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_ICT_TZ).strftime("%Y-%m-%d %H:%M:%S ICT")
    except ValueError:
        return iso_ts


def _redact_pii_summary(pii_summary: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Strip sample snippets from PII findings before persisting to violation/report stores."""
    cleaned: List[Dict[str, Any]] = []
    for item in pii_summary or []:
        cleaned.append(
            {
                "category": str(item.get("category", "UNKNOWN")),
                "action": str(item.get("action", "mask")),
                "count": int(item.get("count", 1)),
            }
        )
    return cleaned


def classify_violation(
    action: str,
    statutes: Optional[List[str]] = None,
    pii_summary: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, str]:
    """Classify severity ('critical'|'high'|'medium'|'low') and normalized category."""
    stat_set = {str(s).upper() for s in (statutes or []) if s}
    pii_cats = {str(p.get("category", "")).upper().replace("SYS_", "") for p in (pii_summary or [])}
    act_upper = (action or "").upper()

    # Category resolution (highest specificity first)
    if any(s.startswith("FRONTIER_") or s.startswith("OFFENSIVE_CRYPTO") for s in stat_set):
        category = "FRONTIER_THREAT"
    elif "CCA_2560_SEC_15_TAKEDOWN" in stat_set or act_upper == "BLOCKED_TAKEDOWN":
        category = "TAKEDOWN"
    elif act_upper.startswith("MCP_") or any(s.startswith("MCP_") or "OWASP_LLM06" in s for s in stat_set):
        category = "MCP_POLICY"
    elif "PROMPT_INJECTION" in stat_set or "DATA_EXFILTRATION" in stat_set:
        category = "PROMPT_INJECTION"
    elif "THAI_CRIMINAL_CODE_SEC_112" in stat_set or any(s.startswith("CCA_2560_") for s in stat_set):
        category = "THAI_LAW"
    elif "THAI_PDPA_PII_POLICY" in stat_set or act_upper == "BLOCKED_PII":
        category = "PDPA_PII"
    elif "FINOPS_QUOTA" in stat_set or act_upper == "QUOTA_EXCEEDED":
        category = "QUOTA_ABUSE"
    else:
        category = "CUSTOM_POLICY"

    # Severity resolution
    if (stat_set & _CRITICAL_STATUTES) or (pii_cats & _CRITICAL_PII_CATEGORIES):
        severity = "critical"
    elif act_upper in _HIGH_ACTIONS or (
        stat_set
        & {
            "CCA_2560_SEC_14_1_2",
            "CCA_2560_SEC_15_TAKEDOWN",
            "CCA_2560_SEC_16",
            "PROMPT_INJECTION",
            "DATA_EXFILTRATION",
            "THAI_PDPA_PII_POLICY",
            "OWASP_LLM06_EXCESSIVE_AGENCY",
        }
    ) or any(s.startswith("MCP_") for s in stat_set):
        severity = "high"
    elif act_upper == "QUOTA_EXCEEDED" or "FINOPS_QUOTA" in stat_set:
        severity = "low"
    else:
        severity = "medium"

    return severity, category


def sign_payload_hmac(body_bytes: bytes, secret: str) -> str:
    """Compute canonical X-TGW-Signature-256 header value when signing secret is set."""
    if not secret:
        return ""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _severity_color_hex(severity: str) -> str:
    return {
        "critical": "#DC2626",
        "high": "#D97706",
        "medium": "#2563EB",
        "low": "#475569",
    }.get(severity, "#475569")


def format_connector_payload(
    connector: Dict[str, Any],
    violation: Dict[str, Any],
    actions_taken: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """Render target URL, auth headers, and JSON body for each supported workflow connector."""
    ctype = str(connector.get("connector_type", "generic_webhook")).strip().lower()
    endpoint = str(connector.get("endpoint_url") or "").strip()
    cfg = dict(connector.get("config") or {})
    auth_headers = {str(k): str(v) for k, v in (connector.get("auth_headers") or {}).items()}
    statutes = violation.get("statutes") or []
    statutes_str = ", ".join(statutes) if statutes else violation.get("category", "POLICY")
    sev = str(violation.get("severity", "high")).upper()
    vid = violation.get("violation_id", "vio-unknown")
    actions = list(actions_taken or [])

    if ctype == "slack":
        body: Dict[str, Any] = {
            "text": f"[{sev}] Thai AI Gateway Policy Violation {vid} ({statutes_str})",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"[{sev}] Policy Violation: {vid}"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Category:*\n`{violation.get('category')}`"},
                        {"type": "mrkdwn", "text": f"*Action:*\n`{violation.get('action')}`"},
                        {"type": "mrkdwn", "text": f"*User / OU:*\n`{violation.get('user_id')}` (`{violation.get('ou_id')}`)"},
                        {"type": "mrkdwn", "text": f"*Strikes:*\n`{violation.get('strike_count', 1)}`"},
                        {"type": "mrkdwn", "text": f"*Statutes:*\n`{statutes_str}`"},
                        {"type": "mrkdwn", "text": f"*SLA Due:*\n`{_ict_str(str(violation.get('sla_due_at', '')))}`"},
                    ],
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": (
                                f"Audit Event `{violation.get('event_id')}` | "
                                f"SHA-256 `{str(violation.get('record_hash', ''))[:16]}...` | "
                                f"Playbooks: `{len(actions)}`"
                            ),
                        }
                    ],
                },
            ],
        }
        return endpoint, auth_headers, body

    if ctype == "jira":
        sev_to_prio = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
        description = (
            f"Thai Enterprise AI Gateway recorded a policy violation.\n\n"
            f"*Violation ID:* {vid}\n"
            f"*Severity / Category:* {sev} / {violation.get('category')}\n"
            f"*User / OU:* {violation.get('user_id')} ({violation.get('ou_id')})\n"
            f"*Endpoint:* {violation.get('endpoint')}\n"
            f"*Statutes:* {statutes_str}\n"
            f"*Strike Count:* {violation.get('strike_count', 1)}\n"
            f"*SLA Due (ICT):* {_ict_str(str(violation.get('sla_due_at', '')))}\n"
            f"*CCA Sec. 26 Event / Hash:* {violation.get('event_id')} / {violation.get('record_hash')}\n"
            f"*Reason:* {violation.get('reason')}\n"
        )
        body = {
            "fields": {
                "project": {"key": str(cfg.get("project_key", "SEC"))},
                "issuetype": {"name": str(cfg.get("issue_type", "Incident"))},
                "priority": {"name": sev_to_prio.get(sev, "Medium")},
                "summary": f"[{sev}] AI Policy Violation {vid} ({statutes_str[:80]})",
                "description": description,
                "labels": ["thai-ai-gateway", str(violation.get("severity", "high")), str(violation.get("category", "policy")).lower()],
            }
        }
        return endpoint, auth_headers, body

    if ctype == "servicenow":
        sev_to_urg = {"CRITICAL": "1", "HIGH": "2", "MEDIUM": "2", "LOW": "3"}
        body = {
            "short_description": f"[{sev}] Thai AI Gateway Policy Violation {vid} ({statutes_str[:80]})",
            "description": (
                f"Violation: {vid}\nUser: {violation.get('user_id')} (OU: {violation.get('ou_id')})\n"
                f"Statutes: {statutes_str}\nStrikes: {violation.get('strike_count', 1)}\n"
                f"Audit Hash: {violation.get('record_hash')}\nReason: {violation.get('reason')}"
            ),
            "urgency": sev_to_urg.get(sev, "2"),
            "impact": sev_to_urg.get(sev, "2"),
            "category": str(cfg.get("category", "Security")),
            "correlation_id": vid,
        }
        return endpoint, auth_headers, body

    if ctype == "aws_eventbridge":
        detail = {
            "gateway_version": __version__,
            "violation_id": vid,
            "event_id": violation.get("event_id"),
            "record_hash": violation.get("record_hash"),
            "severity": violation.get("severity"),
            "category": violation.get("category"),
            "action": violation.get("action"),
            "statutes": statutes,
            "user_id": violation.get("user_id"),
            "ou_id": violation.get("ou_id"),
            "strike_count": violation.get("strike_count", 1),
            "sla_due_at": violation.get("sla_due_at"),
            "remediation_actions": actions,
        }
        body = {
            "Entries": [
                {
                    "Source": str(cfg.get("source", "thai.ai.gateway")),
                    "DetailType": str(cfg.get("detail_type", "PolicyViolationDetected")),
                    "EventBusName": str(cfg.get("event_bus_name", "default")),
                    "Detail": json.dumps(detail, ensure_ascii=False),
                }
            ]
        }
        return endpoint or f"aws:events:{cfg.get('region', 'ap-southeast-7')}:{cfg.get('event_bus_name', 'default')}", auth_headers, body

    if ctype == "line_messaging_api":
        target_url = endpoint or "https://api.line.me/v2/bot/message/push"
        token = str(cfg.get("channel_access_token", "")).strip()
        if token and "Authorization" not in auth_headers and "authorization" not in auth_headers:
            auth_headers["Authorization"] = f"Bearer {token}"
        recipient = str(cfg.get("to") or cfg.get("target_id") or "U_OPS_ALERT_CHANNEL")
        header_color = _severity_color_hex(str(violation.get("severity", "high")))
        summary_rows = [
            ("Violation", vid),
            ("User / OU", f"{violation.get('user_id')} ({violation.get('ou_id')})"),
            ("Category", str(violation.get("category"))),
            ("Statutes", statutes_str[:120]),
            ("Strikes", str(violation.get("strike_count", 1))),
            ("SLA (ICT)", _ict_str(str(violation.get("sla_due_at", "")))),
            ("SHA-256 Proof", f"{str(violation.get('record_hash', ''))[:20]}..."),
        ]
        body = {
            "to": recipient,
            "messages": [
                {
                    "type": "flex",
                    "altText": f"[{sev}] Thai AI Gateway Violation {vid} ({statutes_str[:60]})",
                    "contents": {
                        "type": "bubble",
                        "size": "mega",
                        "header": {
                            "type": "box",
                            "layout": "vertical",
                            "backgroundColor": header_color,
                            "contents": [
                                {
                                    "type": "text",
                                    "text": f"AI GATEWAY ALERT • {sev}",
                                    "weight": "bold",
                                    "size": "sm",
                                    "color": "#FFFFFF",
                                },
                                {
                                    "type": "text",
                                    "text": f"{violation.get('action')} — {violation.get('category')}",
                                    "size": "xs",
                                    "color": "#F8FAFC",
                                    "wrap": True,
                                },
                            ],
                        },
                        "body": {
                            "type": "box",
                            "layout": "vertical",
                            "spacing": "sm",
                            "contents": [
                                {
                                    "type": "box",
                                    "layout": "baseline",
                                    "spacing": "sm",
                                    "contents": [
                                        {"type": "text", "text": label, "color": "#64748B", "size": "xs", "flex": 3},
                                        {"type": "text", "text": val, "color": "#0F172A", "size": "xs", "flex": 7, "wrap": True},
                                    ],
                                }
                                for label, val in summary_rows
                            ],
                        },
                    },
                }
            ],
        }
        return target_url, auth_headers, body

    # Default: generic_webhook
    body = {
        "event": "policy.violation.detected",
        "gateway_version": __version__,
        "timestamp_utc": _utc_iso(_utc_now()),
        "violation": {
            "violation_id": vid,
            "severity": violation.get("severity"),
            "category": violation.get("category"),
            "action": violation.get("action"),
            "status": violation.get("status"),
            "statutes": statutes,
            "user_id": violation.get("user_id"),
            "ou_id": violation.get("ou_id"),
            "key_prefix": violation.get("key_prefix"),
            "endpoint": violation.get("endpoint"),
            "reason": violation.get("reason"),
            "strike_count": violation.get("strike_count", 1),
            "sla_due_at": violation.get("sla_due_at"),
        },
        "evidence": {
            "event_id": violation.get("event_id"),
            "record_hash": violation.get("record_hash"),
        },
        "remediation_actions": actions,
    }
    return endpoint, auth_headers, body


class PolicyRemediationEngine:
    """Evaluates violation playbooks, tracks case lifecycles, and dispatches workflow connectors."""

    def __init__(self, store: Any, audit: Any):
        self.store = store
        self.audit = audit

    def handle_violation(
        self,
        event: Dict[str, Any],
        action: str,
        statutes: Optional[List[str]],
        reason: str,
        user_id: str,
        ou_id: str,
        key_id: str = "",
        key_prefix: str = "",
        endpoint: str = "",
        pii_summary: Optional[List[Dict[str, Any]]] = None,
        rag_doc_ids: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        sync_dispatch: bool = False,
    ) -> Optional[Dict[str, Any]]:
        rem_pol = self.store.get_policy("remediation_policy") or {}
        if not rem_pol.get("enabled", True) or not rem_pol.get("record_violations", True):
            return None

        act_upper = (action or "").upper()
        if act_upper in ("QUOTA_EXCEEDED", "FORBIDDEN") and not rem_pol.get("record_quota_violations", False):
            return None

        clean_statutes = [str(s) for s in (statutes or []) if s]
        severity, category = classify_violation(act_upper, clean_statutes, pii_summary=pii_summary)

        now = _utc_now()
        window_mins = max(1, int(rem_pol.get("strike_window_minutes", 60)))
        since_iso = _utc_iso(now - timedelta(minutes=window_mins))
        prior_strikes = self.store.count_recent_violations(
            user_id=user_id,
            since_utc=since_iso,
            key_id=key_id or None,
        )
        strike_count = prior_strikes + 1

        sla_map = rem_pol.get("sla_hours_by_severity") or {}
        sla_hours = int(sla_map.get(severity, 24))
        sla_due_at = _utc_iso(now + timedelta(hours=sla_hours))

        case_meta = dict(metadata or {})
        case_meta["pii_summary_redacted"] = _redact_pii_summary(pii_summary)
        if rag_doc_ids:
            case_meta["rag_doc_ids"] = list(dict.fromkeys(str(d) for d in rag_doc_ids if d))

        violation = self.store.create_policy_violation(
            event_id=str(event.get("event_id", "")),
            record_hash=str(event.get("record_hash", "")),
            severity=severity,
            category=category,
            action=act_upper,
            statutes=clean_statutes,
            user_id=user_id,
            ou_id=ou_id,
            key_id=key_id,
            key_prefix=key_prefix,
            endpoint=endpoint,
            reason=reason,
            strike_count=strike_count,
            sla_due_at=sla_due_at,
            metadata=case_meta,
        )

        playbooks = rem_pol.get("playbooks") or {}
        actions_summary: List[Dict[str, Any]] = []
        retention_days = int((self.store.get_policy("compliance_policy") or {}).get("traffic_log_retention_days", 90))

        # Playbook 1: Auto Legal Hold on critical violations
        lh_cfg = playbooks.get("auto_legal_hold_critical") or {}
        lh_mode = str(lh_cfg.get("mode", "enforce")).lower()
        lh_sevs = [str(s).lower() for s in (lh_cfg.get("severities") or ["critical"])]
        if lh_mode != "disabled" and severity in lh_sevs and violation["event_id"]:
            hold_days = int(lh_cfg.get("hold_days", 730))
            if lh_mode == "shadow":
                exec_rec = self.store.record_remediation_execution(
                    violation_id=violation["violation_id"],
                    action_type="apply_legal_hold",
                    mode="shadow",
                    status="shadow_logged",
                    target_ref=violation["event_id"],
                    detail={"hold_days": hold_days, "reason": "Shadow legal hold recommendation"},
                )
            else:
                res = self.audit.apply_legal_hold(event_id=violation["event_id"], hold_days=hold_days)
                exec_rec = self.store.record_remediation_execution(
                    violation_id=violation["violation_id"],
                    action_type="apply_legal_hold",
                    mode="enforce",
                    status="executed" if res.get("updated") else "failed",
                    target_ref=violation["event_id"],
                    detail=res,
                )
                self._log_remediation_audit(violation, exec_rec, retention_days)
            actions_summary.append(
                {
                    "execution_id": exec_rec["execution_id"],
                    "action_type": exec_rec["action_type"],
                    "mode": exec_rec["mode"],
                    "status": exec_rec["status"],
                }
            )

        # Playbook 2: Auto CCA Sec. 15 Quarantine for violating RAG doc_ids
        quar_cfg = playbooks.get("auto_quarantine_rag_chunk") or {}
        quar_mode = str(quar_cfg.get("mode", "enforce")).lower()
        quar_statutes = {str(s) for s in (quar_cfg.get("statutes") or [])}
        clean_doc_ids = case_meta.get("rag_doc_ids") or []
        if (
            quar_mode != "disabled"
            and clean_doc_ids
            and (not quar_statutes or bool(quar_statutes & set(clean_statutes)))
        ):
            for doc_id in clean_doc_ids:
                if quar_mode == "shadow":
                    exec_rec = self.store.record_remediation_execution(
                        violation_id=violation["violation_id"],
                        action_type="quarantine_rag_source",
                        mode="shadow",
                        status="shadow_logged",
                        target_ref=doc_id,
                        detail={"target_type": "doc_id", "target_value": doc_id},
                    )
                else:
                    existing_tds = {
                        (n.get("target_type"), n.get("target_value"))
                        for n in self.store.list_takedown_notices(active_only=True)
                    }
                    if ("doc_id", doc_id) not in existing_tds:
                        notice = self.store.add_takedown_notice(
                            target_type="doc_id",
                            target_value=doc_id,
                            reason=f"Auto-quarantined by {violation['violation_id']} ({', '.join(clean_statutes) or category})",
                            reported_by="system-remediation",
                            statute="CCA_2560_SEC_15",
                        )
                        detail = {"notice_id": notice["notice_id"], "target_value": doc_id}
                    else:
                        detail = {"already_quarantined": True, "target_value": doc_id}
                    exec_rec = self.store.record_remediation_execution(
                        violation_id=violation["violation_id"],
                        action_type="quarantine_rag_source",
                        mode="enforce",
                        status="executed",
                        target_ref=doc_id,
                        detail=detail,
                    )
                    self._log_remediation_audit(violation, exec_rec, retention_days)
                actions_summary.append(
                    {
                        "execution_id": exec_rec["execution_id"],
                        "action_type": exec_rec["action_type"],
                        "mode": exec_rec["mode"],
                        "status": exec_rec["status"],
                        "target_ref": doc_id,
                    }
                )

        # Playbook 3: Repeat-offender RPM throttle
        thr_cfg = playbooks.get("auto_throttle_user_rpm") or {}
        thr_mode = str(thr_cfg.get("mode", "shadow")).lower()
        thr_sevs = [str(s).lower() for s in (thr_cfg.get("severities") or ["critical", "high"])]
        thr_min = max(1, int(thr_cfg.get("min_strikes", 2)))
        if thr_mode != "disabled" and severity in thr_sevs and strike_count >= thr_min:
            reduced_rpm = max(1, int(thr_cfg.get("reduced_rpm_limit", 5)))
            user_obj = self.store.get_user(user_id)
            if user_obj:
                if thr_mode == "shadow":
                    exec_rec = self.store.record_remediation_execution(
                        violation_id=violation["violation_id"],
                        action_type="throttle_user_rpm",
                        mode="shadow",
                        status="shadow_logged",
                        target_ref=user_id,
                        detail={
                            "current_rpm_limit": user_obj["rpm_limit"],
                            "recommended_rpm_limit": reduced_rpm,
                            "strike_count": strike_count,
                        },
                    )
                else:
                    prev_rpm = int(user_obj["rpm_limit"])
                    new_rpm = min(prev_rpm, reduced_rpm)
                    self.store.upsert_user(
                        user_id=user_obj["user_id"],
                        ou_id=user_obj["ou_id"],
                        display_name=user_obj["display_name"],
                        role=user_obj["role"],
                        daily_token_limit=user_obj["daily_token_limit"],
                        monthly_token_limit=user_obj["monthly_token_limit"],
                        daily_budget_usd=user_obj["daily_budget_usd"],
                        monthly_budget_usd=user_obj["monthly_budget_usd"],
                        rpm_limit=new_rpm,
                    )
                    if "previous_rpm_limit" not in case_meta:
                        case_meta["previous_rpm_limit"] = prev_rpm
                        self.store.update_policy_violation(violation["violation_id"], metadata=case_meta)
                    exec_rec = self.store.record_remediation_execution(
                        violation_id=violation["violation_id"],
                        action_type="throttle_user_rpm",
                        mode="enforce",
                        status="executed",
                        target_ref=user_id,
                        detail={"previous_rpm_limit": prev_rpm, "applied_rpm_limit": new_rpm, "strike_count": strike_count},
                    )
                    self._log_remediation_audit(violation, exec_rec, retention_days)
                actions_summary.append(
                    {
                        "execution_id": exec_rec["execution_id"],
                        "action_type": exec_rec["action_type"],
                        "mode": exec_rec["mode"],
                        "status": exec_rec["status"],
                    }
                )

        # Playbook 4: Repeat-offender Virtual Key Suspension
        sus_cfg = playbooks.get("auto_suspend_key_repeat_offender") or {}
        sus_mode = str(sus_cfg.get("mode", "shadow")).lower()
        sus_sevs = [str(s).lower() for s in (sus_cfg.get("severities") or ["critical", "high"])]
        sus_min = max(1, int(sus_cfg.get("min_strikes", 3)))
        if sus_mode != "disabled" and key_id and severity in sus_sevs and strike_count >= sus_min:
            suspend_mins = max(1, int(sus_cfg.get("suspend_minutes", 30)))
            sus_until = _utc_iso(now + timedelta(minutes=suspend_mins))
            if sus_mode == "shadow":
                exec_rec = self.store.record_remediation_execution(
                    violation_id=violation["violation_id"],
                    action_type="suspend_virtual_key",
                    mode="shadow",
                    status="shadow_logged",
                    target_ref=key_id,
                    detail={"suspend_minutes": suspend_mins, "strike_count": strike_count, "min_strikes": sus_min},
                )
            else:
                ok = self.store.suspend_virtual_key(
                    key_id=key_id,
                    suspended_until=sus_until,
                    reason=f"{violation['violation_id']} ({strike_count} strikes in {window_mins}m)",
                )
                self.store.update_policy_violation(violation["violation_id"], status="remediating")
                exec_rec = self.store.record_remediation_execution(
                    violation_id=violation["violation_id"],
                    action_type="suspend_virtual_key",
                    mode="enforce",
                    status="executed" if ok else "failed",
                    target_ref=key_id,
                    detail={"suspended_until": sus_until, "strike_count": strike_count},
                )
                self._log_remediation_audit(violation, exec_rec, retention_days)
            actions_summary.append(
                {
                    "execution_id": exec_rec["execution_id"],
                    "action_type": exec_rec["action_type"],
                    "mode": exec_rec["mode"],
                    "status": exec_rec["status"],
                }
            )

        # Playbook 5: Dispatch matching external workflow connectors
        wh_cfg = playbooks.get("auto_dispatch_webhooks") or {}
        wh_mode = str(wh_cfg.get("mode", "enforce")).lower()
        wh_sevs = [str(s).lower() for s in (wh_cfg.get("severities") or ["critical", "high"])]
        if wh_mode != "disabled" and severity in wh_sevs:
            connectors = self.store.list_remediation_connectors(enabled_only=True, include_secrets=True)
            matching = [c for c in connectors if self._connector_matches(c, severity=severity, category=category)]
            if matching:
                max_retries = max(1, int(wh_cfg.get("max_retries", 3)))
                backoff = float(wh_cfg.get("backoff_base_seconds", 0.25))
                for conn in matching:
                    if wh_mode == "shadow":
                        exec_rec = self.store.record_remediation_execution(
                            violation_id=violation["violation_id"],
                            action_type="dispatch_workflow_webhook",
                            mode="shadow",
                            status="shadow_logged",
                            connector_id=conn["connector_id"],
                            target_ref=conn["connector_type"],
                            detail={"connector_name": conn["name"]},
                        )
                        actions_summary.append(
                            {
                                "execution_id": exec_rec["execution_id"],
                                "action_type": exec_rec["action_type"],
                                "mode": "shadow",
                                "status": "shadow_logged",
                                "connector_id": conn["connector_id"],
                            }
                        )
                    elif sync_dispatch or bool(conn.get("dry_run", True)):
                        exec_rec = self._dispatch_and_record(
                            conn=conn,
                            violation=violation,
                            actions_taken=actions_summary,
                            mode="enforce",
                            max_retries=max_retries,
                            backoff_base=backoff,
                            retention_days=retention_days,
                        )
                        actions_summary.append(
                            {
                                "execution_id": exec_rec["execution_id"],
                                "action_type": exec_rec["action_type"],
                                "mode": exec_rec["mode"],
                                "status": exec_rec["status"],
                                "connector_id": conn["connector_id"],
                                "external_ref": exec_rec.get("external_ref"),
                            }
                        )
                    else:
                        snap_actions = list(actions_summary)

                        def _bg(c: Dict[str, Any] = conn) -> None:
                            self._dispatch_and_record(
                                conn=c,
                                violation=violation,
                                actions_taken=snap_actions,
                                mode="enforce",
                                max_retries=max_retries,
                                backoff_base=backoff,
                                retention_days=retention_days,
                            )

                        threading.Thread(target=_bg, daemon=True).start()
                        actions_summary.append(
                            {
                                "action_type": "dispatch_workflow_webhook",
                                "mode": "enforce",
                                "status": "queued_async",
                                "connector_id": conn["connector_id"],
                            }
                        )

        return {
            "violation_id": violation["violation_id"],
            "severity": severity,
            "category": category,
            "strike_count": strike_count,
            "sla_due_at": sla_due_at,
            "actions": actions_summary,
        }

    @staticmethod
    def _connector_matches(connector: Dict[str, Any], severity: str, category: str) -> bool:
        sevs = {str(s).lower() for s in (connector.get("severities") or [])}
        cats = {str(c).upper() for c in (connector.get("categories") or [])}
        sev_ok = not sevs or "*" in sevs or severity.lower() in sevs
        cat_ok = not cats or "*" in cats or category.upper() in cats
        return sev_ok and cat_ok

    def _log_remediation_audit(
        self,
        violation: Dict[str, Any],
        exec_rec: Dict[str, Any],
        retention_days: int,
        actor: str = "system-remediation",
    ) -> Dict[str, Any]:
        return self.audit.log_event(
            user_id=actor,
            ou_id=str(violation.get("ou_id", "ou-governance")),
            key_prefix="rem_wf",
            source_ip="127.0.0.1",
            endpoint="/internal/remediation/execute",
            action="POLICY_REMEDIATION",
            statutes=list(violation.get("statutes") or []) + ["POLICY_VIOLATION_REMEDIATION"],
            pii_summary=[],
            provider="Policy Remediation Engine",
            model=f"{exec_rec['action_type']}:{exec_rec['status']}",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            retention_days=retention_days,
            metadata={
                "violation_id": violation["violation_id"],
                "execution_id": exec_rec["execution_id"],
                "action_type": exec_rec["action_type"],
                "mode": exec_rec["mode"],
                "status": exec_rec["status"],
                "target_ref": exec_rec.get("target_ref", ""),
                "external_ref": exec_rec.get("external_ref"),
            },
        )

    def dispatch_connector(
        self,
        connector: Dict[str, Any],
        violation: Dict[str, Any],
        actions_taken: Optional[List[Dict[str, Any]]] = None,
        max_retries: int = 3,
        backoff_base: float = 0.25,
    ) -> Dict[str, Any]:
        """Deliver (or dry-run) a formatted, HMAC-signed payload to an external connector."""
        target_url, extra_headers, body = format_connector_payload(connector, violation, actions_taken)
        body_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
        sig = sign_payload_hmac(body_bytes, str(connector.get("signing_secret", "")))
        delivery_id = f"dlv-{uuid.uuid4().hex[:12]}"

        if bool(connector.get("dry_run", True)):
            return {
                "status": "dry_run",
                "attempts": 0,
                "http_status": None,
                "target_url": target_url,
                "delivery_id": delivery_id,
                "signature": sig,
                "external_ref": None,
                "payload": body,
            }

        ctype = str(connector.get("connector_type", "generic_webhook")).lower()
        if ctype == "aws_eventbridge":
            cfg = dict(connector.get("config") or {})
            try:
                import boto3

                client = boto3.client("events", region_name=str(cfg.get("region", os.getenv("AWS_REGION", "ap-southeast-7"))))
                resp = client.put_events(Entries=body["Entries"])
                entries = resp.get("Entries") or []
                ext_ref = entries[0].get("EventId") if entries else None
                failed = int(resp.get("FailedEntryCount", 0))
                return {
                    "status": "executed" if failed == 0 else "failed",
                    "attempts": 1,
                    "http_status": 200 if failed == 0 else 502,
                    "target_url": target_url,
                    "delivery_id": delivery_id,
                    "signature": sig,
                    "external_ref": ext_ref,
                    "response": resp,
                }
            except Exception as exc:
                return {
                    "status": "failed",
                    "attempts": 1,
                    "http_status": None,
                    "target_url": target_url,
                    "delivery_id": delivery_id,
                    "signature": sig,
                    "external_ref": None,
                    "error": str(exc)[:300],
                }

        if not target_url:
            return {
                "status": "failed",
                "attempts": 0,
                "http_status": None,
                "target_url": "",
                "delivery_id": delivery_id,
                "signature": sig,
                "external_ref": None,
                "error": "Missing endpoint_url for non-dry-run HTTP connector",
            }

        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"thai-ai-gateway/{__version__}",
            "X-TGW-Event": "policy.violation.detected",
            "X-TGW-Delivery-Id": delivery_id,
            **extra_headers,
        }
        if sig:
            headers["X-TGW-Signature-256"] = sig

        last_err = ""
        last_status: Optional[int] = None
        parsed_host = (urllib.parse.urlparse(target_url).hostname or "").lower()
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if parsed_host in ("127.0.0.1", "localhost", "::1")
            else urllib.request.build_opener()
        )
        for attempt in range(1, max(1, int(max_retries)) + 1):
            try:
                req = urllib.request.Request(target_url, data=body_bytes, headers=headers, method="POST")
                with opener.open(req, timeout=5.0) as resp:
                    last_status = int(resp.status)
                    raw_resp = resp.read().decode("utf-8", errors="replace")
                    ext_ref = self._extract_external_ref(ctype, raw_resp, dict(resp.headers))
                    return {
                        "status": "executed",
                        "attempts": attempt,
                        "http_status": last_status,
                        "target_url": target_url,
                        "delivery_id": delivery_id,
                        "signature": sig,
                        "external_ref": ext_ref,
                    }
            except urllib.error.HTTPError as exc:
                last_status = int(exc.code)
                last_err = f"HTTP {exc.code}: {exc.reason}"
                if last_status < 500 and last_status != 429:
                    break
            except Exception as exc:
                last_err = str(exc)[:300]

            if attempt < max_retries:
                time.sleep(min(2.0, backoff_base * (2 ** (attempt - 1))))

        return {
            "status": "failed",
            "attempts": attempt,
            "http_status": last_status,
            "target_url": target_url,
            "delivery_id": delivery_id,
            "signature": sig,
            "external_ref": None,
            "error": last_err,
        }

    @staticmethod
    def _extract_external_ref(ctype: str, raw_body: str, resp_headers: Dict[str, str]) -> Optional[str]:
        try:
            parsed = json.loads(raw_body) if raw_body.strip() else {}
        except Exception:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        if ctype == "jira":
            return parsed.get("key") or parsed.get("id")
        if ctype == "servicenow":
            res = parsed.get("result")
            if isinstance(res, dict):
                return res.get("number") or res.get("sys_id")
        if ctype == "line_messaging_api":
            sent = parsed.get("sentMessages")
            if isinstance(sent, list) and sent and isinstance(sent[0], dict):
                return sent[0].get("id")
            for k, v in resp_headers.items():
                if k.lower() == "x-line-request-id":
                    return v
        return parsed.get("external_ref") or parsed.get("ticket_id") or parsed.get("id")

    def _dispatch_and_record(
        self,
        conn: Dict[str, Any],
        violation: Dict[str, Any],
        actions_taken: Optional[List[Dict[str, Any]]],
        mode: str,
        max_retries: int,
        backoff_base: float,
        retention_days: int,
    ) -> Dict[str, Any]:
        result = self.dispatch_connector(
            connector=conn,
            violation=violation,
            actions_taken=actions_taken,
            max_retries=max_retries,
            backoff_base=backoff_base,
        )
        exec_rec = self.store.record_remediation_execution(
            violation_id=violation["violation_id"],
            action_type="dispatch_workflow_webhook",
            mode=mode,
            status=result["status"],
            connector_id=conn["connector_id"],
            target_ref=conn["connector_type"],
            attempts=int(result.get("attempts", 0)),
            http_status=result.get("http_status"),
            external_ref=result.get("external_ref"),
            detail={
                "connector_name": conn["name"],
                "delivery_id": result.get("delivery_id"),
                "signature_present": bool(result.get("signature")),
                "error": result.get("error"),
            },
        )
        if result.get("external_ref") and not violation.get("external_ticket_ref"):
            self.store.update_policy_violation(
                violation["violation_id"], external_ticket_ref=str(result["external_ref"])
            )
            violation["external_ticket_ref"] = str(result["external_ref"])
        self._log_remediation_audit(violation, exec_rec, retention_days)
        return exec_rec

    def transition_violation(
        self,
        violation_id: str,
        status: str,
        actor: str = "compliance-admin",
        note: str = "",
        assigned_to: Optional[str] = None,
        external_ticket_ref: Optional[str] = None,
        unsuspend_key: bool = False,
    ) -> Optional[Dict[str, Any]]:
        clean_status = status.strip().lower()
        if clean_status not in VALID_VIOLATION_STATUSES:
            raise ValueError(f"status must be one of {VALID_VIOLATION_STATUSES}")
        existing = self.store.get_policy_violation(violation_id)
        if not existing:
            return None

        resolved_by = existing.get("resolved_by")
        resolved_at = existing.get("resolved_at")
        if clean_status in ("resolved", "dismissed"):
            resolved_by = actor
            resolved_at = _utc_iso(_utc_now())

        updated = self.store.update_policy_violation(
            violation_id=violation_id,
            status=clean_status,
            assigned_to=assigned_to,
            resolved_by=resolved_by,
            resolved_at=resolved_at,
            resolution_note=note or existing.get("resolution_note"),
            external_ticket_ref=external_ticket_ref,
        )
        assert updated is not None

        if unsuspend_key and updated.get("key_id"):
            self.store.unsuspend_virtual_key(updated["key_id"])
            prev_rpm = (updated.get("metadata") or {}).get("previous_rpm_limit")
            if prev_rpm is not None:
                user_obj = self.store.get_user(updated["user_id"])
                if user_obj and int(user_obj["rpm_limit"]) < int(prev_rpm):
                    self.store.upsert_user(
                        user_id=user_obj["user_id"],
                        ou_id=user_obj["ou_id"],
                        display_name=user_obj["display_name"],
                        role=user_obj["role"],
                        daily_token_limit=user_obj["daily_token_limit"],
                        monthly_token_limit=user_obj["monthly_token_limit"],
                        daily_budget_usd=user_obj["daily_budget_usd"],
                        monthly_budget_usd=user_obj["monthly_budget_usd"],
                        rpm_limit=int(prev_rpm),
                    )
            self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type="unsuspend_virtual_key",
                mode="manual",
                status="executed",
                target_ref=updated["key_id"],
                detail={"actor": actor, "restored_rpm": prev_rpm},
            )

        retention_days = int((self.store.get_policy("compliance_policy") or {}).get("traffic_log_retention_days", 90))
        self.audit.log_event(
            user_id=actor,
            ou_id=updated["ou_id"],
            key_prefix="rem_wf",
            source_ip="127.0.0.1",
            endpoint=f"/v1/admin/remediation/violations/{violation_id}/transition",
            action="POLICY_VIOLATION_TRANSITION",
            statutes=list(updated.get("statutes") or []) + ["POLICY_VIOLATION_REMEDIATION"],
            pii_summary=[],
            provider="Policy Remediation Engine",
            model=f"transition:{clean_status}",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            retention_days=retention_days,
            metadata={
                "violation_id": violation_id,
                "from_status": existing["status"],
                "to_status": clean_status,
                "note": note,
                "external_ticket_ref": updated.get("external_ticket_ref"),
                "unsuspend_key": bool(unsuspend_key),
            },
        )
        return updated

    def execute_manual_action(
        self,
        violation_id: str,
        action_type: str,
        actor: str = "compliance-admin",
        params: Optional[Dict[str, Any]] = None,
        sync_dispatch: bool = True,
    ) -> Dict[str, Any]:
        violation = self.store.get_policy_violation(violation_id)
        if not violation:
            raise LookupError(f"Unknown violation_id '{violation_id}'")

        p = dict(params or {})
        act = action_type.strip().lower()
        retention_days = int((self.store.get_policy("compliance_policy") or {}).get("traffic_log_retention_days", 90))

        if act == "apply_legal_hold":
            hold_days = int(p.get("hold_days", 730))
            res = self.audit.apply_legal_hold(event_id=violation["event_id"], hold_days=hold_days)
            exec_rec = self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type=act,
                mode="manual",
                status="executed" if res.get("updated") else "failed",
                target_ref=violation["event_id"],
                detail={**res, "actor": actor},
            )
            self._log_remediation_audit(violation, exec_rec, retention_days, actor=actor)
            return exec_rec

        if act == "suspend_virtual_key":
            key_id = str(p.get("key_id") or violation.get("key_id") or "")
            if not key_id:
                raise ValueError("No key_id associated with violation")
            mins = max(1, int(p.get("suspend_minutes", 30)))
            until = _utc_iso(_utc_now() + timedelta(minutes=mins))
            ok = self.store.suspend_virtual_key(key_id, until, f"Manual remediation on {violation_id} by {actor}")
            self.store.update_policy_violation(violation_id, status="remediating")
            exec_rec = self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type=act,
                mode="manual",
                status="executed" if ok else "failed",
                target_ref=key_id,
                detail={"suspended_until": until, "actor": actor},
            )
            self._log_remediation_audit(violation, exec_rec, retention_days, actor=actor)
            return exec_rec

        if act == "unsuspend_virtual_key":
            key_id = str(p.get("key_id") or violation.get("key_id") or "")
            if not key_id:
                raise ValueError("No key_id associated with violation")
            ok = self.store.unsuspend_virtual_key(key_id)
            exec_rec = self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type=act,
                mode="manual",
                status="executed" if ok else "failed",
                target_ref=key_id,
                detail={"actor": actor},
            )
            self._log_remediation_audit(violation, exec_rec, retention_days, actor=actor)
            return exec_rec

        if act == "revoke_virtual_key":
            key_id = str(p.get("key_id") or violation.get("key_id") or "")
            if not key_id:
                raise ValueError("No key_id associated with violation")
            ok = self.store.revoke_virtual_key(key_id)
            self.store.update_policy_violation(violation_id, status="remediating")
            exec_rec = self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type=act,
                mode="manual",
                status="executed" if ok else "failed",
                target_ref=key_id,
                detail={"actor": actor},
            )
            self._log_remediation_audit(violation, exec_rec, retention_days, actor=actor)
            return exec_rec

        if act == "quarantine_rag_source":
            target_val = str(p.get("target_value") or ((violation.get("metadata") or {}).get("rag_doc_ids") or [""])[0])
            target_type = str(p.get("target_type", "doc_id"))
            if not target_val:
                raise ValueError("target_value (or RAG doc_id on violation) is required")
            notice = self.store.add_takedown_notice(
                target_type=target_type,
                target_value=target_val,
                reason=str(p.get("reason") or f"Manual quarantine from {violation_id}"),
                reported_by=actor,
                statute="CCA_2560_SEC_15",
            )
            exec_rec = self.store.record_remediation_execution(
                violation_id=violation_id,
                action_type=act,
                mode="manual",
                status="executed",
                target_ref=target_val,
                detail={**notice, "actor": actor},
            )
            self._log_remediation_audit(violation, exec_rec, retention_days, actor=actor)
            return exec_rec

        if act == "dispatch_workflow_webhook":
            cid = p.get("connector_id")
            conns = (
                [self.store.get_remediation_connector(str(cid), include_secrets=True)]
                if cid
                else self.store.list_remediation_connectors(enabled_only=True, include_secrets=True)
            )
            valid_conns = [c for c in conns if c is not None]
            if not valid_conns:
                raise ValueError("No matching enabled remediation connector found")
            last_exec: Optional[Dict[str, Any]] = None
            for conn in valid_conns:
                last_exec = self._dispatch_and_record(
                    conn=conn,
                    violation=violation,
                    actions_taken=[],
                    mode="manual",
                    max_retries=2 if sync_dispatch else 3,
                    backoff_base=0.1,
                    retention_days=retention_days,
                )
            assert last_exec is not None
            return last_exec

        raise ValueError(
            "Unsupported manual action_type. Must be one of: "
            "apply_legal_hold, suspend_virtual_key, unsuspend_virtual_key, "
            "revoke_virtual_key, quarantine_rag_source, dispatch_workflow_webhook"
        )

    def test_connector(self, connector_id: str) -> Dict[str, Any]:
        conn = self.store.get_remediation_connector(connector_id, include_secrets=True)
        if not conn:
            raise LookupError(f"Unknown connector_id '{connector_id}'")
        now = _utc_now()
        sample_violation = {
            "violation_id": "vio-test00000001",
            "event_id": "evt-test000000000001",
            "record_hash": hashlib.sha256(b"thai-ai-gateway-test-event").hexdigest(),
            "severity": "critical",
            "category": "THAI_LAW",
            "action": "BLOCKED_COMPLIANCE",
            "status": "open",
            "statutes": ["CCA_2560_SEC_14_1_2"],
            "user_id": "bob@corp.th",
            "ou_id": "ou-engineering",
            "key_prefix": "tgw_live_test0001",
            "endpoint": "/v1/chat/completions",
            "reason": "Synthetic connector verification test",
            "strike_count": 1,
            "sla_due_at": _utc_iso(now + timedelta(hours=4)),
        }
        return self.dispatch_connector(conn, sample_violation, actions_taken=[], max_retries=1)
