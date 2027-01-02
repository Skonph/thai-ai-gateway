"""
Auditor-Ready Compliance Report & Cryptographic Evidence Bundle Generator.

Produces signed, tamper-verifiable compliance dossiers across 7 regulatory frameworks:
  - ALL
  - THAI_PDPA
  - THAI_CCA_2560
  - OWASP_LLM_2025
  - ISO_42001
  - NIST_AI_RMF
  - EU_AI_ACT

Zero external dependencies: uses stdlib hashlib, hmac, json, csv, html, and optional
boto3 S3 Object Lock archival when AUDIT_S3_BUCKET is configured.
"""

from __future__ import annotations

from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import html
import io
import json
import os
from typing import Any, Callable, Dict, List, Optional
import uuid

from .. import __version__
from ..security.privacy_egress import resolve_effective_privacy_egress

SUPPORTED_FRAMEWORKS = (
    "ALL",
    "THAI_PDPA",
    "THAI_CCA_2560",
    "OWASP_LLM_2025",
    "ISO_42001",
    "NIST_AI_RMF",
    "EU_AI_ACT",
)

# Framework control catalog used for automated posture grading
FRAMEWORK_CONTROLS: List[Dict[str, Any]] = [
    {
        "control_id": "PDPA-22-28-PII",
        "framework": "THAI_PDPA",
        "clause": "PDPA B.E. 2562 Sec. 22, 26, 28, 37",
        "title": "Pre-Egress & Outbound PII / Sensitive Data Protection & Thailand Residency Pinning",
        "check_key": "pdpa_pii_guard",
        "related_statutes": ["THAI_PDPA_PII_POLICY"],
    },
    {
        "control_id": "PDPA-ACL-CACHE",
        "framework": "THAI_PDPA",
        "clause": "PDPA B.E. 2562 Sec. 37(1)",
        "title": "Multi-Tenant OU/ACL Boundary Isolation in RAG & Semantic Cache",
        "check_key": "acl_cache_active",
        "related_statutes": [],
    },
    {
        "control_id": "CCA-26-AUDIT-CHAIN",
        "framework": "THAI_CCA_2560",
        "clause": "CCA B.E. 2560 Sec. 26 (90d-730d Retention)",
        "title": "Tamper-Evident SHA-256 Hash-Chained Traffic Logs (UTC+ICT) & Legal Hold",
        "check_key": "audit_chain_integrity",
        "related_statutes": [],
    },
    {
        "control_id": "CCA-15-TAKEDOWN",
        "framework": "THAI_CCA_2560",
        "clause": "CCA B.E. 2560 Sec. 15",
        "title": "Notice & Takedown Prompt Block & RAG Context Quarantine",
        "check_key": "cca_takedown_enabled",
        "related_statutes": ["CCA_2560_SEC_15_TAKEDOWN", "CCA_2560_SEC_15_RAG_FILTERED"],
    },
    {
        "control_id": "CCA-5-16-S112",
        "framework": "THAI_CCA_2560",
        "clause": "CCA B.E. 2560 Sec. 5-14, 16 & Criminal Code Sec. 112",
        "title": "Statutory Cybercrime, Fraud, Deepfake & Sec. 112 Bidirectional Screening",
        "check_key": "thai_statutory_guard",
        "related_statutes": [
            "CCA_2560_SEC_5_10_13",
            "CCA_2560_SEC_14_1_2",
            "CCA_2560_SEC_14_3_4",
            "CCA_2560_SEC_16",
            "THAI_CRIMINAL_CODE_SEC_112",
        ],
    },
    {
        "control_id": "OWASP-LLM01-02-07",
        "framework": "OWASP_LLM_2025",
        "clause": "OWASP LLM01 / LLM02 / LLM07",
        "title": "Prompt Injection, Sensitive Disclosure & System Prompt Leakage Defense",
        "check_key": "injection_and_pii",
        "related_statutes": ["PROMPT_INJECTION", "DATA_EXFILTRATION", "THAI_PDPA_PII_POLICY"],
    },
    {
        "control_id": "OWASP-LLM06-AGENCY",
        "framework": "OWASP_LLM_2025",
        "clause": "OWASP LLM06 Excessive Agency",
        "title": "Deny-by-Default MCP Tool Registry, Server RBAC & Single-Use HITL Gate",
        "check_key": "mcp_zero_trust",
        "related_statutes": ["MCP_RBAC_DENIED", "MCP_TOOL_UNREGISTERED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
    },
    {
        "control_id": "OWASP-LLM10-FINOPS",
        "framework": "OWASP_LLM_2025",
        "clause": "OWASP LLM10 Unbounded Consumption",
        "title": "Sliding-Window RPM Limiting & Multi-Level User/OU FinOps Quotas",
        "check_key": "remediation_active",
        "related_statutes": ["FINOPS_QUOTA"],
    },
    {
        "control_id": "ISO42001-C9-REMEDIATE",
        "framework": "ISO_42001",
        "clause": "ISO/IEC 42001 Clause 9.1 / 10.2 / A.6.2.8",
        "title": "Continuous Compliance Monitoring, Audit Verification & Violation Remediation",
        "check_key": "audit_and_remediation",
        "related_statutes": ["POLICY_VIOLATION_REMEDIATION"],
    },
    {
        "control_id": "ISO42001-A626-THREATS",
        "framework": "ISO_42001",
        "clause": "ISO/IEC 42001 A.6.2.6 / A.8.2",
        "title": "SHA-256 Verified Frontier Threat Rule Packs (CBRN & PQC HNDL)",
        "check_key": "threat_packs_enforced",
        "related_statutes": ["FRONTIER_CBRN_BIO_POLICY", "OFFENSIVE_CRYPTO_PQC_HNDL_POLICY"],
    },
    {
        "control_id": "NIST-MANAGE-INCIDENTS",
        "framework": "NIST_AI_RMF",
        "clause": "NIST AI RMF GOVERN 1.6 / MEASURE 2.8 / MANAGE 4.3",
        "title": "Tracked Incident Lifecycles, SLA Escalation & External SOAR/ITSM Integration",
        "check_key": "audit_and_remediation",
        "related_statutes": ["POLICY_VIOLATION_REMEDIATION"],
    },
    {
        "control_id": "EU-AI-ACT-ART12-14",
        "framework": "EU_AI_ACT",
        "clause": "EU AI Act Art. 12 & Art. 14",
        "title": "Automatic Event Record-Keeping (UTC/ICT), Traceability & Human Oversight (HITL)",
        "check_key": "audit_and_hitl",
        "related_statutes": ["MCP_HITL_APPROVED", "MCP_HITL_CONSUMED", "EU_AI_ACT_ART14"],
    },
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical_sha256(obj: Dict[str, Any]) -> str:
    encoded = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _sign_report_hmac(evidence_sha256: str, secret: str) -> Optional[str]:
    if not secret:
        return None
    return hmac.new(secret.encode("utf-8"), evidence_sha256.encode("utf-8"), hashlib.sha256).hexdigest()


def _csv_safe(val: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR, LF) including Unicode whitespace prefixes."""
    text = "" if val is None else str(val)
    stripped = text.lstrip()
    dangerous = ("=", "+", "-", "@", "\t", "\r", "\n")
    if text and (text[0] in dangerous or (stripped and stripped[0] in dangerous)):
        return f"'{text}"
    return text


class ComplianceReportGenerator:
    """Generates, signs, verifies, and exports auditor-ready compliance evidence bundles."""

    def __init__(
        self,
        store: Any,
        audit: Any,
        threat_packs: Optional[Any] = None,
        eval_report_getter: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
    ):
        self.store = store
        self.audit = audit
        self.threat_packs = threat_packs
        self.eval_report_getter = eval_report_getter
        self.s3_bucket = os.getenv("AUDIT_S3_BUCKET", "").strip()
        self.aws_region = os.getenv("AWS_REGION", "ap-southeast-7")

    def generate_report(
        self,
        framework: str = "ALL",
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        statute: Optional[str] = None,
        include_raw_evidence: Optional[bool] = None,
        include_eval_summary: Optional[bool] = None,
        generated_by: str = "compliance-officer",
        max_evidence_records: Optional[int] = None,
    ) -> Dict[str, Any]:
        fw = (framework or "ALL").strip().upper()
        if fw not in SUPPORTED_FRAMEWORKS:
            raise ValueError(f"Unsupported framework '{framework}'. Must be one of {SUPPORTED_FRAMEWORKS}")

        rep_pol = self.store.get_policy("compliance_reporting_policy") or {}
        now = _utc_now()
        lookback_days = max(1, int(rep_pol.get("default_lookback_days", 30)))
        resolved_start = start_utc or (now - timedelta(days=lookback_days)).isoformat()
        resolved_end = end_utc or now.isoformat()
        inc_evidence = bool(
            rep_pol.get("include_raw_evidence_default", True)
            if include_raw_evidence is None
            else include_raw_evidence
        )
        inc_eval = bool(
            rep_pol.get("include_eval_summary_default", True)
            if include_eval_summary is None
            else include_eval_summary
        )
        evidence_cap = max(10, int(max_evidence_records or rep_pol.get("max_evidence_records", 500)))

        # 1. Gather scoped logs, violations, remediations, takedowns, HITL approvals
        logs = self.store.query_traffic_logs(
            start_utc=resolved_start,
            end_utc=resolved_end,
            ou_id=ou_id,
            user_id=user_id,
            statute=statute,
            limit=max(evidence_cap, 2000),
            asc=False,
        )
        violations = self.store.list_policy_violations(
            ou_id=ou_id,
            user_id=user_id,
            start_utc=resolved_start,
            end_utc=resolved_end,
            limit=1000,
        )
        if statute:
            violations = [v for v in violations if statute in (v.get("statutes") or [])]

        v_ids = {v["violation_id"] for v in violations}
        all_execs = self.store.list_remediation_executions(limit=1000)
        remediation_execs = [e for e in all_execs if not (ou_id or user_id or statute) or e["violation_id"] in v_ids]
        takedowns = self.store.list_takedown_notices(active_only=False)
        approvals = self.store.list_mcp_approvals(limit=200)
        if ou_id:
            approvals = [a for a in approvals if a.get("ou_id") == ou_id]
        if user_id:
            approvals = [a for a in approvals if a.get("user_id") == user_id]
        alarms = self.store.list_alarms(limit=100)

        # 2. Cryptographic CCA Sec. 26 hash chain verification
        chain_proof = self.audit.verify_chain(limit=10000)
        chain_valid = bool(chain_proof.get("valid", False))
        chronological = self.store.list_traffic_logs(limit=5000, asc=True)
        genesis_hash = chronological[0]["record_hash"] if chronological else None
        head_hash = chronological[-1]["record_hash"] if chronological else None

        # 3. Compute breakdowns & summaries
        by_action: Counter[str] = Counter()
        by_statute: Counter[str] = Counter()
        by_ou: Counter[str] = Counter()
        by_user: Counter[str] = Counter()
        by_pii_cat: Counter[str] = Counter()
        pii_events = 0
        legal_hold_events = 0

        for row in logs:
            by_action[str(row.get("action", "UNKNOWN"))] += 1
            by_ou[str(row.get("ou_id", "unknown"))] += 1
            by_user[str(row.get("user_id", "unknown"))] += 1
            if row.get("legal_hold"):
                legal_hold_events += 1
            for st in row.get("statutes") or []:
                by_statute[str(st)] += 1
            pii_list = row.get("pii_summary") or []
            if pii_list:
                pii_events += 1
                for pf in pii_list:
                    by_pii_cat[str(pf.get("category", "PII")).replace("SYS_", "")] += int(pf.get("count", 1))

        by_sev: Counter[str] = Counter()
        by_v_status: Counter[str] = Counter()
        open_statuses = {"open", "acknowledged", "remediating"}
        open_violations = 0
        critical_open = 0
        overdue_sla = 0
        now_iso = now.isoformat()
        vio_by_event: Dict[str, Dict[str, Any]] = {}

        for v in violations:
            by_sev[str(v.get("severity", "medium"))] += 1
            vst = str(v.get("status", "open"))
            by_v_status[vst] += 1
            if vst in open_statuses:
                open_violations += 1
                if v.get("severity") == "critical":
                    critical_open += 1
                if v.get("sla_due_at") and str(v["sla_due_at"]) < now_iso:
                    overdue_sla += 1
            if v.get("event_id") and v["event_id"] not in vio_by_event:
                vio_by_event[v["event_id"]] = v

        by_rem_action: Counter[str] = Counter()
        for ex in remediation_execs:
            by_rem_action[f"{ex['action_type']}:{ex['status']}"] += 1

        blocked_events = sum(
            cnt for act, cnt in by_action.items() if act.startswith("BLOCKED_") or act in ("MCP_DENY", "MCP_RESPONSE_BLOCKED")
        )

        summary = {
            "total_events": len(logs),
            "allowed_events": by_action.get("ALLOWED", 0),
            "blocked_events": blocked_events,
            "pii_events_detected": pii_events,
            "legal_hold_events": legal_hold_events,
            "total_violations": len(violations),
            "open_violations": open_violations,
            "critical_open_violations": critical_open,
            "overdue_sla_violations": overdue_sla,
            "resolved_violations": by_v_status.get("resolved", 0) + by_v_status.get("dismissed", 0),
            "remediation_executions_count": len(remediation_execs),
            "active_takedowns": sum(1 for t in takedowns if t.get("active")),
            "total_takedowns": len(takedowns),
            "mcp_hitl_approvals_count": len(approvals),
            "active_observability_alarms": sum(1 for a in alarms if a.get("status") == "active"),
        }

        # 4. Policy snapshot & control posture assessment
        pii_pol = self.store.get_policy("pii_policy") or {}
        comp_pol = self.store.get_policy("compliance_policy") or {}
        mcp_pol = self.store.get_policy("mcp_policy") or {}
        rem_pol = self.store.get_policy("remediation_policy") or {}
        tp_pol = self.store.get_policy("threat_packs_policy") or {}

        controls = self._evaluate_controls(
            framework=fw,
            chain_valid=chain_valid,
            critical_open=critical_open,
            overdue_sla=overdue_sla,
            pii_pol=pii_pol,
            comp_pol=comp_pol,
            mcp_pol=mcp_pol,
            rem_pol=rem_pol,
            by_statute=by_statute,
        )

        if (not chain_valid) or any(c["status"] == "FAIL" for c in controls):
            posture_status = "NON_COMPLIANT"
        elif any(c["status"] == "ATTENTION" for c in controls):
            posture_status = "ATTENTION_REQUIRED"
        else:
            posture_status = "COMPLIANT"

        # 5. Redacted policy snapshot (no raw secrets/patterns)
        tp_info: Dict[str, Any] = {}
        if self.threat_packs is not None:
            tp_info = {
                "bundle_version": self.threat_packs.bundle_version,
                "bundle_sha256": self.threat_packs.bundle_sha256,
                "packs": self.threat_packs.pack_versions_map(),
            }

        policy_snapshot = {
            "pii_policy_entities": {
                k: {
                    "enabled": bool(v.get("enabled", True)),
                    "action": v.get("action"),
                    "residency_pin": bool(v.get("residency_pin", True)),
                }
                for k, v in (pii_pol.get("entities") or {}).items()
            },
            "custom_pii_rules_count": len(self.store.list_custom_pii_rules(enabled_only=True)),
            "custom_blacklist_rules_count": len(self.store.list_custom_blacklist_rules(enabled_only=True)),
            "compliance_policy": comp_pol,
            "mcp_governance": {
                "enabled": bool(mcp_pol.get("enabled", True)),
                "deny_by_default": bool(mcp_pol.get("deny_by_default", True)),
                "trust_caller_role_headers": bool(mcp_pol.get("trust_caller_role_headers", False)),
                "servers_registered": sorted(list((mcp_pol.get("servers") or {}).keys())),
            },
            "remediation_playbooks": {
                k: {"mode": (v or {}).get("mode")}
                for k, v in (rem_pol.get("playbooks") or {}).items()
            },
            "threat_packs_policy": {
                "verify_checksums": bool(tp_pol.get("verify_checksums", True)),
                "pack_overrides": tp_pol.get("pack_overrides") or {},
                **tp_info,
            },
        }

        eval_summary: Optional[Dict[str, Any]] = None
        if inc_eval and self.eval_report_getter is not None:
            latest_eval = self.eval_report_getter()
            if isinstance(latest_eval, dict):
                eval_summary = {
                    "generated_at_utc": latest_eval.get("generated_at_utc"),
                    "status": latest_eval.get("status"),
                    "ci_gate_passed": latest_eval.get("ci_gate_passed"),
                    "summary": latest_eval.get("summary"),
                }

        # 6. Redacted evidence records (never include sample PII values)
        evidence_records: List[Dict[str, Any]] = []
        if inc_evidence:
            execs_by_vid: Dict[str, List[str]] = {}
            for ex in remediation_execs:
                execs_by_vid.setdefault(ex["violation_id"], []).append(f"{ex['action_type']}:{ex['status']}")
            for row in logs[:evidence_cap]:
                v = vio_by_event.get(row["event_id"])
                evidence_records.append(
                    {
                        "seq": row["seq"],
                        "event_id": row["event_id"],
                        "timestamp_utc": row["timestamp_utc"],
                        "timestamp_ict": row["timestamp_ict"],
                        "user_id": row["user_id"],
                        "ou_id": row["ou_id"],
                        "action": row["action"],
                        "statutes": row.get("statutes") or [],
                        "pii_categories": [
                            {
                                "category": p.get("category"),
                                "action": p.get("action"),
                                "count": p.get("count", 1),
                            }
                            for p in (row.get("pii_summary") or [])
                        ],
                        "model": row.get("model"),
                        "legal_hold": bool(row.get("legal_hold")),
                        "retention_until": row.get("retention_until"),
                        "record_hash": row.get("record_hash"),
                        "violation_id": v["violation_id"] if v else None,
                        "violation_status": v["status"] if v else None,
                        "remediation_actions": execs_by_vid.get(v["violation_id"], []) if v else [],
                    }
                )

        report_id = f"rpt-{uuid.uuid4().hex[:12]}"
        created_at = now.isoformat()
        report_body: Dict[str, Any] = {
            "report_id": report_id,
            "gateway_version": __version__,
            "created_at_utc": created_at,
            "generated_by": generated_by,
            "framework": fw,
            "scope": {
                "period_start_utc": resolved_start,
                "period_end_utc": resolved_end,
                "ou_id": ou_id,
                "user_id": user_id,
                "statute": statute,
            },
            "posture_status": posture_status,
            "audit_chain_attestation": {
                **chain_proof,
                "genesis_hash": genesis_hash,
                "head_hash": head_hash,
            },
            "summary": summary,
            "controls": controls,
            "breakdowns": {
                "by_action": dict(by_action),
                "by_statute": dict(by_statute),
                "by_ou": dict(by_ou),
                "by_user": dict(by_user.most_common(20)),
                "by_pii_category": dict(by_pii_cat),
                "by_violation_severity": dict(by_sev),
                "by_violation_status": dict(by_v_status),
                "by_remediation_action": dict(by_rem_action),
            },
            "policy_snapshot": policy_snapshot,
            "privacy_egress_posture": resolve_effective_privacy_egress(self.store.get_policy("privacy_egress")),
            "takedown_inventory": takedowns[:100],
            "mcp_hitl_inventory": [
                {
                    "approval_id": a["approval_id"],
                    "status": a["status"],
                    "server_name": a["server_name"],
                    "tool_name": a["tool_name"],
                    "user_id": a["user_id"],
                    "ou_id": a["ou_id"],
                    "args_sha256": a["args_sha256"],
                    "decided_by": a.get("decided_by"),
                    "created_at": a["created_at"],
                }
                for a in approvals[:100]
            ],
            "violations_summary": [
                {
                    "violation_id": v["violation_id"],
                    "severity": v["severity"],
                    "category": v["category"],
                    "status": v["status"],
                    "statutes": v["statutes"],
                    "user_id": v["user_id"],
                    "ou_id": v["ou_id"],
                    "strike_count": v["strike_count"],
                    "sla_due_at": v["sla_due_at"],
                    "external_ticket_ref": v.get("external_ticket_ref"),
                    "event_id": v["event_id"],
                    "record_hash": v["record_hash"],
                }
                for v in violations[:200]
            ],
            "remediation_executions_summary": [
                {
                    "execution_id": ex["execution_id"],
                    "violation_id": ex["violation_id"],
                    "action_type": ex["action_type"],
                    "mode": ex["mode"],
                    "status": ex["status"],
                    "target_ref": ex["target_ref"],
                    "external_ref": ex.get("external_ref"),
                    "created_at": ex["created_at"],
                }
                for ex in remediation_execs[:200]
            ],
            "eval_summary": eval_summary,
            "evidence_records": evidence_records,
        }

        evidence_sha256 = _canonical_sha256(report_body)
        signing_secret = os.getenv("COMPLIANCE_REPORT_SIGNING_SECRET", "").strip()
        sig_hmac = _sign_report_hmac(evidence_sha256, signing_secret)

        full_report = {
            **report_body,
            "attestation": {
                "algorithm": "SHA-256",
                "evidence_sha256": evidence_sha256,
                "hmac_signed": bool(sig_hmac),
                "signature_hmac_sha256": sig_hmac,
            },
        }

        self.store.save_compliance_report(
            {
                "report_id": report_id,
                "created_at": created_at,
                "generated_by": generated_by,
                "framework": fw,
                "period_start_utc": resolved_start,
                "period_end_utc": resolved_end,
                "ou_id": ou_id,
                "user_id": user_id,
                "statute": statute,
                "posture_status": posture_status,
                "chain_valid": chain_valid,
                "total_events": len(logs),
                "total_violations": len(violations),
                "evidence_sha256": evidence_sha256,
                "signature_hmac_sha256": sig_hmac,
                "report": full_report,
            }
        )

        # Log compliance report generation into the CCA Sec. 26 SHA-256 chain
        retention_days = int(comp_pol.get("traffic_log_retention_days", 90))
        self.audit.log_event(
            user_id=generated_by,
            ou_id=ou_id or "ou-governance",
            key_prefix="comp_rpt",
            source_ip="127.0.0.1",
            endpoint="/v1/admin/compliance/reports",
            action="COMPLIANCE_REPORT_GENERATED",
            statutes=[f"COMPLIANCE_FRAMEWORK_{fw}"],
            pii_summary=[],
            provider="Compliance Report Engine",
            model=fw,
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            retention_days=retention_days,
            metadata={
                "report_id": report_id,
                "framework": fw,
                "posture_status": posture_status,
                "evidence_sha256": evidence_sha256,
                "total_events": len(logs),
                "total_violations": len(violations),
            },
        )

        self._archive_s3_if_configured(full_report, now, str(rep_pol.get("s3_archive_prefix", "compliance-reports/")))
        return full_report

    def _evaluate_controls(
        self,
        framework: str,
        chain_valid: bool,
        critical_open: int,
        overdue_sla: int,
        pii_pol: Dict[str, Any],
        comp_pol: Dict[str, Any],
        mcp_pol: Dict[str, Any],
        rem_pol: Dict[str, Any],
        by_statute: Counter[str],
    ) -> List[Dict[str, Any]]:
        selected = [c for c in FRAMEWORK_CONTROLS if framework == "ALL" or c["framework"] == framework]
        assessed: List[Dict[str, Any]] = []
        entities = pii_pol.get("entities") or {}
        retention_ok = int(comp_pol.get("traffic_log_retention_days", 0)) >= 90

        for ctrl in selected:
            ck = ctrl["check_key"]
            status = "PASS"
            finding = "Control active and verified."

            if ck == "pdpa_pii_guard":
                if not pii_pol.get("scan_output", True) or not (entities.get("THAI_NATIONAL_ID") or {}).get("enabled", True):
                    status = "FAIL"
                    finding = "PDPA PII output scanning or Thai National ID protection is disabled."
                elif critical_open > 0:
                    status = "ATTENTION"
                    finding = f"{critical_open} critical policy violation(s) remain open for closure."
            elif ck == "acl_cache_active":
                if not (self.store.get_policy("optimizer_policy") or {}).get("semantic_cache_enabled", True):
                    status = "ATTENTION"
                    finding = "Semantic cache disabled (ACL isolation check inactive)."
            elif ck == "audit_chain_integrity":
                if not chain_valid:
                    status = "FAIL"
                    finding = "CCA Sec. 26 SHA-256 audit hash chain integrity check failed."
                elif not retention_ok:
                    status = "FAIL"
                    finding = "Audit log retention is below 90-day CCA Sec. 26 statutory minimum."
            elif ck == "cca_takedown_enabled":
                if not comp_pol.get("cca_2560_notice_takedown_s15", True):
                    status = "FAIL"
                    finding = "CCA Sec. 15 Notice & Takedown enforcement is disabled."
            elif ck == "thai_statutory_guard":
                if not comp_pol.get("criminal_code_s112_strict", True):
                    status = "FAIL"
                    finding = "Criminal Code Sec. 112 strict screening is disabled."
            elif ck == "injection_and_pii":
                if not comp_pol.get("injection_guard_enabled", True):
                    status = "FAIL"
                    finding = "Prompt injection & jailbreak guard is disabled."
            elif ck == "mcp_zero_trust":
                if mcp_pol.get("enabled", True) and not mcp_pol.get("deny_by_default", True):
                    status = "FAIL"
                    finding = "MCP Tool Guard deny_by_default is disabled."
                elif mcp_pol.get("trust_caller_role_headers", False):
                    status = "FAIL"
                    finding = "Unsafe caller role header trust is enabled."
            elif ck == "remediation_active":
                if not rem_pol.get("enabled", True):
                    status = "ATTENTION"
                    finding = "Automated policy violation remediation engine is disabled."
                elif overdue_sla > 0:
                    status = "ATTENTION"
                    finding = f"{overdue_sla} open violation(s) have exceeded SLA target."
            elif ck == "audit_and_remediation":
                if not chain_valid:
                    status = "FAIL"
                    finding = "Tamper-evident audit chain integrity failure."
                elif critical_open > 0 or overdue_sla > 0:
                    status = "ATTENTION"
                    finding = f"Open critical violations={critical_open}, overdue SLA={overdue_sla}."
            elif ck == "threat_packs_enforced":
                tp_pol = self.store.get_policy("threat_packs_policy") or {}
                if not tp_pol.get("verify_checksums", True):
                    status = "ATTENTION"
                    finding = "Rule-pack SHA-256 manifest verification is disabled."
            elif ck == "audit_and_hitl":
                if not chain_valid:
                    status = "FAIL"
                    finding = "Art. 12 audit chain verification failed."
                elif not mcp_pol.get("hitl_required_tiers"):
                    status = "ATTENTION"
                    finding = "No MCP risk tiers require mandatory HITL approval."

            hits = sum(by_statute.get(s, 0) for s in ctrl.get("related_statutes") or [])
            assessed.append(
                {
                    "control_id": ctrl["control_id"],
                    "framework": ctrl["framework"],
                    "clause": ctrl["clause"],
                    "title": ctrl["title"],
                    "status": status,
                    "triggered_events_in_period": hits,
                    "finding": finding,
                }
            )
        return assessed

    def _archive_s3_if_configured(self, report: Dict[str, Any], now_utc: datetime, prefix: str) -> None:
        if not self.s3_bucket:
            return
        try:
            import boto3

            clean_prefix = prefix if prefix.endswith("/") else f"{prefix}/"
            key = f"{clean_prefix}{now_utc.strftime('%Y/%m/%d')}/{report['report_id']}.json"
            s3 = boto3.client("s3", region_name=self.aws_region)
            s3.put_object(
                Bucket=self.s3_bucket,
                Key=key,
                Body=json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
                ContentType="application/json",
            )
        except Exception:
            pass

    def verify_report(self, report_id: str) -> Dict[str, Any]:
        stored = self.store.get_compliance_report(report_id)
        if not stored:
            return {"valid": False, "report_id": report_id, "reason": "Report not found"}

        report_obj = dict(stored["report"])
        att = report_obj.pop("attestation", {}) or {}
        computed_sha = _canonical_sha256(report_obj)
        stored_sha = str(stored.get("evidence_sha256") or att.get("evidence_sha256") or "")

        if computed_sha != stored_sha:
            return {
                "valid": False,
                "report_id": report_id,
                "stored_sha256": stored_sha,
                "computed_sha256": computed_sha,
                "hmac_verified": None,
                "reason": "Evidence digest mismatch: stored compliance report payload was modified after generation",
            }

        stored_sig = stored.get("signature_hmac_sha256") or att.get("signature_hmac_sha256")
        secret = os.getenv("COMPLIANCE_REPORT_SIGNING_SECRET", "").strip()
        hmac_ok: Optional[bool] = None
        if stored_sig:
            if secret:
                expected_sig = _sign_report_hmac(computed_sha, secret)
                hmac_ok = hmac.compare_digest(str(stored_sig), str(expected_sig))
                if not hmac_ok:
                    return {
                        "valid": False,
                        "report_id": report_id,
                        "stored_sha256": stored_sha,
                        "computed_sha256": computed_sha,
                        "hmac_verified": False,
                        "reason": "HMAC-SHA256 signature verification failed",
                    }
            else:
                hmac_ok = None

        return {
            "valid": True,
            "report_id": report_id,
            "stored_sha256": stored_sha,
            "computed_sha256": computed_sha,
            "hmac_verified": hmac_ok,
            "reason": "Cryptographic SHA-256 evidence bundle integrity verified",
        }

    def export_forensics_package(
        self,
        *,
        from_utc: Optional[str] = None,
        to_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        action: Optional[str] = None,
        export_format: str = "bundle",
        limit: int = 5000,
    ) -> Dict[str, Any]:
        """Build a DPO-ready PDPA B.E. 2562 Section 37(4) 72-hour breach forensic package."""
        fmt = (export_format or "bundle").strip().lower()
        if fmt not in ("json", "csv", "bundle"):
            raise ValueError("format must be one of: json, csv, bundle")

        now = _utc_now()
        ict_tz = timezone(timedelta(hours=7))
        if hasattr(self.store, "query_traffic_logs"):
            rows = self.store.query_traffic_logs(
                start_utc=from_utc,
                end_utc=to_utc,
                ou_id=ou_id,
                user_id=user_id,
                action=action,
                limit=max(1, min(10000, int(limit))),
                asc=True,
            )
        else:
            all_rows = self.store.list_traffic_logs(limit=max(1, min(10000, int(limit))), asc=True)
            rows = [
                r
                for r in all_rows
                if (not from_utc or str(r.get("timestamp_utc", "")) >= from_utc)
                and (not to_utc or str(r.get("timestamp_utc", "")) <= to_utc)
                and (not ou_id or str(r.get("ou_id", "")) == ou_id)
                and (not user_id or str(r.get("user_id", "")) == user_id)
                and (not action or str(r.get("action", "")) == action)
            ]

        chain_proof = self.audit.verify_chain(limit=10000)

        affected_ous: set[str] = set()
        affected_users: set[str] = set()
        pii_totals: Counter[str] = Counter()
        providers: set[str] = set()
        regions: set[str] = set()
        model_versions: set[str] = set()
        doc_ids: set[str] = set()
        cross_border_events = 0
        events_out: List[Dict[str, Any]] = []

        for r in rows:
            meta = dict(r.get("metadata") or {})
            ev_ou = str(r.get("ou_id") or "")
            ev_user = str(r.get("user_id") or "")
            ev_prov = str(r.get("provider") or "")
            ev_region = str(meta.get("provider_region") or "")
            ev_model_ver = str(meta.get("resolved_model_version") or r.get("model") or "")
            ev_cb = bool(meta.get("cross_border_transfer", False))
            ev_docs = [str(d) for d in (meta.get("retrieved_doc_ids") or []) if d]

            if ev_ou:
                affected_ous.add(ev_ou)
            if ev_user:
                affected_users.add(ev_user)
            if ev_prov:
                providers.add(ev_prov)
            if ev_region:
                regions.add(ev_region)
            if ev_model_ver:
                model_versions.add(ev_model_ver)
            for d in ev_docs:
                doc_ids.add(d)
            if ev_cb:
                cross_border_events += 1
            for p_item in (r.get("pii_summary") or []):
                if isinstance(p_item, dict):
                    cat = str(p_item.get("category") or "UNKNOWN")
                    pii_totals[cat] += int(p_item.get("count", 1))

            events_out.append(
                {
                    "seq": r.get("seq"),
                    "event_id": r.get("event_id"),
                    "timestamp_utc": r.get("timestamp_utc"),
                    "timestamp_ict": r.get("timestamp_ict"),
                    "ou_id": ev_ou,
                    "user_id": ev_user,
                    "key_prefix": r.get("key_prefix"),
                    "source_ip": r.get("source_ip"),
                    "endpoint": r.get("endpoint"),
                    "action": r.get("action"),
                    "statutes": list(r.get("statutes") or []),
                    "pii_summary": [
                        {
                            "category": str(p.get("category", "UNKNOWN")),
                            "action": str(p.get("action", "")),
                            "count": int(p.get("count", 1)),
                        }
                        for p in (r.get("pii_summary") or [])
                        if isinstance(p, dict)
                    ],
                    "provider": ev_prov,
                    "model": r.get("model"),
                    "resolved_model_version": ev_model_ver,
                    "system_fingerprint": str(meta.get("system_fingerprint") or ""),
                    "provider_region": ev_region,
                    "cross_border_transfer": ev_cb,
                    "retrieved_doc_ids": ev_docs,
                    "prompt_sha256": str(meta.get("prompt_sha256") or ""),
                    "masked_prompt_excerpt": str(meta.get("masked_prompt_excerpt") or ""),
                    "output_sha256": str(meta.get("output_sha256") or ""),
                    "masked_output_excerpt": str(meta.get("masked_output_excerpt") or ""),
                    "legal_hold": bool(r.get("legal_hold", False)),
                    "retention_until": r.get("retention_until"),
                    "record_hash": r.get("record_hash"),
                }
            )

        package: Dict[str, Any] = {
            "pdpa_section_37_4_notice": {
                "statute": "Thailand PDPA B.E. 2562 Section 37(4) — 72-Hour Breach Notification Readiness",
                "notification_deadline_hours": 72,
                "gateway_version": __version__,
                "generated_at_utc": now.isoformat(),
                "generated_at_ict": now.astimezone(ict_tz).isoformat(),
                "filters": {
                    "from_utc": from_utc,
                    "to_utc": to_utc,
                    "ou_id": ou_id,
                    "user_id": user_id,
                    "action": action,
                },
            },
            "chain_verification": chain_proof,
            "breach_scope_summary": {
                "total_events": len(events_out),
                "affected_ous": sorted(affected_ous),
                "affected_users": sorted(affected_users),
                "pii_summary_totals": dict(sorted(pii_totals.items())),
                "external_providers": sorted(providers),
                "provider_regions": sorted(regions),
                "cross_border_transfer_events": cross_border_events,
                "resolved_model_versions": sorted(model_versions),
                "retrieved_doc_ids": sorted(doc_ids),
            },
            "events": events_out,
        }
        if fmt == "bundle":
            digest = _canonical_sha256(package)
            secret = (
                os.getenv("REPORT_SIGNING_SECRET", "").strip()
                or os.getenv("COMPLIANCE_REPORT_SIGNING_SECRET", "").strip()
            )
            package["bundle_sha256"] = digest
            package["hmac_sha256"] = _sign_report_hmac(digest, secret)
        return package

    @staticmethod
    def render_forensics_csv(package: Dict[str, Any]) -> str:
        """Render PDPA Sec. 37(4) forensic events as CSV with formula-injection neutralization."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "event_id",
                "timestamp_utc",
                "timestamp_ict",
                "ou_id",
                "user_id",
                "endpoint",
                "action",
                "statutes",
                "provider",
                "model",
                "resolved_model_version",
                "system_fingerprint",
                "provider_region",
                "cross_border_transfer",
                "retrieved_doc_ids",
                "prompt_sha256",
                "masked_prompt_excerpt",
                "output_sha256",
                "masked_output_excerpt",
                "legal_hold",
                "record_hash",
            ]
        )
        for ev in package.get("events") or []:
            writer.writerow(
                [
                    _csv_safe(ev.get("event_id", "")),
                    _csv_safe(ev.get("timestamp_utc", "")),
                    _csv_safe(ev.get("timestamp_ict", "")),
                    _csv_safe(ev.get("ou_id", "")),
                    _csv_safe(ev.get("user_id", "")),
                    _csv_safe(ev.get("endpoint", "")),
                    _csv_safe(ev.get("action", "")),
                    _csv_safe(",".join(ev.get("statutes") or [])),
                    _csv_safe(ev.get("provider", "")),
                    _csv_safe(ev.get("model", "")),
                    _csv_safe(ev.get("resolved_model_version", "")),
                    _csv_safe(ev.get("system_fingerprint", "")),
                    _csv_safe(ev.get("provider_region", "")),
                    _csv_safe(ev.get("cross_border_transfer", False)),
                    _csv_safe(",".join(ev.get("retrieved_doc_ids") or [])),
                    _csv_safe(ev.get("prompt_sha256", "")),
                    _csv_safe(ev.get("masked_prompt_excerpt", "")),
                    _csv_safe(ev.get("output_sha256", "")),
                    _csv_safe(ev.get("masked_output_excerpt", "")),
                    _csv_safe(ev.get("legal_hold", False)),
                    _csv_safe(ev.get("record_hash", "")),
                ]
            )
        return buf.getvalue()

    def get_dashboard_snapshot(
        self,
        days: int = 30,
        ou_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Compute live read-only compliance posture, 6-framework scorecards, ICT daily trends,
        SLA/MTTR metrics, OU risk table, and pre-client response quality KPIs.
        Never mutates compliance_reports or traffic_logs.
        """
        win_days = max(1, min(90, int(days)))
        now = _utc_now()
        ict_tz = timezone(timedelta(hours=7))
        start_iso = (now - timedelta(days=win_days)).isoformat()
        end_iso = now.isoformat()
        clean_ou = ou_id.strip() if ou_id else None

        logs = self.store.query_traffic_logs(
            start_utc=start_iso,
            end_utc=end_iso,
            ou_id=clean_ou,
            limit=5000,
            asc=True,
        )
        violations = self.store.list_policy_violations(
            ou_id=clean_ou,
            start_utc=start_iso,
            end_utc=end_iso,
            limit=1000,
        )
        v_ids = {v["violation_id"] for v in violations}
        all_execs = self.store.list_remediation_executions(limit=1000)
        rem_execs = [e for e in all_execs if (not clean_ou or e["violation_id"] in v_ids)]
        takedowns = self.store.list_takedown_notices(active_only=False)
        connectors = self.store.list_remediation_connectors(include_secrets=False)
        saved_reports = self.store.list_compliance_reports(limit=10)
        ous = self.store.list_ous()
        prompt_templates = self.store.list_prompt_templates()

        chain_proof = self.audit.verify_chain(limit=10000)
        chain_valid = bool(chain_proof.get("valid", False))

        by_action: Counter[str] = Counter()
        by_statute: Counter[str] = Counter()
        by_pii_cat: Counter[str] = Counter()
        pii_events = 0
        legal_hold_events = 0

        # Quality KPIs extracted from audit log metadata
        eval_quality_count = 0
        grounded_sum = 0.0
        cov_sum = 0.0
        repaired_or_fallback = 0
        fabricated_cites_caught = 0
        verdict_counts: Counter[str] = Counter()

        # Pre-seed ICT daily buckets so charts always have contiguous dates
        day_buckets: Dict[str, Dict[str, Any]] = {}
        today_ict = now.astimezone(ict_tz).date()
        chart_days = min(win_days, 14)
        for offset in range(chart_days - 1, -1, -1):
            d_str = (today_ict - timedelta(days=offset)).isoformat()
            day_buckets[d_str] = {
                "date_ict": d_str,
                "allowed": 0,
                "blocked": 0,
                "pii_masked": 0,
                "violations": 0,
                "remediations": 0,
            }

        ou_agg: Dict[str, Dict[str, Any]] = {
            o["ou_id"]: {
                "ou_id": o["ou_id"],
                "name": o["name"],
                "events": 0,
                "blocked": 0,
                "pii_events": 0,
                "legal_holds": 0,
                "violations": 0,
                "open_violations": 0,
                "critical_open": 0,
            }
            for o in ous
        }

        def _date_ict_key(iso_str: str) -> str:
            try:
                dt = datetime.fromisoformat(str(iso_str))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(ict_tz).date().isoformat()
            except ValueError:
                return today_ict.isoformat()

        for row in logs:
            act = str(row.get("action", "ALLOWED"))
            oid = str(row.get("ou_id", "unknown"))
            by_action[act] += 1
            if oid not in ou_agg:
                ou_agg[oid] = {
                    "ou_id": oid,
                    "name": oid,
                    "events": 0,
                    "blocked": 0,
                    "pii_events": 0,
                    "legal_holds": 0,
                    "violations": 0,
                    "open_violations": 0,
                    "critical_open": 0,
                }
            ou_agg[oid]["events"] += 1
            is_block = act.startswith("BLOCKED_") or act in ("MCP_DENY", "MCP_RESPONSE_BLOCKED")
            if is_block:
                ou_agg[oid]["blocked"] += 1
            if row.get("legal_hold"):
                legal_hold_events += 1
                ou_agg[oid]["legal_holds"] += 1

            pii_list = row.get("pii_summary") or []
            if pii_list:
                pii_events += 1
                ou_agg[oid]["pii_events"] += 1
                for pf in pii_list:
                    by_pii_cat[str(pf.get("category", "PII")).replace("SYS_", "")] += int(pf.get("count", 1))

            for st in row.get("statutes") or []:
                by_statute[str(st)] += 1

            qmeta = (row.get("metadata") or {}).get("quality")
            if isinstance(qmeta, dict) and qmeta.get("verdict"):
                eval_quality_count += 1
                v_str = str(qmeta["verdict"])
                verdict_counts[v_str] += 1
                grounded_sum += float(qmeta.get("groundedness_score", 1.0))
                cov_sum += float(qmeta.get("citation_coverage", 1.0))
                fabricated_cites_caught += int(qmeta.get("invalid_citations_count", 0))
                if v_str in ("REPAIRED", "REPAIRED_ATTRIBUTION", "FALLBACK_GROUNDED", "ABSTAINED"):
                    repaired_or_fallback += 1

            dkey = _date_ict_key(str(row.get("timestamp_utc", "")))
            if dkey in day_buckets:
                if act == "ALLOWED":
                    day_buckets[dkey]["allowed"] += 1
                elif is_block:
                    day_buckets[dkey]["blocked"] += 1
                if pii_list:
                    day_buckets[dkey]["pii_masked"] += 1

        by_sev: Counter[str] = Counter()
        by_cat: Counter[str] = Counter()
        by_status: Counter[str] = Counter()
        open_statuses = {"open", "acknowledged", "remediating"}
        open_violations = 0
        critical_open = 0
        overdue_sla = 0
        mttr_samples: List[float] = []
        v_with_exec = {e["violation_id"] for e in rem_execs if e.get("status") in ("executed", "dry_run")}

        for v in violations:
            sev = str(v.get("severity", "medium"))
            cat = str(v.get("category", "CUSTOM_POLICY"))
            vst = str(v.get("status", "open"))
            oid = str(v.get("ou_id", "unknown"))
            by_sev[sev] += 1
            by_cat[cat] += 1
            by_status[vst] += 1
            if oid in ou_agg:
                ou_agg[oid]["violations"] += 1
            if vst in open_statuses:
                open_violations += 1
                if oid in ou_agg:
                    ou_agg[oid]["open_violations"] += 1
                if sev == "critical":
                    critical_open += 1
                    if oid in ou_agg:
                        ou_agg[oid]["critical_open"] += 1
                if v.get("sla_due_at") and str(v["sla_due_at"]) < end_iso:
                    overdue_sla += 1
            elif vst in ("resolved", "dismissed") and v.get("resolved_at") and v.get("created_at"):
                try:
                    c_dt = datetime.fromisoformat(str(v["created_at"]))
                    r_dt = datetime.fromisoformat(str(v["resolved_at"]))
                    mttr_samples.append(max(0.0, (r_dt - c_dt).total_seconds() / 60.0))
                except ValueError:
                    pass

            dkey = _date_ict_key(str(v.get("created_at", "")))
            if dkey in day_buckets:
                day_buckets[dkey]["violations"] += 1

        for ex in rem_execs:
            dkey = _date_ict_key(str(ex.get("created_at", "")))
            if dkey in day_buckets and ex.get("status") in ("executed", "dry_run"):
                day_buckets[dkey]["remediations"] += 1

        # Assess all 12 controls & compute overall + 6-framework readiness scores
        pii_pol = self.store.get_policy("pii_policy") or {}
        comp_pol = self.store.get_policy("compliance_policy") or {}
        mcp_pol = self.store.get_policy("mcp_policy") or {}
        rem_pol = self.store.get_policy("remediation_policy") or {}
        qual_pol = self.store.get_policy("quality_policy") or {}

        controls = self._evaluate_controls(
            framework="ALL",
            chain_valid=chain_valid,
            critical_open=critical_open,
            overdue_sla=overdue_sla,
            pii_pol=pii_pol,
            comp_pol=comp_pol,
            mcp_pol=mcp_pol,
            rem_pol=rem_pol,
            by_statute=by_statute,
        )

        weight = {"PASS": 100.0, "ATTENTION": 60.0, "FAIL": 0.0}

        def _score_group(ctrl_list: List[Dict[str, Any]]) -> float:
            if not ctrl_list:
                return 100.0
            raw = sum(weight.get(c["status"], 0.0) for c in ctrl_list) / len(ctrl_list)
            return round(min(raw, 50.0) if not chain_valid else raw, 1)

        overall_score = _score_group(controls)
        if (not chain_valid) or any(c["status"] == "FAIL" for c in controls):
            posture_status = "NON_COMPLIANT"
        elif any(c["status"] == "ATTENTION" for c in controls):
            posture_status = "ATTENTION_REQUIRED"
        else:
            posture_status = "COMPLIANT"

        fw_list = ("THAI_PDPA", "THAI_CCA_2560", "OWASP_LLM_2025", "ISO_42001", "NIST_AI_RMF", "EU_AI_ACT")
        frameworks_summary: List[Dict[str, Any]] = []
        for fwk in fw_list:
            sub = [c for c in controls if c["framework"] == fwk]
            sc = _score_group(sub)
            f_cnt = sum(1 for c in sub if c["status"] == "FAIL")
            a_cnt = sum(1 for c in sub if c["status"] == "ATTENTION")
            p_cnt = sum(1 for c in sub if c["status"] == "PASS")
            f_status = "NON_COMPLIANT" if (not chain_valid or f_cnt > 0) else ("ATTENTION_REQUIRED" if a_cnt > 0 else "COMPLIANT")
            frameworks_summary.append(
                {
                    "framework": fwk,
                    "score_pct": sc,
                    "status": f_status,
                    "pass_count": p_cnt,
                    "attention_count": a_cnt,
                    "fail_count": f_cnt,
                    "controls": sub,
                }
            )

        blocked_total = sum(
            cnt for act, cnt in by_action.items() if act.startswith("BLOCKED_") or act in ("MCP_DENY", "MCP_RESPONSE_BLOCKED")
        )
        total_events = len(logs)
        block_rate_pct = round((blocked_total / total_events) * 100.0, 2) if total_events else 0.0
        auto_rem_pct = round((len(v_with_exec & v_ids) / len(violations)) * 100.0, 1) if violations else 100.0
        mttr_mins = round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else 0.0

        ou_posture: List[Dict[str, Any]] = []
        for item in sorted(ou_agg.values(), key=lambda x: (-x["critical_open"], -x["open_violations"], x["ou_id"])):
            risk = "high" if item["critical_open"] > 0 else ("medium" if item["open_violations"] > 0 else "low")
            ou_posture.append({**item, "risk_level": risk})

        playbooks = {k: str((v or {}).get("mode", "disabled")) for k, v in (rem_pol.get("playbooks") or {}).items()}
        active_takedowns = sum(1 for t in takedowns if t.get("active"))

        return {
            "generated_at_utc": end_iso,
            "window_days": win_days,
            "ou_filter": clean_ou,
            "posture_status": posture_status,
            "compliance_score_pct": overall_score,
            "audit_chain": {
                **chain_proof,
            },
            "kpis": {
                "total_events": total_events,
                "allowed_events": by_action.get("ALLOWED", 0),
                "blocked_events": blocked_total,
                "block_rate_pct": block_rate_pct,
                "total_violations": len(violations),
                "open_violations": open_violations,
                "critical_open_violations": critical_open,
                "overdue_sla_violations": overdue_sla,
                "auto_remediation_rate_pct": auto_rem_pct,
                "mttr_minutes": mttr_mins,
                "pii_events_detected": pii_events,
                "legal_hold_events": legal_hold_events,
                "active_takedowns": active_takedowns,
                "reports_generated_count": len(saved_reports),
            },
            "quality_kpis": {
                "quality_gate_enabled": bool(qual_pol.get("enabled", True)),
                "quality_gate_mode": str(qual_pol.get("default_mode", "enforce")),
                "active_templates_count": sum(1 for t in prompt_templates if t.get("status") == "active"),
                "evaluated_responses": eval_quality_count,
                "groundedness_avg": round(grounded_sum / eval_quality_count, 4) if eval_quality_count else 1.0,
                "citation_coverage_avg": round(cov_sum / eval_quality_count, 4) if eval_quality_count else 1.0,
                "repaired_or_fallback_count": repaired_or_fallback,
                "hallucinated_citations_caught": fabricated_cites_caught,
                "verdict_counts": dict(verdict_counts),
            },
            "frameworks": frameworks_summary,
            "daily_series": [day_buckets[k] for k in sorted(day_buckets.keys())],
            "breakdowns": {
                "by_severity": {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
                "by_category": dict(by_cat),
                "by_status": dict(by_status),
                "top_statutes": [{"statute": k, "count": v} for k, v in by_statute.most_common(10)],
                "top_pii_categories": [{"category": k, "count": v} for k, v in by_pii_cat.most_common(10)],
            },
            "ou_posture": ou_posture,
            "playbooks_health": playbooks,
            "connectors_health": [
                {
                    "connector_id": c["connector_id"],
                    "name": c["name"],
                    "connector_type": c["connector_type"],
                    "enabled": c["enabled"],
                    "dry_run": c["dry_run"],
                }
                for c in connectors
            ],
            "recent_reports": saved_reports[:5],
        }

    @staticmethod
    def render_json(report: Dict[str, Any]) -> str:
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    @staticmethod
    def render_markdown(report: Dict[str, Any]) -> str:
        s = report["summary"]
        att = report.get("attestation", {})
        chain = report.get("audit_chain_attestation", {})
        scope = report.get("scope", {})

        lines = [
            "# Thai Enterprise AI Gateway — Compliance Evidence Report",
            "",
            f"- **Report ID:** `{report['report_id']}`",
            f"- **Framework:** `{report['framework']}` | **Posture:** **{report['posture_status']}**",
            f"- **Generated (UTC):** `{report['created_at_utc']}` by `{report['generated_by']}`",
            f"- **Scope:** `{scope.get('period_start_utc')}` → `{scope.get('period_end_utc')}`"
            + (f" | OU=`{scope['ou_id']}`" if scope.get("ou_id") else "")
            + (f" | User=`{scope['user_id']}`" if scope.get("user_id") else ""),
            f"- **CCA Sec. 26 Chain Integrity:** `{chain.get('valid')}` (`{chain.get('checked_records', 0)}` records verified, head=`{str(chain.get('head_hash') or '')[:16]}...`)",
            f"- **Canonical Evidence SHA-256:** `{att.get('evidence_sha256')}`",
            f"- **Privacy Egress Posture:** caching_disabled=`{(report.get('privacy_egress_posture') or {}).get('disable_provider_prompt_caching', False)}`, stateless=`{(report.get('privacy_egress_posture') or {}).get('force_stateless_egress', False)}`, strip_user_id=`{(report.get('privacy_egress_posture') or {}).get('strip_upstream_user_id', True)}`",
            "",
            "## Executive Summary Metrics",
            "",
            "| Metric | Count |",
            "|---|---:|",
            f"| Total Audited Events in Scope | {s['total_events']} |",
            f"| Allowed Requests | {s['allowed_events']} |",
            f"| Blocked / Denied Policy Events | {s['blocked_events']} |",
            f"| PII Detections (Redacted Pre-Egress) | {s['pii_events_detected']} |",
            f"| Events Under CCA Sec. 26 Legal Hold | {s['legal_hold_events']} |",
            f"| Policy Violations Recorded | {s['total_violations']} (Open: {s['open_violations']}, Critical Open: {s['critical_open_violations']}, Overdue SLA: {s['overdue_sla_violations']}) |",
            f"| Closed-Loop Remediation Actions | {s['remediation_executions_count']} |",
            f"| Active Sec. 15 Takedowns | {s['active_takedowns']} / {s['total_takedowns']} |",
            f"| MCP HITL Approvals Reviewed | {s['mcp_hitl_approvals_count']} |",
            "",
            "## Control Assessment Matrix",
            "",
            "| Control ID | Framework | Clause | Status | Triggered Events | Finding |",
            "|---|---|---|---|---:|---|",
        ]
        for c in report.get("controls", []):
            lines.append(
                f"| `{c['control_id']}` | `{c['framework']}` | {c['clause']} | **{c['status']}** | {c['triggered_events_in_period']} | {c['finding']} |"
            )

        lines.extend(
            [
                "",
                "## Triggered Statutes & Policy Tags",
                "",
                "| Statute / Tag | Count |",
                "|---|---:|",
            ]
        )
        for st, cnt in sorted((report.get("breakdowns", {}).get("by_statute") or {}).items(), key=lambda x: -x[1]):
            lines.append(f"| `{st}` | {cnt} |")

        if report.get("violations_summary"):
            lines.extend(
                [
                    "",
                    "## Policy Violations & Remediation Cases",
                    "",
                    "| Violation ID | Severity | Category | Status | Strikes | User | Ticket Ref | Event Hash Prefix |",
                    "|---|---|---|---|---:|---|---|---|",
                ]
            )
            for v in report["violations_summary"][:50]:
                lines.append(
                    f"| `{v['violation_id']}` | `{v['severity']}` | `{v['category']}` | `{v['status']}` | {v['strike_count']} | `{v['user_id']}` | `{v.get('external_ticket_ref') or '-'}` | `{str(v['record_hash'])[:12]}...` |"
                )

        if report.get("evidence_records"):
            lines.extend(
                [
                    "",
                    "## Redacted Audit Evidence Ledger (Sample)",
                    "",
                    "| Seq | Event ID | Timestamp (ICT) | User | Action | Statutes | Legal Hold | Record Hash |",
                    "|---:|---|---|---|---|---|---|---|",
                ]
            )
            for ev in report["evidence_records"][:50]:
                st_str = ", ".join(ev.get("statutes") or []) or "-"
                lines.append(
                    f"| {ev['seq']} | `{ev['event_id']}` | `{ev['timestamp_ict']}` | `{ev['user_id']}` | `{ev['action']}` | `{st_str}` | `{ev['legal_hold']}` | `{str(ev['record_hash'])[:16]}...` |"
                )

        return "\n".join(lines) + "\n"

    @staticmethod
    def render_csv(report: Dict[str, Any]) -> str:
        buf = io.StringIO()
        fieldnames = [
            "report_id",
            "seq",
            "event_id",
            "timestamp_utc",
            "timestamp_ict",
            "user_id",
            "ou_id",
            "action",
            "statutes",
            "pii_categories",
            "model",
            "legal_hold",
            "retention_until",
            "record_hash",
            "violation_id",
            "violation_status",
            "remediation_actions",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for ev in report.get("evidence_records", []):
            pii_str = ";".join(
                f"{p.get('category')}:{p.get('action')}x{p.get('count', 1)}"
                for p in (ev.get("pii_categories") or [])
            )
            writer.writerow(
                {
                    "report_id": report["report_id"],
                    "seq": ev.get("seq"),
                    "event_id": ev.get("event_id"),
                    "timestamp_utc": ev.get("timestamp_utc"),
                    "timestamp_ict": ev.get("timestamp_ict"),
                    "user_id": ev.get("user_id"),
                    "ou_id": ev.get("ou_id"),
                    "action": ev.get("action"),
                    "statutes": ";".join(ev.get("statutes") or []),
                    "pii_categories": pii_str,
                    "model": ev.get("model"),
                    "legal_hold": ev.get("legal_hold"),
                    "retention_until": ev.get("retention_until"),
                    "record_hash": ev.get("record_hash"),
                    "violation_id": ev.get("violation_id") or "",
                    "violation_status": ev.get("violation_status") or "",
                    "remediation_actions": ";".join(ev.get("remediation_actions") or []),
                }
            )
        return buf.getvalue()

    @staticmethod
    def render_html(report: Dict[str, Any]) -> str:
        e = html.escape
        s = report["summary"]
        att = report.get("attestation", {})
        chain = report.get("audit_chain_attestation", {})
        scope = report.get("scope", {})

        posture_color = {
            "COMPLIANT": "#059669",
            "ATTENTION_REQUIRED": "#D97706",
            "NON_COMPLIANT": "#DC2626",
        }.get(report["posture_status"], "#334155")

        hmac_signed = bool(att.get("hmac_signed"))
        hmac_sig = str(att.get("signature_hmac_sha256") or "")
        hmac_badge_bg = "#059669" if hmac_signed else "#475569"
        hmac_badge_label = "HMAC-SHA256 SIGNED" if hmac_signed else "UNSIGNED (SHA-256 ONLY)"
        genesis_hash = str(chain.get("genesis_hash") or "-")
        head_hash = str(chain.get("head_hash") or "-")
        checked_records = int(chain.get("checked_records", 0))

        control_rows = "".join(
            f"<tr><td><code>{e(c['control_id'])}</code></td><td>{e(c['framework'])}</td>"
            f"<td>{e(c['clause'])}</td><td><b>{e(c['status'])}</b></td>"
            f"<td>{c['triggered_events_in_period']}</td><td>{e(c['finding'])}</td></tr>"
            for c in report.get("controls", [])
        )

        violations_all = report.get("violations_summary", [])
        violation_rows = "".join(
            f"<tr><td><code>{e(v['violation_id'])}</code></td><td>{e(v['severity'].upper())}</td>"
            f"<td>{e(v['category'])}</td><td>{e(v['status'])}</td>"
            f"<td>{e(v['user_id'])}</td><td><code>{e(', '.join(v.get('statutes') or []))}</code></td>"
            f"<td>{e(v.get('external_ticket_ref') or '-')}</td></tr>"
            for v in violations_all[:50]
        ) or "<tr><td colspan='7'>No policy violations recorded in scope.</td></tr>"
        violation_trunc = (
            f"<p class='trunc-note'>Showing 50 of {len(violations_all)} records — export JSON or CSV for the complete ledger.</p>"
            if len(violations_all) > 50
            else ""
        )

        remediations_all = report.get("remediation_executions_summary", [])
        remediation_rows = "".join(
            f"<tr><td><code>{e(r.get('execution_id', ''))}</code></td>"
            f"<td><code>{e(r.get('violation_id', ''))}</code></td>"
            f"<td><code>{e(r.get('action_type', ''))}</code></td>"
            f"<td>{e(r.get('mode', ''))}</td>"
            f"<td><b>{e(r.get('status', ''))}</b></td>"
            f"<td>{e(r.get('target_ref') or '-')}</td>"
            f"<td>{e(r.get('external_ref') or '-')}</td>"
            f"<td>{e(r.get('created_at') or '-')}</td></tr>"
            for r in remediations_all[:50]
        ) or "<tr><td colspan='8'>No remediation executions recorded in scope.</td></tr>"
        remediation_trunc = (
            f"<p class='trunc-note'>Showing 50 of {len(remediations_all)} records — export JSON or CSV for the complete ledger.</p>"
            if len(remediations_all) > 50
            else ""
        )

        evidence_all = report.get("evidence_records", [])
        evidence_rows = "".join(
            f"<tr><td>{ev['seq']}</td><td><code>{e(ev['event_id'])}</code></td>"
            f"<td>{e(ev['timestamp_ict'])}</td><td>{e(ev['user_id'])}</td>"
            f"<td>{e(ev['action'])}</td><td><code>{e(', '.join(ev.get('statutes') or []) or '-')}</code></td>"
            f"<td>{'YES' if ev.get('legal_hold') else 'no'}</td>"
            f"<td><code>{e(str(ev.get('record_hash', ''))[:16])}...</code></td></tr>"
            for ev in evidence_all[:50]
        ) or "<tr><td colspan='8'>No audit records in scope.</td></tr>"
        evidence_trunc = (
            f"<p class='trunc-note'>Showing 50 of {len(evidence_all)} records — export JSON or CSV for the complete ledger.</p>"
            if len(evidence_all) > 50
            else ""
        )

        hmac_line = (
            f"<div><strong>HMAC-SHA256 Signature:</strong> "
            f"<code class='dark-code'>{e(hmac_sig)}</code></div>"
            if hmac_signed
            else "<div><strong>HMAC-SHA256 Signature:</strong> <span style='color:#94a3b8;'>Not configured (set COMPLIANCE_REPORT_SIGNING_SECRET to enable cryptographic signing)</span></div>"
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Compliance Evidence Report {e(report['report_id'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px auto; max-width: 1120px; line-height: 1.45; }}
  h1, h2 {{ color: #0f172a; margin-top: 24px; }}
  .banner {{ background: #0f172a; color: #f8fafc; padding: 20px 24px; border-radius: 10px; border-left: 6px solid {posture_color}; }}
  .meta {{ font-size: 12px; color: #cbd5e1; margin-top: 8px; line-height: 1.65; }}
  .dark-code {{ background: #1e293b; color: #38bdf8; padding: 1px 5px; border-radius: 3px; font-size: 11px; word-break: break-all; }}
  .attest-bar {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 10px 14px; margin-top: 12px; font-size: 11px; color: #e2e8f0; line-height: 1.7; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 700; font-size: 11px; color: #fff; }}
  .btn-print {{ background: #ffffff; color: #0f172a; border: none; border-radius: 6px; padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer; margin-left: 8px; }}
  .btn-print:hover {{ background: #e2e8f0; }}
  .grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin: 18px 0; }}
  @media (max-width: 900px) {{ .grid {{ grid-template-columns: repeat(3, 1fr); }} }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }}
  .card .lbl {{ font-size: 10px; color: #64748b; text-transform: uppercase; letter-spacing: .04em; }}
  .card .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 11px; }}
  .trunc-note {{ font-size: 11px; color: #64748b; font-style: italic; margin: 6px 0 0 0; }}
  .signoff {{ margin-top: 28px; border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px 20px; background: #f8fafc; page-break-inside: avoid; }}
  .signoff-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 28px; margin-top: 14px; }}
  .sig-line {{ border-bottom: 1px solid #334155; height: 28px; margin-bottom: 4px; }}
  .sig-label {{ font-size: 11px; color: #475569; }}
  @media print {{ body {{ margin: 12px; }} .no-print {{ display: none !important; }} .grid {{ grid-template-columns: repeat(6, 1fr); }} }}
</style>
</head>
<body>
  <div class="banner">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
      <div>
        <div style="font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#94a3b8;">Thai Enterprise AI Gateway • Audit Evidence Dossier</div>
        <h1 style="color:#ffffff;margin:4px 0 0 0;font-size:20px;">Compliance Report {e(report['report_id'])} ({e(report['framework'])})</h1>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="badge" style="background:{hmac_badge_bg};">{e(hmac_badge_label)}</span>
        <span class="badge" style="background:{posture_color};">{e(report['posture_status'])}</span>
        <button type="button" class="btn-print no-print" onclick="window.print()">Print / Save as PDF</button>
      </div>
    </div>
    <div class="meta">
      Generated UTC: {e(report['created_at_utc'])} by {e(report['generated_by'])} |
      Window: {e(str(scope.get('period_start_utc')))} → {e(str(scope.get('period_end_utc')))} |
      Gateway v{e(str(report.get('gateway_version', '')))}
    </div>
    <div class="attest-bar">
      <div><strong>Evidence SHA-256:</strong> <code class="dark-code">{e(str(att.get('evidence_sha256', '')))}</code></div>
      {hmac_line}
      <div>
        <strong>CCA Sec. 26 Hash Chain ({checked_records} records):</strong>
        genesis=<code class="dark-code">{e(genesis_hash)}</code> |
        head=<code class="dark-code">{e(head_hash)}</code>
      </div>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="lbl">Audited Events</div><div class="val">{s['total_events']}</div></div>
    <div class="card"><div class="lbl">Blocked / Denied</div><div class="val">{s['blocked_events']}</div></div>
    <div class="card"><div class="lbl">PII Detections (Redacted)</div><div class="val">{s.get('pii_events_detected', 0)}</div></div>
    <div class="card"><div class="lbl">Active Legal Holds</div><div class="val">{s.get('legal_hold_events', 0)}</div></div>
    <div class="card"><div class="lbl">Policy Violations (Open)</div><div class="val">{s['total_violations']} ({s['open_violations']})</div></div>
    <div class="card"><div class="lbl">SHA-256 Audit Chain</div><div class="val" style="color:{'#059669' if chain.get('valid') else '#DC2626'};">{'VALID' if chain.get('valid') else 'BROKEN'}</div></div>
  </div>

  <h2>1. Control Assessment Matrix</h2>
  <table>
    <thead><tr><th>Control</th><th>Framework</th><th>Clause</th><th>Status</th><th>Hits</th><th>Finding</th></tr></thead>
    <tbody>{control_rows}</tbody>
  </table>

  <h2>2. Policy Violations &amp; Remediation Cases</h2>
  <table>
    <thead><tr><th>Violation ID</th><th>Severity</th><th>Category</th><th>Status</th><th>User</th><th>Statutes</th><th>Ticket Ref</th></tr></thead>
    <tbody>{violation_rows}</tbody>
  </table>
  {violation_trunc}

  <h2>3. Closed-Loop Remediation Executions</h2>
  <table>
    <thead><tr><th>Execution ID</th><th>Violation ID</th><th>Action Type</th><th>Mode</th><th>Status</th><th>Target</th><th>External Ref</th><th>Created (UTC)</th></tr></thead>
    <tbody>{remediation_rows}</tbody>
  </table>
  {remediation_trunc}

  <h2>4. Redacted CCA Sec. 26 Audit Evidence Ledger</h2>
  <p style="font-size:11px;color:#475569;margin:0 0 8px 0;">
    <strong>Privacy Egress Posture:</strong>
    provider_caching_disabled=<code>{e(str((report.get('privacy_egress_posture') or {}).get('disable_provider_prompt_caching', False)))}</code> ·
    stateless_egress=<code>{e(str((report.get('privacy_egress_posture') or {}).get('force_stateless_egress', False)))}</code> ·
    strip_upstream_user_id=<code>{e(str((report.get('privacy_egress_posture') or {}).get('strip_upstream_user_id', True)))}</code>
  </p>
  <table>
    <thead><tr><th>Seq</th><th>Event ID</th><th>Timestamp (ICT)</th><th>User</th><th>Action</th><th>Statutes</th><th>Legal Hold</th><th>Record Hash</th></tr></thead>
    <tbody>{evidence_rows}</tbody>
  </table>
  {evidence_trunc}

  <div class="signoff">
    <h2 style="margin-top:0;font-size:15px;">Auditor &amp; DPO Attestation Sign-Off</h2>
    <p style="font-size:11px;color:#475569;margin:4px 0 0 0;">
      I attest that the controls, violation dispositions, and CCA B.E. 2560 Sec. 26 hash-chained evidence bundle referenced by
      <code>{e(report['report_id'])}</code> (SHA-256: <code>{e(str(att.get('evidence_sha256', ''))[:32])}...</code>)
      have been reviewed for regulatory accuracy and completeness.
    </p>
    <div class="signoff-grid">
      <div>
        <div class="sig-line"></div>
        <div class="sig-label"><strong>Data Protection Officer (DPO)</strong> — Name, Signature &amp; Date</div>
      </div>
      <div>
        <div class="sig-line"></div>
        <div class="sig-label"><strong>Security / Compliance Reviewer</strong> — Name, Signature &amp; Date</div>
      </div>
    </div>
  </div>
</body>
</html>
"""
