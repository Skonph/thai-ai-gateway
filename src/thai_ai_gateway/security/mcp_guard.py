"""
Model Context Protocol (MCP) Tool Policy & Authorization Guard.
Implements least-privilege RBAC/OU enforcement, deny-by-default tool registry,
bidirectional PII/PDPA + Prompt Injection + Thai Legal Compliance inspection,
Human-in-the-Loop (HITL) approval gating, and CCA Sec. 26 SHA-256 audit logging.
"""

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..audit.traffic_logger import TrafficAuditLogger
from ..finops.quota_broker import AuthContext
from ..storage.sqlite_store import SqliteGatewayStore
from .injection_guard import check_injection_and_blacklist
from .pii_engine import scan_and_protect_pii
from .thai_compliance import screen_thai_compliance
from .threat_pack_engine import ThreatPackRegistry


def hash_redacted_arguments(arguments: Any) -> str:
    """Compute canonical SHA-256 digest of redacted MCP tool arguments."""
    canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class _PayloadInspection:
    sanitized_payload: Any
    pii_findings: List[Dict[str, Any]] = field(default_factory=list)
    pii_blocked: bool = False
    pii_block_reasons: List[str] = field(default_factory=list)
    injection_blocked: bool = False
    compliance_blocked: bool = False
    threat_blocked: bool = False
    threat_warnings: List[str] = field(default_factory=list)
    statutes_triggered: List[str] = field(default_factory=list)
    block_reasons: List[str] = field(default_factory=list)


@dataclass
class McpPolicyDecision:
    decision: str  # allow | deny | pending_approval
    allowed: bool
    server_name: str
    tool_name: str
    risk_tier: str
    reason: str
    user_id: str
    ou_id: str
    caller_roles: List[str]
    sanitized_arguments: Any
    args_sha256: str
    approval_id: Optional[str] = None
    statutes_triggered: List[str] = field(default_factory=list)
    pii_findings: List[Dict[str, Any]] = field(default_factory=list)
    audit_event: Dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    remediation: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "decision": self.decision,
            "allowed": self.allowed,
            "server_name": self.server_name,
            "tool_name": self.tool_name,
            "risk_tier": self.risk_tier,
            "reason": self.reason,
            "user_id": self.user_id,
            "ou_id": self.ou_id,
            "caller_roles": self.caller_roles,
            "sanitized_arguments": self.sanitized_arguments,
            "args_sha256": self.args_sha256,
            "approval_id": self.approval_id,
            "statutes_triggered": self.statutes_triggered,
            "pii_findings": self.pii_findings,
            "audit_chain": {
                "event_id": self.audit_event.get("event_id"),
                "record_hash": self.audit_event.get("record_hash"),
                "retention_until": self.audit_event.get("retention_until"),
            },
            "latency_ms": self.latency_ms,
        }
        if self.remediation is not None:
            out["remediation"] = self.remediation
        return out


@dataclass
class McpResponseInspectionResult:
    blocked: bool
    sanitized_output: Any
    reason: str = "ok"
    statutes_triggered: List[str] = field(default_factory=list)
    pii_findings: List[Dict[str, Any]] = field(default_factory=list)
    audit_event: Optional[Dict[str, Any]] = None
    remediation: Optional[Dict[str, Any]] = None


def _inspect_json_payload(
    payload: Any,
    pii_policy: Dict[str, Any],
    custom_pii: List[Dict[str, Any]],
    compliance_policy: Dict[str, Any],
    custom_bl: List[Dict[str, Any]],
    inspect_pii: bool = True,
    inspect_injection: bool = True,
    inspect_thai: bool = True,
    threat_packs: Optional[ThreatPackRegistry] = None,
    threat_packs_policy: Optional[Dict[str, Any]] = None,
    inspect_threats: bool = True,
) -> _PayloadInspection:
    """Recursively scan & sanitize arbitrary JSON-serializable MCP arguments or outputs."""
    findings: List[Dict[str, Any]] = []
    pii_blocked = False
    pii_block_reasons: List[str] = []
    injection_blocked = False
    compliance_blocked = False
    threat_blocked = False
    threat_warnings: List[str] = []
    statutes: List[str] = []
    block_reasons: List[str] = []

    def _add_statute(code: str) -> None:
        if code and code not in statutes:
            statutes.append(code)

    def _scan_str(value: str) -> str:
        nonlocal pii_blocked, injection_blocked, compliance_blocked, threat_blocked
        if not value:
            return value

        if inspect_injection:
            inj = check_injection_and_blacklist(value, compliance_policy, custom_bl)
            if inj.blocked:
                injection_blocked = True
                for mr in inj.matched_rules:
                    _add_statute(mr.get("statute", "SECURITY_GUARDRAIL"))
                    if mr.get("action") == "block":
                        block_reasons.append(f"{mr['category']}:{mr['rule']}")

        if inspect_thai:
            law = screen_thai_compliance(value, compliance_policy)
            if law.blocked:
                compliance_blocked = True
                for st in law.statutes_triggered:
                    _add_statute(st)
                block_reasons.extend(law.details)

        if inspect_threats and threat_packs is not None:
            tp_res = threat_packs.screen(value, threat_packs_policy)
            for w in tp_res.warnings:
                if w not in threat_warnings:
                    threat_warnings.append(w)
            if tp_res.blocked:
                threat_blocked = True
                for st in tp_res.statutes_triggered:
                    _add_statute(st)
                block_reasons.extend(tp_res.block_reasons)

        out_text = value
        if inspect_pii:
            pii_res = scan_and_protect_pii(value, pii_policy, custom_pii)
            out_text = pii_res.transformed_text
            if pii_res.blocked:
                pii_blocked = True
                for r in pii_res.block_reasons:
                    if r not in pii_block_reasons:
                        pii_block_reasons.append(r)
            for f in pii_res.findings:
                findings.append({"category": f.category, "action": f.action, "count": f.count, "samples": f.samples})

        return out_text

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scan_str(node)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {
                (_scan_str(k) if isinstance(k, str) else k): _walk(v)
                for k, v in node.items()
            }
        return node

    sanitized = _walk(payload)
    return _PayloadInspection(
        sanitized_payload=sanitized,
        pii_findings=findings,
        pii_blocked=pii_blocked,
        pii_block_reasons=pii_block_reasons,
        injection_blocked=injection_blocked,
        compliance_blocked=compliance_blocked,
        threat_blocked=threat_blocked,
        threat_warnings=threat_warnings,
        statutes_triggered=statutes,
        block_reasons=block_reasons,
    )


class McpToolGuard:
    """Policy Decision Point (PDP) and Policy Enforcement Point (PEP) for MCP tool calls."""

    def __init__(
        self,
        store: SqliteGatewayStore,
        audit: TrafficAuditLogger,
        threat_packs: Optional[ThreatPackRegistry] = None,
        remediation: Optional[Any] = None,
    ):
        self.store = store
        self.audit = audit
        self.remediation = remediation
        if threat_packs is not None:
            self.threat_packs = threat_packs
        else:
            tp_pol = self.store.get_policy("threat_packs_policy")
            self.threat_packs = ThreatPackRegistry(
                manifest_path=tp_pol.get("manifest_path") or None,
                verify_checksums=bool(tp_pol.get("verify_checksums", True)),
            )

    @staticmethod
    def resolve_caller_roles(
        ctx: AuthContext,
        claimed_roles: Optional[List[str]] = None,
        mcp_policy: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """
        Derive authoritative caller roles from the authenticated Virtual Key user record.
        Ignores untrusted client-claimed role headers unless trust_caller_role_headers is explicitly enabled.
        """
        roles: List[str] = [str(ctx.user.get("role", "standard")).strip() or "standard"]
        if claimed_roles and (mcp_policy or {}).get("trust_caller_role_headers", False):
            for r in claimed_roles:
                clean = str(r).strip()
                if clean and clean not in roles:
                    roles.append(clean)
        return roles

    def _audit_decision(
        self,
        decision: str,
        ctx: AuthContext,
        server_name: str,
        tool_name: str,
        risk_tier: str,
        caller_roles: List[str],
        args_sha256: str,
        reason: str,
        statutes: List[str],
        pii_findings: List[Dict[str, Any]],
        approval_id: Optional[str],
        source_ip: str,
        endpoint: str,
        latency_ms: float,
        retention_days: int,
    ) -> Dict[str, Any]:
        return self.audit.log_mcp_event(
            decision=decision,
            user_id=ctx.user["user_id"],
            ou_id=ctx.ou["ou_id"],
            key_prefix=ctx.key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            server_name=server_name,
            tool_name=tool_name,
            risk_tier=risk_tier,
            caller_roles=caller_roles,
            args_sha256=args_sha256,
            reason=reason,
            statutes=statutes,
            pii_summary=pii_findings,
            approval_id=approval_id,
            latency_ms=latency_ms,
            retention_days=retention_days,
        )

    def authorize_tool_call(
        self,
        ctx: AuthContext,
        server_name: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        claimed_roles: Optional[List[str]] = None,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/mcp/authorize",
    ) -> McpPolicyDecision:
        t0 = time.perf_counter()
        raw_args = arguments if arguments is not None else {}

        mcp_policy = self.store.get_policy("mcp_policy")
        pii_policy = self.store.get_policy("pii_policy")
        compliance_policy = self.store.get_policy("compliance_policy")
        threat_packs_policy = self.store.get_policy("threat_packs_policy")
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)

        caller_roles = self.resolve_caller_roles(ctx, claimed_roles=claimed_roles, mcp_policy=mcp_policy)

        # Always inspect arguments first so even denied calls only record redacted hashes in audit logs
        insp = _inspect_json_payload(
            payload=raw_args,
            pii_policy=pii_policy,
            custom_pii=custom_pii,
            compliance_policy=compliance_policy,
            custom_bl=custom_bl,
            inspect_pii=bool(mcp_policy.get("inspect_arguments_pii", True)),
            inspect_injection=bool(mcp_policy.get("inspect_arguments_injection", True)),
            inspect_thai=bool(mcp_policy.get("inspect_arguments_thai_compliance", True)),
            threat_packs=self.threat_packs,
            threat_packs_policy=threat_packs_policy,
            inspect_threats=bool(threat_packs_policy.get("enforce_mcp", True)),
        )
        args_sha256 = hash_redacted_arguments(insp.sanitized_payload)

        def _finish(
            decision: str,
            allowed: bool,
            risk_tier: str,
            reason: str,
            statutes: List[str],
            resolved_approval_id: Optional[str] = None,
        ) -> McpPolicyDecision:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            evt = self._audit_decision(
                decision=decision,
                ctx=ctx,
                server_name=server_name,
                tool_name=tool_name,
                risk_tier=risk_tier,
                caller_roles=caller_roles,
                args_sha256=args_sha256,
                reason=reason,
                statutes=statutes,
                pii_findings=insp.pii_findings,
                approval_id=resolved_approval_id,
                source_ip=source_ip,
                endpoint=endpoint,
                latency_ms=latency_ms,
                retention_days=retention_days,
            )
            rem_info: Optional[Dict[str, Any]] = None
            if decision == "deny" and self.remediation is not None:
                rem_info = self.remediation.handle_violation(
                    event=evt,
                    action="MCP_DENY",
                    statutes=statutes,
                    reason=reason,
                    user_id=ctx.user["user_id"],
                    ou_id=ctx.ou["ou_id"],
                    key_id=ctx.key_id,
                    key_prefix=ctx.key_prefix,
                    endpoint=endpoint,
                    pii_summary=insp.pii_findings,
                    metadata={"server_name": server_name, "tool_name": tool_name, "risk_tier": risk_tier},
                )
            return McpPolicyDecision(
                decision=decision,
                allowed=allowed,
                server_name=server_name,
                tool_name=tool_name,
                risk_tier=risk_tier,
                reason=reason,
                user_id=ctx.user["user_id"],
                ou_id=ctx.ou["ou_id"],
                caller_roles=caller_roles,
                sanitized_arguments=insp.sanitized_payload,
                args_sha256=args_sha256,
                approval_id=resolved_approval_id,
                statutes_triggered=statutes,
                pii_findings=insp.pii_findings,
                audit_event=evt,
                latency_ms=latency_ms,
                remediation=rem_info,
            )

        if not mcp_policy.get("enabled", True):
            return _finish(
                decision="deny",
                allowed=False,
                risk_tier="disabled",
                reason="MCP Tool Guard is disabled by policy",
                statutes=["MCP_POLICY_DISABLED"],
            )

        # 1. Registry lookup + Deny-by-Default enforcement
        servers = mcp_policy.get("servers", {})
        server_cfg = servers.get(server_name)
        tool_cfg = (server_cfg or {}).get("tools", {}).get(tool_name)
        if not tool_cfg:
            if mcp_policy.get("deny_by_default", True):
                return _finish(
                    decision="deny",
                    allowed=False,
                    risk_tier="unregistered",
                    reason=f"Tool '{server_name}.{tool_name}' is not in the authorized MCP registry (deny-by-default)",
                    statutes=["MCP_DENY_BY_DEFAULT", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                )
            tool_cfg = {"risk_tier": "read_only", "allowed_roles": ["*"], "allowed_ous": ["*"]}

        risk_tier = str(tool_cfg.get("risk_tier", "read_only"))

        # 2. Least-Privilege OU + Role RBAC check
        allowed_ous = tool_cfg.get("allowed_ous", ["*"])
        allowed_roles = tool_cfg.get("allowed_roles", [])
        ou_ok = "*" in allowed_ous or ctx.ou["ou_id"] in allowed_ous
        role_ok = "*" in allowed_roles or any(r in allowed_roles for r in caller_roles)
        if not ou_ok or not role_ok:
            return _finish(
                decision="deny",
                allowed=False,
                risk_tier=risk_tier,
                reason=(
                    f"RBAC denied for user '{ctx.user['user_id']}' (ou='{ctx.ou['ou_id']}', roles={caller_roles}) "
                    f"on '{server_name}.{tool_name}' (allowed_ous={allowed_ous}, allowed_roles={allowed_roles})"
                ),
                statutes=["MCP_RBAC_DENIED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
            )

        # 3. Argument Injection, Thai Law & Frontier Threat Pack check
        if insp.injection_blocked or insp.compliance_blocked or insp.threat_blocked:
            statutes = list(insp.statutes_triggered)
            if "OWASP_LLM01_PROMPT_INJECTION" not in statutes and insp.injection_blocked:
                statutes.append("OWASP_LLM01_PROMPT_INJECTION")
            return _finish(
                decision="deny",
                allowed=False,
                risk_tier=risk_tier,
                reason=f"MCP arguments blocked by guardrail: {'; '.join(sorted(set(insp.block_reasons)))}",
                statutes=statutes,
            )

        # 4. Argument PII/PDPA exfiltration guard
        external_pii_violation = (
            risk_tier == "privileged_external"
            and bool(mcp_policy.get("block_pii_on_external", True))
            and not bool(tool_cfg.get("allow_pii_in_args", False))
            and len(insp.pii_findings) > 0
        )
        if insp.pii_blocked or external_pii_violation:
            reasons = list(insp.pii_block_reasons)
            if external_pii_violation:
                cats = sorted({f["category"] for f in insp.pii_findings})
                reasons.append(f"PII_EXFILTRATION_EXTERNAL_MCP:{','.join(cats)}")
            return _finish(
                decision="deny",
                allowed=False,
                risk_tier=risk_tier,
                reason=f"MCP arguments blocked by PDPA/PII exfiltration guard: {', '.join(sorted(set(reasons)))}",
                statutes=["THAI_PDPA_MCP_EXFILTRATION", "OWASP_LLM02_SENSITIVE_INFO"],
            )

        # 5. Human-in-the-Loop (HITL) Approval Gate for privileged_external / destructive tools
        hitl_tiers = set(mcp_policy.get("hitl_required_tiers", ["privileged_external"]))
        requires_hitl = bool(tool_cfg.get("require_hitl", False) or tool_cfg.get("destructive", False) or risk_tier in hitl_tiers)
        if requires_hitl:
            if approval_id:
                rec = self.store.get_mcp_approval(approval_id)
                if not rec:
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"Unknown MCP HITL approval_id '{approval_id}'",
                        statutes=["MCP_HITL_INVALID_APPROVAL", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                if rec["server_name"] != server_name or rec["tool_name"] != tool_name:
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"HITL approval '{approval_id}' belongs to '{rec['server_name']}.{rec['tool_name']}', not '{server_name}.{tool_name}'",
                        statutes=["MCP_HITL_SCOPE_MISMATCH", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                if rec["user_id"] != ctx.user["user_id"] or rec["ou_id"] != ctx.ou["ou_id"]:
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"HITL approval '{approval_id}' does not match caller '{ctx.user['user_id']}' ({ctx.ou['ou_id']})",
                        statutes=["MCP_HITL_CALLER_MISMATCH", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                if rec["args_sha256"] != args_sha256:
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"MCP arguments hash mismatch for HITL approval '{approval_id}' (tampered arguments rejected)",
                        statutes=["MCP_HITL_ARGS_TAMPERED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                try:
                    exp_dt = datetime.fromisoformat(rec["expires_at"])
                    if datetime.now(timezone.utc) > exp_dt:
                        return _finish(
                            decision="deny",
                            allowed=False,
                            risk_tier=risk_tier,
                            reason=f"HITL approval '{approval_id}' expired at {rec['expires_at']}",
                            statutes=["MCP_HITL_EXPIRED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                            resolved_approval_id=approval_id,
                        )
                except ValueError:
                    pass
                if rec["status"] == "pending_approval":
                    return _finish(
                        decision="pending_approval",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"HITL approval '{approval_id}' is still pending administrator review",
                        statutes=["MCP_HITL_PENDING", "OWASP_LLM06_EXCESSIVE_AGENCY", "EU_AI_ACT_ART14"],
                        resolved_approval_id=approval_id,
                    )
                if rec["status"] == "consumed":
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"HITL approval '{approval_id}' was already consumed at {rec.get('consumed_at') or 'earlier execution'} (single-use policy)",
                        statutes=["MCP_HITL_ALREADY_CONSUMED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                if rec["status"] != "approved":
                    return _finish(
                        decision="deny",
                        allowed=False,
                        risk_tier=risk_tier,
                        reason=f"HITL approval '{approval_id}' was {rec['status']} ({rec.get('decision_note') or 'no note'})",
                        statutes=["MCP_HITL_REJECTED", "OWASP_LLM06_EXCESSIVE_AGENCY"],
                        resolved_approval_id=approval_id,
                    )
                return _finish(
                    decision="allow",
                    allowed=True,
                    risk_tier=risk_tier,
                    reason=f"Authorized with verified HITL approval '{approval_id}' (approved by {rec.get('decided_by')})",
                    statutes=["MCP_HITL_VERIFIED", "EU_AI_ACT_ART14"],
                    resolved_approval_id=approval_id,
                )

            ttl = int(mcp_policy.get("hitl_ttl_seconds", 3600))
            pending = self.store.create_mcp_approval(
                server_name=server_name,
                tool_name=tool_name,
                risk_tier=risk_tier,
                user_id=ctx.user["user_id"],
                ou_id=ctx.ou["ou_id"],
                caller_roles=caller_roles,
                args_redacted=insp.sanitized_payload,
                args_sha256=args_sha256,
                reason=f"Human-in-the-loop approval required for {risk_tier} tool '{server_name}.{tool_name}'",
                ttl_seconds=ttl,
            )
            return _finish(
                decision="pending_approval",
                allowed=False,
                risk_tier=risk_tier,
                reason=f"HITL approval required before executing '{server_name}.{tool_name}' (approval_id={pending['approval_id']})",
                statutes=["MCP_HITL_REQUIRED", "OWASP_LLM06_EXCESSIVE_AGENCY", "EU_AI_ACT_ART14"],
                resolved_approval_id=pending["approval_id"],
            )

        # 6. Authorized execution
        return _finish(
            decision="allow",
            allowed=True,
            risk_tier=risk_tier,
            reason=f"Authorized '{server_name}.{tool_name}' ({risk_tier}) for role(s) {caller_roles}",
            statutes=["MCP_POLICY_ALLOWED"],
        )

    def inspect_tool_response(
        self,
        server_name: str,
        tool_name: str,
        output: Any,
        ctx: AuthContext,
        risk_tier: str = "read_only",
        caller_roles: Optional[List[str]] = None,
        args_sha256: str = "",
        approval_id: Optional[str] = None,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/mcp/tools/call",
    ) -> McpResponseInspectionResult:
        """Inspect MCP tool output for indirect prompt injection, Thai compliance violations, and PII."""
        mcp_policy = self.store.get_policy("mcp_policy")
        pii_policy = self.store.get_policy("pii_policy")
        compliance_policy = self.store.get_policy("compliance_policy")
        threat_packs_policy = self.store.get_policy("threat_packs_policy")
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)
        eff_roles = caller_roles or self.resolve_caller_roles(ctx, mcp_policy=mcp_policy)

        insp = _inspect_json_payload(
            payload=output,
            pii_policy=pii_policy,
            custom_pii=custom_pii,
            compliance_policy=compliance_policy,
            custom_bl=custom_bl,
            inspect_pii=bool(mcp_policy.get("inspect_response_pii", True)),
            inspect_injection=bool(mcp_policy.get("inspect_response_injection", True)),
            inspect_thai=bool(mcp_policy.get("inspect_response_thai_compliance", True)),
            threat_packs=self.threat_packs,
            threat_packs_policy=threat_packs_policy,
            inspect_threats=bool(threat_packs_policy.get("enforce_mcp", True)),
        )

        if insp.injection_blocked or insp.compliance_blocked or insp.threat_blocked or insp.pii_blocked:
            statutes = list(insp.statutes_triggered)
            if insp.injection_blocked and "MCP_INDIRECT_INJECTION_BLOCKED" not in statutes:
                statutes.append("MCP_INDIRECT_INJECTION_BLOCKED")
            if insp.pii_blocked and "THAI_PDPA_OUTPUT_BLOCKED" not in statutes:
                statutes.append("THAI_PDPA_OUTPUT_BLOCKED")
            reasons = sorted(set(insp.block_reasons + insp.pii_block_reasons))
            reason = f"MCP tool output blocked pre-LLM return: {'; '.join(reasons)}"
            evt = self._audit_decision(
                decision="response_blocked",
                ctx=ctx,
                server_name=server_name,
                tool_name=tool_name,
                risk_tier=risk_tier,
                caller_roles=eff_roles,
                args_sha256=args_sha256,
                reason=reason,
                statutes=statutes,
                pii_findings=insp.pii_findings,
                approval_id=approval_id,
                source_ip=source_ip,
                endpoint=endpoint,
                latency_ms=0.0,
                retention_days=retention_days,
            )
            rem_info: Optional[Dict[str, Any]] = None
            if self.remediation is not None:
                rem_info = self.remediation.handle_violation(
                    event=evt,
                    action="MCP_RESPONSE_BLOCKED",
                    statutes=statutes,
                    reason=reason,
                    user_id=ctx.user["user_id"],
                    ou_id=ctx.ou["ou_id"],
                    key_id=ctx.key_id,
                    key_prefix=ctx.key_prefix,
                    endpoint=endpoint,
                    pii_summary=insp.pii_findings,
                    metadata={"server_name": server_name, "tool_name": tool_name, "risk_tier": risk_tier},
                )
            return McpResponseInspectionResult(
                blocked=True,
                sanitized_output={
                    "blocked": True,
                    "reason": reason,
                    "statutes_triggered": statutes,
                },
                reason=reason,
                statutes_triggered=statutes,
                pii_findings=insp.pii_findings,
                audit_event=evt,
                remediation=rem_info,
            )

        return McpResponseInspectionResult(
            blocked=False,
            sanitized_output=insp.sanitized_payload,
            reason="ok",
            statutes_triggered=[],
            pii_findings=insp.pii_findings,
        )

    def decide_approval(
        self,
        approval_id: str,
        approve: bool,
        decided_by: str = "security-admin",
        decision_note: str = "",
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/admin/mcp/approvals",
    ) -> Optional[Dict[str, Any]]:
        """Approve or reject a pending HITL tool execution request and log to SHA-256 chain."""
        status = "approved" if approve else "rejected"
        updated = self.store.decide_mcp_approval(
            approval_id=approval_id,
            status=status,
            decided_by=decided_by,
            decision_note=decision_note,
        )
        if not updated:
            return None

        compliance_policy = self.store.get_policy("compliance_policy")
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))
        evt = self.audit.log_mcp_event(
            decision=status,
            user_id=updated["user_id"],
            ou_id=updated["ou_id"],
            key_prefix="admin-hitl",
            source_ip=source_ip,
            endpoint=f"{endpoint}/{approval_id}",
            server_name=updated["server_name"],
            tool_name=updated["tool_name"],
            risk_tier=updated["risk_tier"],
            caller_roles=updated["caller_roles"],
            args_sha256=updated["args_sha256"],
            reason=f"HITL request {status} by '{decided_by}': {decision_note or 'policy review'}",
            statutes=[f"MCP_HITL_{status.upper()}", "EU_AI_ACT_ART14"],
            pii_summary=[],
            approval_id=approval_id,
            retention_days=retention_days,
        )
        return {**updated, "audit_event": evt}

    def consume_approval(
        self,
        approval_id: str,
        ctx: AuthContext,
        decision: McpPolicyDecision,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/mcp/tools/call",
    ) -> Optional[Dict[str, Any]]:
        """Atomically consume a single-use HITL approval before tool execution and log to SHA-256 chain."""
        consumed = self.store.consume_mcp_approval(approval_id)
        if not consumed:
            return None

        compliance_policy = self.store.get_policy("compliance_policy")
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))
        evt = self.audit.log_mcp_event(
            decision="consumed",
            user_id=ctx.user["user_id"],
            ou_id=ctx.ou["ou_id"],
            key_prefix=ctx.key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            server_name=decision.server_name,
            tool_name=decision.tool_name,
            risk_tier=decision.risk_tier,
            caller_roles=decision.caller_roles,
            args_sha256=decision.args_sha256,
            reason=f"Single-use HITL approval '{approval_id}' consumed upon tool execution",
            statutes=["MCP_HITL_CONSUMED", "EU_AI_ACT_ART14"],
            pii_summary=[],
            approval_id=approval_id,
            retention_days=retention_days,
        )
        return {**consumed, "audit_event": evt}

    @staticmethod
    def execute_demo_tool(
        server_name: str,
        tool_name: str,
        sanitized_arguments: Dict[str, Any],
        simulated_output: Any = None,
    ) -> Any:
        """Deterministic built-in simulated MCP target server for local/offline demo & evaluation."""
        if simulated_output is not None:
            return simulated_output
        if server_name == "enterprise-knowledge-mcp" and tool_name == "search_policies":
            query = str(sanitized_arguments.get("query", "")).strip()
            return {
                "status": "ok",
                "matches": [
                    {
                        "doc_id": "POL-TH-PDPA-2026",
                        "title": "Thailand Enterprise AI & PDPA Data Handling Standard",
                        "excerpt": f"Policy guidance matching '{query or 'general'}': mask Thai CID and pin PII in AWS ap-southeast-7.",
                    }
                ],
            }
        if server_name == "enterprise-knowledge-mcp" and tool_name == "get_employee_directory":
            return {
                "status": "ok",
                "directory": [
                    {"employee": "Somchai K.", "department": "Platform Engineering", "email": "somchai.k@corp.th"}
                ],
            }
        if server_name == "itsm-jira-mcp" and tool_name == "create_ticket":
            return {
                "status": "created",
                "ticket_id": "SEC-4092",
                "summary": sanitized_arguments.get("summary", "Enterprise AI request"),
            }
        if server_name == "erp-finance-mcp" and tool_name == "execute_wire_transfer":
            return {
                "status": "executed",
                "reference": "WIRE-TH-88412",
                "amount_thb": sanitized_arguments.get("amount_thb", 0),
                "beneficiary": sanitized_arguments.get("beneficiary", "approved-vendor"),
            }
        return {
            "status": "executed",
            "server": server_name,
            "tool": tool_name,
            "arguments_echo": sanitized_arguments,
        }
