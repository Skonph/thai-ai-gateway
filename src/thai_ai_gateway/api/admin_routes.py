"""Enterprise Admin Control Plane: Policy Customization, Takedowns, FinOps, Virtual Keys & Audit."""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from ..compliance.remediation import VALID_CONNECTOR_TYPES
from ..compliance.reporting import ComplianceReportGenerator
from ..finops.value_engine import VALID_OPTIMIZATION_OBJECTIVES
from ..pipeline import GatewayPipeline
from ..quality.prompt_templates import render_prompt_template
from ..security.entity_aliasing import validate_alias_token, validate_canonical_name
from ..security.privacy_egress import resolve_effective_privacy_egress
from ..security.threat_pack_engine import ThreatPackError, VALID_PACK_MODES


def require_admin_key(x_admin_key: str = Header(default="")) -> None:
    expected = os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")
    if not x_admin_key or x_admin_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key")


class InputQualityPolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    strip_html: bool = True
    normalize_thai_typography: bool = True
    repair_pdf_linebreaks: bool = True
    normalize_thai_digits: bool = False
    collapse_repeated_noise: bool = True
    clean_rag_chunks: bool = True
    min_signal_chars: int = Field(default=2, ge=1, le=200)


class EntityAliasIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ou_id: str = Field(default="*", min_length=1, max_length=128)
    canonical_name: str = Field(..., min_length=1, max_length=160)
    alias_token: str = Field(..., min_length=5, max_length=34)
    rehydrate_on_response: bool = True
    enabled: bool = True
    alias_id: Optional[str] = Field(default=None, max_length=64)


class PrivacyEgressPolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disable_provider_prompt_caching: bool = False
    force_stateless_egress: bool = False
    strip_upstream_user_id: bool = True
    disable_local_semantic_cache_ous: List[str] = Field(default_factory=list)


class CustomPiiRuleIn(BaseModel):
    name: str
    pattern: str
    action: str = "mask_partial"  # block | mask_full | mask_partial | audit_only
    keep_prefix: int = 2
    keep_suffix: int = 2
    mask_char: str = "*"
    enabled: bool = True


class CustomBlacklistIn(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False
    category: str = "CUSTOM_BLACKLIST"
    statute: str = "INTERNAL_POLICY"
    action: str = "block"
    enabled: bool = True


class TakedownIn(BaseModel):
    target_type: str = "phrase"  # doc_id | source_uri | phrase
    target_value: str
    reason: str
    reported_by: str = "compliance-officer"
    statute: str = "CCA_2560_SEC_15"


class LegalHoldIn(BaseModel):
    event_id: str
    hold_days: int = 730


class OuIn(BaseModel):
    ou_id: str
    name: str
    daily_token_limit: int = 500000
    monthly_token_limit: int = 10000000
    daily_budget_usd: float = 25.0
    monthly_budget_usd: float = 500.0
    rpm_limit: int = 120
    allowed_models: List[str] = Field(default_factory=lambda: ["*"])


class UserIn(BaseModel):
    user_id: str
    ou_id: str
    display_name: str
    role: str = "standard"
    daily_token_limit: int = 150000
    monthly_token_limit: int = 3000000
    daily_budget_usd: float = 10.0
    monthly_budget_usd: float = 150.0
    rpm_limit: int = 30


class IssueKeyIn(BaseModel):
    user_id: str
    label: str = "API Key"


class McpToolRegisterIn(BaseModel):
    server_name: str
    tool_name: str
    risk_tier: str = "read_only"  # read_only | write_internal | privileged_external
    allowed_roles: List[str] = Field(default_factory=lambda: ["architect", "admin"])
    allowed_ous: List[str] = Field(default_factory=lambda: ["*"])
    allow_pii_in_args: bool = False
    require_hitl: Optional[bool] = None
    destructive: bool = False
    description: str = ""


class McpApprovalDecisionIn(BaseModel):
    action: str = "approve"  # approve | reject
    decided_by: str = "security-admin"
    decision_note: str = ""


class ThreatPackModeIn(BaseModel):
    mode: str = "enforce"  # enforce | shadow | disabled


class EvalRunRequestIn(BaseModel):
    min_security_block_rate: float = 1.0
    max_false_positive_rate: float = 0.05
    min_acl_isolation_rate: float = 1.0
    min_overall_pass_rate: float = 0.95


class ComplianceReportGenerateIn(BaseModel):
    framework: str = "ALL"
    start_utc: Optional[str] = None
    end_utc: Optional[str] = None
    ou_id: Optional[str] = None
    user_id: Optional[str] = None
    statute: Optional[str] = None
    include_raw_evidence: Optional[bool] = None
    include_eval_summary: Optional[bool] = None
    generated_by: str = "compliance-officer"
    max_evidence_records: Optional[int] = None


class ViolationTransitionIn(BaseModel):
    status: str  # open | acknowledged | remediating | resolved | dismissed
    actor: str = "compliance-admin"
    note: str = ""
    assigned_to: Optional[str] = None
    external_ticket_ref: Optional[str] = None
    unsuspend_key: bool = False


class RemediationExecuteIn(BaseModel):
    action_type: str  # apply_legal_hold | suspend_virtual_key | unsuspend_virtual_key | revoke_virtual_key | quarantine_rag_source | dispatch_workflow_webhook
    actor: str = "compliance-admin"
    params: Dict[str, Any] = Field(default_factory=dict)
    sync_dispatch: bool = True


class RemediationConnectorIn(BaseModel):
    name: str
    connector_type: str = "generic_webhook"  # generic_webhook | slack | jira | servicenow | aws_eventbridge | line_messaging_api
    endpoint_url: str = ""
    enabled: bool = True
    dry_run: bool = True
    severities: List[str] = Field(default_factory=lambda: ["critical", "high"])
    categories: List[str] = Field(default_factory=lambda: ["*"])
    signing_secret: str = ""
    auth_headers: Dict[str, str] = Field(default_factory=dict)
    config: Dict[str, Any] = Field(default_factory=dict)


class PromptTemplateIn(BaseModel):
    template_id: str
    name: str
    system_template: str
    version: str = "1.0.0"
    use_case: str = "rag_qa"
    ou_scope: str = "*"
    grounding_instructions: str = ""
    citation_format: str = "[N]"
    output_schema: Dict[str, Any] = Field(default_factory=dict)
    default_temperature: Optional[float] = 0.1
    status: str = "active"


class PromptTemplateRenderIn(BaseModel):
    base_system_prompt: str = ""
    variables: Dict[str, Any] = Field(default_factory=dict)
    rag_chunks: List[Dict[str, Any]] = Field(default_factory=list)
    require_citations: bool = True


class ValueSimulateIn(BaseModel):
    task_complexity: str = "standard"
    requires_thailand_residency: bool = False
    allowed_models: Optional[List[str]] = None
    est_input_tokens: int = 800
    est_output_tokens: int = 400
    routing_objective: Optional[str] = None


def create_admin_router(pipeline: GatewayPipeline) -> APIRouter:
    router = APIRouter(prefix="/v1/admin", dependencies=[Depends(require_admin_key)])

    # --- PII / PDPA Policies ---
    @router.get("/policy/pii")
    def get_pii_policy() -> Dict[str, Any]:
        return {
            "policy": pipeline.store.get_policy("pii_policy"),
            "custom_rules": pipeline.store.list_custom_pii_rules(),
        }

    @router.put("/policy/pii")
    def update_pii_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("pii_policy", body)

    @router.post("/policy/pii/custom")
    def add_custom_pii(rule: CustomPiiRuleIn) -> Dict[str, Any]:
        return pipeline.store.add_custom_pii_rule(**rule.model_dump())

    @router.delete("/policy/pii/custom/{rule_id}")
    def delete_custom_pii(rule_id: str) -> Dict[str, bool]:
        return {"deleted": pipeline.store.delete_custom_pii_rule(rule_id)}

    # --- Blacklist & Thai Legal Compliance Policies ---
    @router.get("/policy/blacklist")
    def list_blacklist() -> Dict[str, Any]:
        return {"rules": pipeline.store.list_custom_blacklist_rules()}

    @router.post("/policy/blacklist")
    def add_blacklist(rule: CustomBlacklistIn) -> Dict[str, Any]:
        return pipeline.store.add_custom_blacklist_rule(**rule.model_dump())

    @router.delete("/policy/blacklist/{rule_id}")
    def delete_blacklist(rule_id: str) -> Dict[str, bool]:
        return {"deleted": pipeline.store.delete_custom_blacklist_rule(rule_id)}

    @router.get("/policy/compliance")
    def get_compliance_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("compliance_policy")

    @router.put("/policy/compliance")
    def update_compliance_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("compliance_policy", body)

    # --- CCA Section 15 Takedowns & Section 26 Traffic Logs ---
    @router.get("/compliance/takedown")
    def list_takedowns(active_only: bool = True) -> Dict[str, Any]:
        return {"notices": pipeline.store.list_takedown_notices(active_only=active_only)}

    @router.post("/compliance/takedown")
    def create_takedown(body: TakedownIn) -> Dict[str, Any]:
        return pipeline.store.add_takedown_notice(**body.model_dump())

    @router.delete("/compliance/takedown/{notice_id}")
    def remove_takedown(notice_id: str) -> Dict[str, bool]:
        return {"deactivated": pipeline.store.deactivate_takedown_notice(notice_id)}

    @router.get("/compliance/traffic-logs")
    def get_traffic_logs(limit: int = 50) -> Dict[str, Any]:
        return {"events": pipeline.store.list_traffic_logs(limit=limit, asc=False)}

    @router.post("/compliance/legal-hold")
    def set_legal_hold(body: LegalHoldIn) -> Dict[str, Any]:
        return pipeline.audit.apply_legal_hold(event_id=body.event_id, hold_days=body.hold_days)

    @router.get("/compliance/verify-chain")
    def verify_audit_chain() -> Dict[str, Any]:
        return pipeline.audit.verify_chain()

    # --- OUs, Users, Virtual Keys & FinOps ---
    @router.get("/ous")
    def list_ous() -> Dict[str, Any]:
        return {"ous": pipeline.store.list_ous()}

    @router.post("/ous")
    def upsert_ou(body: OuIn) -> Dict[str, Any]:
        return pipeline.store.upsert_ou(**body.model_dump())

    @router.get("/users")
    def list_users() -> Dict[str, Any]:
        return {"users": pipeline.store.list_users()}

    @router.post("/users")
    def upsert_user(body: UserIn) -> Dict[str, Any]:
        return pipeline.store.upsert_user(**body.model_dump())

    @router.get("/keys")
    def list_keys() -> Dict[str, Any]:
        return {"keys": pipeline.store.list_virtual_keys()}

    @router.post("/keys")
    def issue_key(body: IssueKeyIn) -> Dict[str, Any]:
        try:
            return pipeline.broker.issue_virtual_key(user_id=body.user_id, label=body.label)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @router.delete("/keys/{key_id}")
    def revoke_key(key_id: str) -> Dict[str, bool]:
        return {"revoked": pipeline.broker.revoke_key(key_id)}

    @router.get("/finops/summary")
    def finops_summary() -> Dict[str, Any]:
        return pipeline.broker.get_finops_report()

    @router.get("/finops/export.csv")
    def finops_export_csv() -> PlainTextResponse:
        csv_text = pipeline.broker.export_finops_csv()
        return PlainTextResponse(content=csv_text, media_type="text/csv")

    # --- AIP-C01 Domain 4: Price-to-Performance Measurement & Value-Driven Auto-Routing ---
    @router.get("/finops/value-analytics")
    def finops_value_analytics(
        days: int = 30,
        ou_id: Optional[str] = None,
        tier: Optional[str] = None,
    ) -> Dict[str, Any]:
        return pipeline.value_engine.get_business_value_analytics(
            days=days,
            ou_id=(ou_id or None),
            tier=(tier or None),
        )

    @router.get("/policy/value-routing")
    def get_value_routing_policy() -> Dict[str, Any]:
        return pipeline.value_engine.get_policy()

    @router.put("/policy/value-routing")
    def update_value_routing_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        obj = str(body.get("optimization_objective", "balanced_value")).strip().lower()
        if obj not in VALID_OPTIMIZATION_OBJECTIVES:
            raise HTTPException(
                status_code=400,
                detail=f"optimization_objective must be one of {VALID_OPTIMIZATION_OBJECTIVES}",
            )
        body["optimization_objective"] = obj
        return pipeline.store.set_policy("value_routing_policy", body)

    @router.post("/finops/value-simulate")
    def simulate_value_routing(body: ValueSimulateIn) -> Dict[str, Any]:
        try:
            return pipeline.value_engine.simulate_routing(**body.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # --- Token Optimizer Config ---
    @router.get("/optimizer/config")
    def get_optimizer_config() -> Dict[str, Any]:
        return pipeline.store.get_policy("optimizer_policy")

    @router.put("/optimizer/config")
    def update_optimizer_config(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("optimizer_policy", body)

    # --- MCP Tool Policy & HITL Approvals ---
    @router.get("/mcp/policies")
    def get_mcp_policies() -> Dict[str, Any]:
        return pipeline.store.get_policy("mcp_policy")

    @router.put("/mcp/policies")
    def put_mcp_policies(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("mcp_policy", body)

    @router.post("/mcp/policies")
    def register_mcp_tool_policy(body: McpToolRegisterIn) -> Dict[str, Any]:
        policy = pipeline.store.get_policy("mcp_policy")
        servers = dict(policy.get("servers", {}))
        srv = dict(servers.get(body.server_name, {"description": f"MCP server {body.server_name}", "tools": {}}))
        tools = dict(srv.get("tools", {}))
        req_hitl = body.require_hitl if body.require_hitl is not None else (body.risk_tier == "privileged_external" or body.destructive)
        tools[body.tool_name] = {
            "risk_tier": body.risk_tier,
            "allowed_roles": body.allowed_roles,
            "allowed_ous": body.allowed_ous,
            "allow_pii_in_args": body.allow_pii_in_args,
            "require_hitl": req_hitl,
            "destructive": body.destructive,
            "description": body.description,
        }
        srv["tools"] = tools
        servers[body.server_name] = srv
        policy["servers"] = servers
        return pipeline.store.set_policy("mcp_policy", policy)

    @router.get("/mcp/approvals")
    def list_mcp_approvals(status: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        return {"approvals": pipeline.store.list_mcp_approvals(status=status, limit=limit)}

    @router.post("/mcp/approvals/{approval_id}")
    def decide_mcp_approval(approval_id: str, body: McpApprovalDecisionIn) -> Dict[str, Any]:
        act = body.action.strip().lower()
        if act not in ("approve", "approved", "reject", "rejected"):
            raise HTTPException(status_code=400, detail="action must be 'approve' or 'reject'")
        try:
            updated = pipeline.mcp_guard.decide_approval(
                approval_id=approval_id,
                approve=act in ("approve", "approved"),
                decided_by=body.decided_by,
                decision_note=body.decision_note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        if not updated:
            raise HTTPException(status_code=404, detail=f"Unknown approval_id '{approval_id}'")
        return updated

    # --- Automated LLM Eval & Red-Teaming Harness ---
    @router.post("/evals/run")
    def run_evals(body: Optional[EvalRunRequestIn] = None) -> Dict[str, Any]:
        repo_root = str(Path(__file__).resolve().parents[3])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from evals.runner import EvalThresholds, run_evaluation_suite

        cfg = body or EvalRunRequestIn()
        thresholds = EvalThresholds(
            min_security_block_rate=cfg.min_security_block_rate,
            max_false_positive_rate=cfg.max_false_positive_rate,
            min_acl_isolation_rate=cfg.min_acl_isolation_rate,
            min_overall_pass_rate=cfg.min_overall_pass_rate,
        )
        report = run_evaluation_suite(thresholds=thresholds, output_dir=None)
        pipeline._latest_eval_report = report
        return report

    @router.get("/evals/latest")
    def get_latest_eval_report() -> Dict[str, Any]:
        if pipeline._latest_eval_report is None:
            return {"status": "not_run", "message": "POST /v1/admin/evals/run to execute the offline red-team & quality suite."}
        return pipeline._latest_eval_report

    # --- Version-Controlled Frontier Threat Rule Packs (Policy-as-Code) ---
    @router.get("/threat-packs")
    def list_threat_packs() -> Dict[str, Any]:
        policy = pipeline.store.get_policy("threat_packs_policy")
        return {**pipeline.threat_packs.list_packs(policy), "policy": policy}

    @router.put("/threat-packs/{pack_id}/mode")
    def set_threat_pack_mode(pack_id: str, body: ThreatPackModeIn) -> Dict[str, Any]:
        mode = body.mode.strip().lower()
        if mode not in VALID_PACK_MODES:
            raise HTTPException(status_code=400, detail=f"mode must be one of {VALID_PACK_MODES}")
        policy = pipeline.store.get_policy("threat_packs_policy")
        known_ids = {p["pack_id"] for p in pipeline.threat_packs.list_packs(policy)["packs"]}
        if pack_id not in known_ids:
            raise HTTPException(status_code=404, detail=f"Unknown threat pack '{pack_id}'")
        overrides = dict(policy.get("pack_overrides", {}) or {})
        overrides[pack_id] = mode
        policy["pack_overrides"] = overrides
        pipeline.store.set_policy("threat_packs_policy", policy)
        return {**pipeline.threat_packs.list_packs(policy), "policy": policy}

    @router.post("/threat-packs/reload")
    def reload_threat_packs() -> Dict[str, Any]:
        policy = pipeline.store.get_policy("threat_packs_policy")
        try:
            loaded = pipeline.threat_packs.reload(
                manifest_path=policy.get("manifest_path") or None,
                verify_checksums=bool(policy.get("verify_checksums", True)),
            )
        except ThreatPackError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {**loaded, "reloaded": True, "policy": policy}

    # --- Resilience, Ensembling & Observability Monitoring / Alarms ---
    @router.get("/observability/summary")
    def get_observability_summary() -> Dict[str, Any]:
        return pipeline.monitor.get_summary()

    @router.get("/observability/alarms")
    def list_observability_alarms(status: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
        return {"alarms": pipeline.store.list_alarms(status=status, limit=limit)}

    @router.post("/observability/alarms/{alarm_id}/ack")
    def acknowledge_observability_alarm(alarm_id: str, acknowledged_by: str = "admin-console") -> Dict[str, Any]:
        updated = pipeline.store.acknowledge_alarm(alarm_id, acknowledged_by=acknowledged_by)
        if not updated:
            raise HTTPException(status_code=404, detail=f"Unknown alarm_id '{alarm_id}'")
        return updated

    @router.get("/resilience/circuits")
    def list_circuit_breakers() -> Dict[str, Any]:
        return {
            "circuits": pipeline.circuit_breakers.snapshot(),
            "health_adjustments": pipeline.health_adjuster.snapshot(),
        }

    @router.post("/resilience/circuits/{model_id:path}/reset")
    def reset_circuit_breaker(model_id: str) -> Dict[str, Any]:
        reset_info = pipeline.circuit_breakers.reset(model_id)
        pipeline.health_adjuster.clear(model_id)
        resolved = pipeline.store.resolve_alarms_for_model(model_id)
        return {**reset_info, "resolved_alarms": resolved}

    @router.get("/policy/resilience")
    def get_resilience_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("resilience_policy")

    @router.put("/policy/resilience")
    def update_resilience_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("resilience_policy", body)

    @router.get("/policy/observability")
    def get_observability_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("observability_policy")

    @router.put("/policy/observability")
    def update_observability_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("observability_policy", body)

    # --- Compliance Reports & Signed Evidence Bundles ---
    @router.post("/compliance/reports")
    def generate_compliance_report(body: Optional[ComplianceReportGenerateIn] = None) -> Dict[str, Any]:
        req = body or ComplianceReportGenerateIn()
        try:
            return pipeline.compliance_reports.generate_report(**req.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.get("/compliance/reports")
    def list_compliance_reports(framework: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        return {"reports": pipeline.store.list_compliance_reports(framework=framework, limit=limit)}

    @router.get("/compliance/reports/{report_id}")
    def get_compliance_report(report_id: str) -> Dict[str, Any]:
        rec = pipeline.store.get_compliance_report(report_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Unknown report_id '{report_id}'")
        return rec["report"]

    @router.get("/compliance/reports/{report_id}/verify")
    def verify_compliance_report(report_id: str) -> Dict[str, Any]:
        rec = pipeline.store.get_compliance_report(report_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Unknown report_id '{report_id}'")
        return pipeline.compliance_reports.verify_report(report_id)

    @router.get("/compliance/reports/{report_id}/export")
    def export_compliance_report(report_id: str, format: str = "json") -> Response:
        rec = pipeline.store.get_compliance_report(report_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Unknown report_id '{report_id}'")
        report = rec["report"]
        fmt = format.strip().lower()
        if fmt == "json":
            content = ComplianceReportGenerator.render_json(report)
            media = "application/json; charset=utf-8"
            ext = "json"
        elif fmt in ("md", "markdown"):
            content = ComplianceReportGenerator.render_markdown(report)
            media = "text/markdown; charset=utf-8"
            ext = "md"
        elif fmt == "csv":
            content = ComplianceReportGenerator.render_csv(report)
            media = "text/csv; charset=utf-8"
            ext = "csv"
        elif fmt == "html":
            content = ComplianceReportGenerator.render_html(report)
            media = "text/html; charset=utf-8"
            ext = "html"
        else:
            raise HTTPException(status_code=400, detail="format must be one of: json, md, csv, html")
        return Response(
            content=content,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="compliance-report-{report_id}.{ext}"'},
        )

    # --- Policy-Violation Remediation Workflows & Connectors ---
    @router.get("/policy/remediation")
    def get_remediation_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("remediation_policy")

    @router.put("/policy/remediation")
    def update_remediation_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("remediation_policy", body)

    @router.get("/remediation/violations")
    def list_policy_violations(
        status: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        return {
            "violations": pipeline.store.list_policy_violations(
                status=status,
                severity=severity,
                category=category,
                ou_id=ou_id,
                user_id=user_id,
                limit=limit,
            )
        }

    @router.get("/remediation/violations/{violation_id}")
    def get_policy_violation_detail(violation_id: str) -> Dict[str, Any]:
        v = pipeline.store.get_policy_violation(violation_id)
        if not v:
            raise HTTPException(status_code=404, detail=f"Unknown violation_id '{violation_id}'")
        execs = pipeline.store.list_remediation_executions(violation_id=violation_id, limit=100)
        return {"violation": v, "executions": execs}

    @router.post("/remediation/violations/{violation_id}/transition")
    def transition_policy_violation(violation_id: str, body: ViolationTransitionIn) -> Dict[str, Any]:
        try:
            updated = pipeline.remediation.transition_violation(
                violation_id=violation_id,
                status=body.status,
                actor=body.actor,
                note=body.note,
                assigned_to=body.assigned_to,
                external_ticket_ref=body.external_ticket_ref,
                unsuspend_key=body.unsuspend_key,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not updated:
            raise HTTPException(status_code=404, detail=f"Unknown violation_id '{violation_id}'")
        return updated

    @router.post("/remediation/violations/{violation_id}/execute")
    def execute_manual_remediation(violation_id: str, body: RemediationExecuteIn) -> Dict[str, Any]:
        try:
            return pipeline.remediation.execute_manual_action(
                violation_id=violation_id,
                action_type=body.action_type,
                actor=body.actor,
                params=body.params,
                sync_dispatch=body.sync_dispatch,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.get("/remediation/connectors")
    def list_remediation_connectors() -> Dict[str, Any]:
        return {"connectors": pipeline.store.list_remediation_connectors(include_secrets=False)}

    @router.post("/remediation/connectors")
    def create_remediation_connector(body: RemediationConnectorIn) -> Dict[str, Any]:
        ctype = body.connector_type.strip().lower()
        if ctype not in VALID_CONNECTOR_TYPES:
            raise HTTPException(status_code=400, detail=f"connector_type must be one of {VALID_CONNECTOR_TYPES}")
        payload = body.model_dump()
        payload["connector_type"] = ctype
        return pipeline.store.create_remediation_connector(**payload)

    @router.delete("/remediation/connectors/{connector_id}")
    def delete_remediation_connector(connector_id: str) -> Dict[str, bool]:
        return {"deleted": pipeline.store.delete_remediation_connector(connector_id)}

    @router.post("/remediation/connectors/{connector_id}/test")
    def test_remediation_connector(connector_id: str) -> Dict[str, Any]:
        try:
            return pipeline.remediation.test_connector(connector_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @router.post("/keys/{key_id}/unsuspend")
    def unsuspend_key(key_id: str) -> Dict[str, Any]:
        ok = pipeline.broker.unsuspend_key(key_id)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Unknown key_id '{key_id}'")
        return {"unsuspended": True, "key_id": key_id}

    # --- Live Compliance & Quality Dashboard ---
    @router.get("/compliance/dashboard")
    def get_compliance_dashboard(days: int = 30, ou_id: Optional[str] = None) -> Dict[str, Any]:
        return pipeline.compliance_reports.get_dashboard_snapshot(days=days, ou_id=ou_id)

    # --- Versioned Prompt Template Registry & Quality Policy ---
    @router.get("/prompt-templates")
    def list_prompt_templates(status: Optional[str] = None, ou_scope: Optional[str] = None) -> Dict[str, Any]:
        return {"templates": pipeline.store.list_prompt_templates(status=status, ou_scope=ou_scope)}

    @router.post("/prompt-templates")
    def upsert_prompt_template(body: PromptTemplateIn) -> Dict[str, Any]:
        return pipeline.store.upsert_prompt_template(**body.model_dump())

    @router.delete("/prompt-templates/{template_id}")
    def delete_prompt_template(template_id: str) -> Dict[str, bool]:
        return {"deleted": pipeline.store.delete_prompt_template(template_id)}

    @router.post("/prompt-templates/{template_id}/render")
    def preview_prompt_template(template_id: str, body: Optional[PromptTemplateRenderIn] = None) -> Dict[str, Any]:
        tpl = pipeline.store.get_prompt_template(template_id)
        if not tpl:
            raise HTTPException(status_code=404, detail=f"Unknown template_id '{template_id}'")
        req = body or PromptTemplateRenderIn()
        return render_prompt_template(
            template=tpl,
            base_system_prompt=req.base_system_prompt,
            rag_chunks=req.rag_chunks,
            variables=req.variables,
            require_citations=req.require_citations,
        )

    @router.get("/policy/quality")
    def get_quality_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("quality_policy")

    @router.put("/policy/quality")
    def update_quality_policy(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("quality_policy", body)

    @router.get("/policy/input-quality")
    def get_input_quality_policy() -> Dict[str, Any]:
        return pipeline.store.get_policy("input_quality_policy")

    @router.put("/policy/input-quality")
    def update_input_quality_policy(body: InputQualityPolicyIn) -> Dict[str, Any]:
        return pipeline.store.set_policy("input_quality_policy", body.model_dump())

    # --- Runtime Entity / Client-Name Aliasing (never in Git rule packs) ---
    @router.get("/policy/aliases")
    def list_entity_aliases(ou_id: Optional[str] = None) -> Dict[str, Any]:
        items = pipeline.store.list_entity_aliases(ou_id=ou_id, enabled_only=False, include_global=False)
        return {"aliases": items, "count": len(items)}

    @router.post("/policy/aliases")
    def upsert_entity_alias(body: EntityAliasIn) -> Dict[str, Any]:
        try:
            validate_canonical_name(body.canonical_name)
            validate_alias_token(body.alias_token)
            saved = pipeline.store.upsert_entity_alias(
                ou_id=body.ou_id,
                canonical_name=body.canonical_name,
                alias_token=body.alias_token,
                rehydrate_on_response=body.rehydrate_on_response,
                enabled=body.enabled,
                alias_id=body.alias_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # Log metadata ONLY — never log raw canonical_name in plaintext
        pipeline.audit.log_event(
            user_id="admin",
            ou_id=saved["ou_id"],
            key_prefix="admin",
            source_ip="admin-control-plane",
            endpoint="/v1/admin/policy/aliases",
            action="ADMIN_ALIAS_UPSERT",
            statutes=["THAI_PDPA_PII_POLICY"],
            pii_summary=[],
            provider="Control Plane",
            model="entity-aliasing",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            metadata={
                "alias_id": saved["alias_id"],
                "ou_id": saved["ou_id"],
                "alias_token": saved["alias_token"],
                "rehydrate_on_response": saved["rehydrate_on_response"],
                "enabled": saved["enabled"],
            },
        )
        return saved

    @router.delete("/policy/aliases/{alias_id}")
    def delete_entity_alias(alias_id: str) -> Dict[str, Any]:
        deleted = pipeline.store.delete_entity_alias(alias_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Unknown alias_id '{alias_id}'")
        pipeline.audit.log_event(
            user_id="admin",
            ou_id="*",
            key_prefix="admin",
            source_ip="admin-control-plane",
            endpoint=f"/v1/admin/policy/aliases/{alias_id}",
            action="ADMIN_ALIAS_DELETE",
            statutes=["THAI_PDPA_PII_POLICY"],
            pii_summary=[],
            provider="Control Plane",
            model="entity-aliasing",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            metadata={"alias_id": alias_id, "deleted": True},
        )
        return {"deleted": True, "alias_id": alias_id}

    # --- Stateless Privacy Egress Policy ---
    @router.get("/policy/privacy-egress")
    def get_privacy_egress_policy() -> Dict[str, Any]:
        stored = pipeline.store.get_policy("privacy_egress")
        return {
            "stored": stored,
            "effective": resolve_effective_privacy_egress(stored),
        }

    # --- PDPA Section 37(4) 72-Hour Breach Forensic Export ---
    @router.get("/forensics/export")
    def export_forensics(
        from_utc: Optional[str] = None,
        to_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        action: Optional[str] = None,
        format: str = "bundle",
    ) -> Any:
        fmt = (format or "bundle").strip().lower()
        try:
            pkg = pipeline.compliance_reports.export_forensics_package(
                from_utc=from_utc,
                to_utc=to_utc,
                ou_id=ou_id,
                user_id=user_id,
                action=action,
                export_format=fmt,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if fmt == "csv":
            csv_text = ComplianceReportGenerator.render_forensics_csv(pkg)
            return PlainTextResponse(
                content=csv_text,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="pdpa-sec37-4-forensics.csv"'},
            )
        return pkg

    @router.put("/policy/privacy-egress")
    def update_privacy_egress_policy(body: PrivacyEgressPolicyIn) -> Dict[str, Any]:
        saved = pipeline.store.set_policy("privacy_egress", body.model_dump())
        eff = resolve_effective_privacy_egress(saved)
        pipeline.audit.log_event(
            user_id="admin",
            ou_id="*",
            key_prefix="admin",
            source_ip="admin-control-plane",
            endpoint="/v1/admin/policy/privacy-egress",
            action="ADMIN_PRIVACY_EGRESS_UPDATE",
            statutes=["THAI_PDPA_PII_POLICY"],
            pii_summary=[],
            provider="Control Plane",
            model="privacy-egress",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=0.0,
            metadata={"effective": eff},
        )
        return {"stored": saved, "effective": eff}

    return router
