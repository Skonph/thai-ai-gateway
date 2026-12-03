"""Enterprise Admin Control Plane: Policy Customization, Takedowns, FinOps, Virtual Keys & Audit."""

import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from ..pipeline import GatewayPipeline


def require_admin_key(x_admin_key: str = Header(default="")) -> None:
    expected = os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")
    if not x_admin_key or x_admin_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key")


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

    # --- Token Optimizer Config ---
    @router.get("/optimizer/config")
    def get_optimizer_config() -> Dict[str, Any]:
        return pipeline.store.get_policy("optimizer_policy")

    @router.put("/optimizer/config")
    def update_optimizer_config(body: Dict[str, Any]) -> Dict[str, Any]:
        return pipeline.store.set_policy("optimizer_policy", body)

    return router
