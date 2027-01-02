"""
Core Commercial AI Gateway Orchestration Pipeline.
Connects:
  Virtual Key Auth -> Quota & RPM Check -> Sec 15 Takedown ->
  Injection Guard & Thai Law Compliance (CCA B.E. 2560 + Criminal Code Sec 112) ->
  Customizable PII/PDPA Engine -> 5-Stage Token Optimizer & ACL Semantic Cache ->
  Hybrid Provider Routing -> Outbound Guard -> FinOps Ledger -> CCA Sec 26 Hash-Chained Log
"""

import asyncio
import json
import re
import time
import uuid
from typing import Any, Callable, Dict, Iterator, List, Optional

from .audit.forensic_vault import ForensicVault
from .audit.traffic_logger import TrafficAuditLogger, build_forensic_metadata
from .compliance.remediation import PolicyRemediationEngine
from .compliance.reporting import ComplianceReportGenerator
from .config import is_mcp_simulation_allowed
from .finops.pricing import PricingCatalog
from .finops.quota_broker import AuthContext, KeySuspendedError, QuotaBroker
from .finops.value_engine import ModelValueEngine, VALID_OPTIMIZATION_OBJECTIVES
from .observability.monitor import ObservabilityMonitor
from .optimizer.token_optimizer import TokenOptimizer, _embed_384, estimate_tokens
from .quality.chunker import VALID_CHUNKING_STRATEGIES, chunk_document
from .quality.input_quality import InputQualityEngine
from .quality.prompt_templates import render_prompt_template
from .quality.quality_gate import QualityGate
from .routing.ensembler import VALID_ROUTING_STRATEGIES
from .routing.providers import ProviderResult, aroute_and_invoke, route_and_invoke
from .routing.resilience import DynamicHealthAdjuster, ModelCircuitBreakerRegistry
from .security.entity_aliasing import apply_entity_aliases, rehydrate_entity_aliases
from .security.injection_guard import check_injection_and_blacklist
from .security.mcp_guard import McpToolGuard
from .security.pii_engine import scan_and_protect_pii
from .security.privacy_egress import (
    caller_privacy_egress_summary,
    ou_bypasses_local_cache,
    resolve_effective_privacy_egress,
)
from .security.stream_guard import SafetyLookaheadStreamer
from .security.thai_compliance import apply_takedown_filter, screen_thai_compliance
from .security.threat_pack_engine import ThreatPackRegistry, ThreatPackResult
from .storage.postgres_store import create_gateway_store
from .storage.redis_state import create_rate_limiter, create_semantic_cache
from .storage.sqlite_store import SqliteGatewayStore


class GatewayPipelineError(Exception):
    def __init__(self, status_code: int, message: str, governance: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.governance = governance or {}


class GatewayPipeline:
    def __init__(
        self,
        store: Optional[Any] = None,
        db_path: str = "./data/gateway.db",
        provider_invoker: Optional[Callable[..., ProviderResult]] = None,
        threat_packs: Optional[ThreatPackRegistry] = None,
        rate_limiter: Optional[Any] = None,
        semantic_cache: Optional[Any] = None,
    ):
        self.store = store if store is not None else create_gateway_store(db_path=db_path)
        self.pricing = PricingCatalog()
        self.broker = QuotaBroker(
            store=self.store,
            pricing=self.pricing,
            rate_limiter=rate_limiter if rate_limiter is not None else create_rate_limiter(),
        )
        self.optimizer = TokenOptimizer(
            cache=semantic_cache if semantic_cache is not None else create_semantic_cache()
        )
        self.audit = TrafficAuditLogger(store=self.store)
        self.forensic_vault = ForensicVault()
        if threat_packs is not None:
            self.threat_packs = threat_packs
        else:
            tp_pol = self.store.get_policy("threat_packs_policy")
            self.threat_packs = ThreatPackRegistry(
                manifest_path=tp_pol.get("manifest_path") or None,
                verify_checksums=bool(tp_pol.get("verify_checksums", True)),
            )
        self.remediation = PolicyRemediationEngine(store=self.store, audit=self.audit)
        self.mcp_guard = McpToolGuard(
            store=self.store,
            audit=self.audit,
            threat_packs=self.threat_packs,
            remediation=self.remediation,
        )
        self.circuit_breakers = ModelCircuitBreakerRegistry()
        self.health_adjuster = DynamicHealthAdjuster()
        self.monitor = ObservabilityMonitor(
            store=self.store,
            audit=self.audit,
            circuit_breakers=self.circuit_breakers,
            health_adjuster=self.health_adjuster,
        )
        self.provider_invoker = provider_invoker
        self._latest_eval_report: Optional[Dict[str, Any]] = None
        self.compliance_reports = ComplianceReportGenerator(
            store=self.store,
            audit=self.audit,
            threat_packs=self.threat_packs,
            eval_report_getter=lambda: self._latest_eval_report,
        )
        self.monitor.compliance_reports = self.compliance_reports
        self.value_engine = ModelValueEngine(
            store=self.store,
            pricing=self.pricing,
            health_adjuster=self.health_adjuster,
        )
        self.monitor.value_engine = self.value_engine
        self.quality_gate = QualityGate()
        self.input_quality = InputQualityEngine()

    _STRICT_FORENSIC_ENTITIES = (
        "THAI_NATIONAL_ID",
        "THAI_MOBILE",
        "EMAIL",
        "CREDIT_CARD",
        "THAI_BANK_ACCOUNT",
        "PASSPORT_NO",
        "AWS_ACCESS_KEY",
        "API_SECRET_TOKEN",
        "PRIVATE_KEY_BLOCK",
    )

    def _strict_mask_forensic_text(
        self,
        text: str,
        custom_pii: Optional[List[Dict[str, Any]]] = None,
        aliases: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Apply mandatory mask_full across all PII/secret detectors + entity aliases for zero-PII logs/vault."""
        if not text:
            return ""
        strict_pol = {
            "entities": {
                ent: {"enabled": True, "action": "mask_full", "residency_pin": True}
                for ent in self._STRICT_FORENSIC_ENTITIES
            }
        }
        strict_custom = [{**r, "action": "mask_full"} for r in (custom_pii or [])]
        masked = scan_and_protect_pii(str(text), strict_pol, strict_custom).transformed_text
        if aliases:
            masked = apply_entity_aliases(masked, aliases).transformed_text
        return masked

    @staticmethod
    def _extract_retrieved_doc_ids(rag_chunks: Optional[List[Dict[str, Any]]]) -> List[str]:
        ids: List[str] = []
        for ch in rag_chunks or []:
            if isinstance(ch, dict):
                val = str(ch.get("doc_id") or ch.get("source") or "").strip()
                if val:
                    ids.append(val)
        return sorted(set(ids))[:50]

    def _prepare_and_store_forensic(
        self,
        *,
        event_id: str,
        ou_id: str,
        user_id: str,
        raw_prompt: str,
        raw_output: str = "",
        resolved_model_version: str = "",
        system_fingerprint: str = "",
        provider_region: str = "",
        cross_border_transfer: bool = False,
        rag_chunks: Optional[List[Dict[str, Any]]] = None,
        custom_pii: Optional[List[Dict[str, Any]]] = None,
        aliases: Optional[List[Dict[str, Any]]] = None,
        retention_days: int = 90,
        persist_vault: bool = True,
    ) -> Dict[str, Any]:
        # Always mask against ALL enabled entity aliases in forensic logs/vault so a
        # client name belonging to another OU can never appear verbatim in shared audit excerpts.
        all_aliases = self.store.list_entity_aliases(enabled_only=True)
        merged_aliases = all_aliases if all_aliases else aliases
        masked_prompt = self._strict_mask_forensic_text(raw_prompt, custom_pii=custom_pii, aliases=merged_aliases)
        masked_output = self._strict_mask_forensic_text(raw_output, custom_pii=custom_pii, aliases=merged_aliases)
        doc_ids = self._extract_retrieved_doc_ids(rag_chunks)
        fmeta = build_forensic_metadata(
            masked_prompt=masked_prompt,
            masked_output=masked_output,
            resolved_model_version=resolved_model_version,
            system_fingerprint=system_fingerprint,
            provider_region=provider_region,
            cross_border_transfer=cross_border_transfer,
            retrieved_doc_ids=doc_ids,
        )
        if persist_vault and self.forensic_vault.enabled:
            self.forensic_vault.store_turn(
                self.store,
                event_id=event_id,
                ou_id=ou_id,
                user_id=user_id,
                masked_prompt=masked_prompt,
                masked_output=masked_output,
                forensic_meta=fmeta,
                retention_days=retention_days,
            )
        return fmeta

    @staticmethod
    def _sanitize_function_name(
        function_name: Optional[str] = None,
        prompt_template_id: Optional[str] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        raw = (function_name or "").strip()
        if not raw and prompt_template_id:
            raw = prompt_template_id.strip()
        if not raw and tools:
            first = tools[0] if isinstance(tools[0], dict) else {}
            fn = first.get("function") if isinstance(first.get("function"), dict) else first
            raw = str(fn.get("name") or "").strip()
        if not raw:
            return "general_chat"
        slug = re.sub(r"[^a-z0-9_.:-]+", "_", raw.lower()).strip("_")
        return (slug[:64] or "general_chat")

    def process_chat(
        self,
        authorization_header: str,
        messages: List[Dict[str, str]],
        system_prompt: str = "",
        rag_chunks: Optional[List[Dict[str, Any]]] = None,
        acl_groups: Optional[List[str]] = None,
        classification: str = "general",
        requested_model: str = "auto",
        temperature: float = 0.2,
        max_tokens: int = 700,
        cache_control: Optional[str] = None,
        routing_strategy: Optional[str] = None,
        routing_objective: Optional[str] = None,
        prompt_template_id: Optional[str] = None,
        template_vars: Optional[Dict[str, Any]] = None,
        require_citations: bool = False,
        quality_mode: Optional[str] = None,
        response_schema: Optional[Dict[str, Any]] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        function_name: Optional[str] = None,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/chat/completions",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        turn_event_id = f"evt-{uuid.uuid4().hex[:16]}"
        effective_function = self._sanitize_function_name(
            function_name=function_name,
            prompt_template_id=prompt_template_id,
            tools=tools,
        )

        # 1. Authenticate Virtual Key
        try:
            ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        user_id = ctx.user["user_id"]
        ou_id = ctx.ou["ou_id"]
        est_input_tokens = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)

        compliance_policy = self.store.get_policy("compliance_policy")
        pii_policy = self.store.get_policy("pii_policy")
        optimizer_policy = self.store.get_policy("optimizer_policy")
        threat_packs_policy = self.store.get_policy("threat_packs_policy")
        resilience_policy = self.store.get_policy("resilience_policy")
        quality_policy = self.store.get_policy("quality_policy")
        input_quality_policy = self.store.get_policy("input_quality_policy")
        value_routing_policy = self.value_engine.get_policy()
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))

        effective_objective = (
            routing_objective
            or str(value_routing_policy.get("optimization_objective", "balanced_value"))
        ).strip().lower()
        if effective_objective not in VALID_OPTIMIZATION_OBJECTIVES:
            raise GatewayPipelineError(
                400,
                f"Invalid routing_objective '{effective_objective}'. Must be one of {VALID_OPTIMIZATION_OBJECTIVES}",
            )

        # Validate & load optional Prompt Template early so bad template IDs fail fast
        selected_template: Optional[Dict[str, Any]] = None
        if prompt_template_id:
            selected_template = self.store.get_prompt_template(prompt_template_id)
            if not selected_template:
                raise GatewayPipelineError(404, f"Unknown prompt_template_id '{prompt_template_id}'")
            if selected_template.get("status") == "deprecated":
                raise GatewayPipelineError(400, f"Prompt template '{prompt_template_id}' is deprecated")

        effective_strategy = (
            routing_strategy
            or str(resilience_policy.get("default_routing_strategy", "single"))
        ).strip().lower()
        if effective_strategy not in VALID_ROUTING_STRATEGIES:
            raise GatewayPipelineError(
                400,
                f"Invalid routing_strategy '{effective_strategy}'. Must be one of {VALID_ROUTING_STRATEGIES}",
            )

        # 2. Pre-flight Quota & RPM Rate Limit (User + OU)
        raw_prompt_join = "\n".join(str(m.get("content", "")) for m in messages if m.get("content"))
        quota_res = self.broker.check_preflight_quota(ctx, requested_model=requested_model, estimated_prompt_tokens=est_input_tokens)
        if not quota_res.allowed:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            q_action = "QUOTA_EXCEEDED" if quota_res.status_code == 429 else "FORBIDDEN"
            q_statutes = ["FINOPS_QUOTA" if quota_res.status_code == 429 else "MODEL_POLICY"]
            q_custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
            q_aliases = self.store.list_entity_aliases(ou_id=ou_id, enabled_only=True, include_global=True)
            q_forensic = self._prepare_and_store_forensic(
                event_id=turn_event_id,
                ou_id=ou_id,
                user_id=user_id,
                raw_prompt=raw_prompt_join,
                resolved_model_version=requested_model,
                provider_region="local",
                cross_border_transfer=False,
                rag_chunks=rag_chunks,
                custom_pii=q_custom_pii,
                aliases=q_aliases,
                retention_days=retention_days,
            )
            evt = self.audit.log_event(
                user_id=user_id,
                ou_id=ou_id,
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action=q_action,
                statutes=q_statutes,
                pii_summary=[],
                provider="AI Gateway Broker",
                model=requested_model,
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                retention_days=retention_days,
                metadata=q_forensic,
                event_id=turn_event_id,
            )
            self.remediation.handle_violation(
                event=evt,
                action=q_action,
                statutes=q_statutes,
                reason=quota_res.reason,
                user_id=user_id,
                ou_id=ou_id,
                key_id=ctx.key_id,
                key_prefix=ctx.key_prefix,
                endpoint=endpoint,
            )
            raise GatewayPipelineError(quota_res.status_code, quota_res.reason)

        # 3 & 4. Unified Inbound Preflight Screening (CCA Sec. 15 Takedown + Injection/Blacklist + Thai Law + Frontier Threat Packs)
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)
        pre = self._preflight_screen_inbound(
            messages=messages,
            system_prompt=system_prompt,
            rag_chunks=rag_chunks,
            compliance_policy=compliance_policy,
            threat_packs_policy=threat_packs_policy,
            custom_bl=custom_bl,
        )
        safe_rag_chunks = pre["safe_rag_chunks"]
        td_ids = pre["td_ids"]
        inj_res = pre["inj_res"]
        law_res = pre["law_res"]
        threat_res = pre["threat_res"]

        if pre["td_prompt_blocked"]:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            td_reason = f"Blocked under CCA B.E. 2560 Section 15 Notice & Takedown ({', '.join(td_ids)})"
            td_custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
            td_aliases = self.store.list_entity_aliases(ou_id=ou_id, enabled_only=True, include_global=True)
            td_forensic = self._prepare_and_store_forensic(
                event_id=turn_event_id,
                ou_id=ou_id,
                user_id=user_id,
                raw_prompt=raw_prompt_join,
                resolved_model_version="guardrail-v1",
                provider_region="local",
                cross_border_transfer=False,
                rag_chunks=rag_chunks,
                custom_pii=td_custom_pii,
                aliases=td_aliases,
                retention_days=retention_days,
            )
            evt = self.audit.log_event(
                user_id=user_id,
                ou_id=ou_id,
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action="BLOCKED_TAKEDOWN",
                statutes=["CCA_2560_SEC_15_TAKEDOWN"],
                pii_summary=[],
                provider="Thai Compliance Guard",
                model="guardrail-v1",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                retention_days=retention_days,
                metadata=td_forensic,
                event_id=turn_event_id,
            )
            rem = self.remediation.handle_violation(
                event=evt,
                action="BLOCKED_TAKEDOWN",
                statutes=["CCA_2560_SEC_15_TAKEDOWN"],
                reason=td_reason,
                user_id=user_id,
                ou_id=ou_id,
                key_id=ctx.key_id,
                key_prefix=ctx.key_prefix,
                endpoint=endpoint,
            )
            return self._blocked_response(
                event=evt,
                reason=td_reason,
                statutes=["CCA_2560_SEC_15_TAKEDOWN"],
                warnings=quota_res.warnings,
                remediation=rem,
            )

        statutes_triggered = list(law_res.statutes_triggered)
        for mr in inj_res.matched_rules:
            if mr["statute"] not in statutes_triggered:
                statutes_triggered.append(mr["statute"])
        for st in threat_res.statutes_triggered:
            if st not in statutes_triggered:
                statutes_triggered.append(st)

        all_warnings = quota_res.warnings + inj_res.warnings + threat_res.warnings
        policy_bundle_info = {
            "version": threat_res.bundle_version,
            "sha256": threat_res.bundle_sha256,
            "packs": threat_res.pack_versions,
            "hits": [h.to_dict() for h in threat_res.hits],
        }

        if inj_res.blocked or law_res.blocked or threat_res.blocked:
            reasons = (
                law_res.details
                + [f"{r['category']}:{r['rule']}" for r in inj_res.matched_rules if r["action"] == "block"]
                + threat_res.block_reasons
            )
            blk_reason = "; ".join(reasons)
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            bc_custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
            bc_aliases = self.store.list_entity_aliases(ou_id=ou_id, enabled_only=True, include_global=True)
            bc_meta = dict(threat_res.audit_metadata())
            bc_meta.update(
                self._prepare_and_store_forensic(
                    event_id=turn_event_id,
                    ou_id=ou_id,
                    user_id=user_id,
                    raw_prompt=raw_prompt_join,
                    resolved_model_version="guardrail-v1",
                    provider_region="local",
                    cross_border_transfer=False,
                    rag_chunks=safe_rag_chunks,
                    custom_pii=bc_custom_pii,
                    aliases=bc_aliases,
                    retention_days=retention_days,
                )
            )
            evt = self.audit.log_event(
                user_id=user_id,
                ou_id=ou_id,
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action="BLOCKED_COMPLIANCE",
                statutes=statutes_triggered,
                pii_summary=[],
                provider="Thai Compliance Guard",
                model="guardrail-v1",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                retention_days=retention_days,
                metadata=bc_meta,
                event_id=turn_event_id,
            )
            rem = self.remediation.handle_violation(
                event=evt,
                action="BLOCKED_COMPLIANCE",
                statutes=statutes_triggered,
                reason=blk_reason,
                user_id=user_id,
                ou_id=ou_id,
                key_id=ctx.key_id,
                key_prefix=ctx.key_prefix,
                endpoint=endpoint,
                metadata=threat_res.audit_metadata(),
            )
            return self._blocked_response(
                event=evt,
                reason=blk_reason,
                statutes=statutes_triggered,
                warnings=all_warnings,
                policy_bundle=policy_bundle_info,
                remediation=rem,
            )

        # 5. Customizable PII / PDPA Engine (Messages + System + Filtered RAG)
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
        pii_findings_summary: List[Dict[str, Any]] = []
        requires_th = False
        pii_block_reasons: List[str] = []

        sanitized_messages: List[Dict[str, str]] = []
        for m in messages:
            res = scan_and_protect_pii(m.get("content", ""), pii_policy, custom_pii)
            sanitized_messages.append({"role": m["role"], "content": res.transformed_text})
            if res.requires_thailand_residency:
                requires_th = True
            if res.blocked:
                pii_block_reasons.extend(res.block_reasons)
            for f in res.findings:
                pii_findings_summary.append({"category": f.category, "action": f.action, "count": f.count, "samples": f.samples})

        sanitized_sys = system_prompt
        if system_prompt and pii_policy.get("scan_rag_context", True):
            sys_res = scan_and_protect_pii(system_prompt, pii_policy, custom_pii)
            sanitized_sys = sys_res.transformed_text
            if sys_res.requires_thailand_residency:
                requires_th = True
            if sys_res.blocked:
                pii_block_reasons.extend(sys_res.block_reasons)
            for f in sys_res.findings:
                pii_findings_summary.append({"category": f"SYS_{f.category}", "action": f.action, "count": f.count, "samples": f.samples})

        sanitized_chunks: List[Dict[str, Any]] = []
        blocked_rag_doc_ids: List[str] = []
        for ch in safe_rag_chunks:
            if pii_policy.get("scan_rag_context", True):
                ch_res = scan_and_protect_pii(str(ch.get("content", "")), pii_policy, custom_pii)
                if ch_res.requires_thailand_residency:
                    requires_th = True
                if ch_res.blocked:
                    pii_block_reasons.extend(ch_res.block_reasons)
                    if ch.get("doc_id"):
                        blocked_rag_doc_ids.append(str(ch["doc_id"]))
                for f in ch_res.findings:
                    pii_findings_summary.append({"category": f.category, "action": f.action, "count": f.count, "samples": f.samples})
                new_ch = dict(ch)
                new_ch["content"] = ch_res.transformed_text
                sanitized_chunks.append(new_ch)
            else:
                sanitized_chunks.append(ch)

        if pii_block_reasons:
            dedup_reasons = sorted(set(pii_block_reasons))
            pii_reason = f"Request blocked by PII/PDPA policy: {', '.join(dedup_reasons)}"
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            bp_aliases = self.store.list_entity_aliases(ou_id=ou_id, enabled_only=True, include_global=True)
            bp_forensic = self._prepare_and_store_forensic(
                event_id=turn_event_id,
                ou_id=ou_id,
                user_id=user_id,
                raw_prompt=raw_prompt_join,
                resolved_model_version="dlp-v1",
                provider_region="local",
                cross_border_transfer=False,
                rag_chunks=safe_rag_chunks,
                custom_pii=custom_pii,
                aliases=bp_aliases,
                retention_days=retention_days,
            )
            evt = self.audit.log_event(
                user_id=user_id,
                ou_id=ou_id,
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action="BLOCKED_PII",
                statutes=["THAI_PDPA_PII_POLICY"],
                pii_summary=pii_findings_summary,
                provider="PII/PDPA Guard",
                model="dlp-v1",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                retention_days=retention_days,
                metadata=bp_forensic,
                event_id=turn_event_id,
            )
            rem = self.remediation.handle_violation(
                event=evt,
                action="BLOCKED_PII",
                statutes=["THAI_PDPA_PII_POLICY"],
                reason=pii_reason,
                user_id=user_id,
                ou_id=ou_id,
                key_id=ctx.key_id,
                key_prefix=ctx.key_prefix,
                endpoint=endpoint,
                pii_summary=pii_findings_summary,
                rag_doc_ids=blocked_rag_doc_ids,
            )
            return self._blocked_response(
                event=evt,
                reason=pii_reason,
                statutes=["THAI_PDPA_PII_POLICY"],
                pii_summary=pii_findings_summary,
                warnings=quota_res.warnings,
                remediation=rem,
            )

        # 5b. Reversible Runtime Entity / Client-Name Aliasing (OU-scoped, never in Git packs)
        active_aliases = self.store.list_entity_aliases(ou_id=ou_id, enabled_only=True, include_global=True)
        aliases_applied_count = 0
        rehydrate_map: Dict[str, str] = {}
        if active_aliases:
            aliased_msgs: List[Dict[str, str]] = []
            for m in sanitized_messages:
                ar = apply_entity_aliases(m.get("content", ""), active_aliases)
                aliased_msgs.append({"role": m["role"], "content": ar.transformed_text})
                aliases_applied_count += ar.applied_count
                rehydrate_map.update(ar.rehydrate_map)
            sanitized_messages = aliased_msgs
            if sanitized_sys:
                ar_sys = apply_entity_aliases(sanitized_sys, active_aliases)
                sanitized_sys = ar_sys.transformed_text
                aliases_applied_count += ar_sys.applied_count
                rehydrate_map.update(ar_sys.rehydrate_map)
            aliased_chunks: List[Dict[str, Any]] = []
            for ch in sanitized_chunks:
                ar_ch = apply_entity_aliases(str(ch.get("content", "")), active_aliases)
                new_ch = dict(ch)
                new_ch["content"] = ar_ch.transformed_text
                aliased_chunks.append(new_ch)
                aliases_applied_count += ar_ch.applied_count
                rehydrate_map.update(ar_ch.rehydrate_map)
            sanitized_chunks = aliased_chunks

        # 5c. Resolve privacy_egress policy (with optional GATEWAY_STRICT_STATELESS_EGRESS override)
        eff_privacy = resolve_effective_privacy_egress(self.store.get_policy("privacy_egress"))
        bypass_local_cache = (
            bool(prompt_template_id or response_schema or template_vars)
            or ou_bypasses_local_cache(ou_id, eff_privacy)
            or aliases_applied_count > 0
        )

        # 5d. Bilingual Input Quality & Normalization Engine (runs AFTER security preflight, PII & aliasing)
        cleaned_msgs, cleaned_chunks, input_quality_report = self.input_quality.process_messages_and_chunks(
            messages=sanitized_messages,
            rag_chunks=sanitized_chunks,
            policy=input_quality_policy,
        )

        # 6. 5-Stage Quality-Preserving Token Optimizer + ACL Semantic Cache
        effective_cache_control = "no-cache" if bypass_local_cache else cache_control
        opt_report, cache_hit = self.optimizer.optimize(
            messages=cleaned_msgs,
            system_prompt=sanitized_sys,
            rag_chunks=cleaned_chunks,
            policy=optimizer_policy,
            ou_id=ou_id,
            acl_groups=acl_groups,
            requested_model=requested_model,
            temperature=temperature,
            cache_control=effective_cache_control,
        )

        # Auto-apply default grounded RAG template if configured and none specified
        if (
            selected_template is None
            and opt_report.optimized_rag_chunks
            and quality_policy.get("auto_apply_rag_template", False)
        ):
            auto_id = str(quality_policy.get("default_rag_template_id", "enterprise_rag_grounded_v1"))
            cand_tpl = self.store.get_prompt_template(auto_id)
            if cand_tpl and cand_tpl.get("status") == "active":
                selected_template = cand_tpl

        # Render versioned Prompt Template + numbered [1]..[K] Source Evidence Cards
        rendered_ctx = render_prompt_template(
            template=selected_template,
            base_system_prompt=opt_report.optimized_system_prompt,
            rag_chunks=opt_report.optimized_rag_chunks,
            variables=template_vars,
            require_citations=bool(require_citations),
            response_schema=response_schema,
        )
        effective_system = rendered_ctx["effective_system_prompt"]
        source_manifest = rendered_ctx["source_manifest"]
        effective_schema = rendered_ctx["output_schema"]
        last_user_query = next((m["content"] for m in reversed(opt_report.optimized_messages) if m["role"] == "user"), "")
        extra_repair_tokens_p = 0
        extra_repair_tokens_c = 0
        extra_repair_cost_info: Optional[Dict[str, float]] = None

        if cache_hit:
            answer = cache_hit["response_text"]
            model_used = opt_report.recommended_model or requested_model
            provider_used = "ACL Semantic Cache (Zero-LLM Hit)"
            residency = f"AWS In-VPC Cache ({ou_id})"
            p_toks = 0
            c_toks = 0
            cost_info = self.broker.record_usage(
                ctx=ctx,
                provider=provider_used,
                model=model_used,
                prompt_tokens=0,
                completion_tokens=0,
                tokens_saved=cache_hit["prompt_tokens_saved"],
                cache_hit=True,
                completion_tokens_avoided=cache_hit["completion_tokens_saved"],
            )
            resilience_info: Dict[str, Any] = {
                "routing_strategy": "cache_hit",
                "degraded": False,
                "degradation_mode": None,
                "fallback_attempts": [],
                "ensemble": None,
            }
            quality_gate_res = self.quality_gate.evaluate_and_enforce(
                answer=answer,
                query=last_user_query,
                source_manifest=source_manifest,
                rag_chunks=opt_report.optimized_rag_chunks,
                policy=quality_policy,
                mode_override=quality_mode,
                require_citations=bool(require_citations),
                response_schema=effective_schema,
                can_repair=False,
            )
            answer = quality_gate_res["answer"]
            quality_score = self.monitor.evaluate_response_quality(answer, opt_report.optimized_rag_chunks)
            value_routing_telemetry: Dict[str, Any] = {
                "objective": effective_objective,
                "selected_model": model_used,
                "cache_hit": True,
                "composite_performance": 1.0,
                "value_per_dollar": 0.0,
                "pareto_status": "CACHE_ZERO_COST",
                "baseline_model": None,
                "baseline_cost_usd": 0.0,
                "routing_savings_usd": 0.0,
                "routing_savings_thb": 0.0,
                "value_multiplier_vs_baseline": 1.0,
            }
        else:
            if (
                effective_strategy == "single"
                and routing_strategy is None
                and resilience_policy.get("auto_ensemble_complex", False)
                and opt_report.task_complexity == "complex"
            ):
                effective_strategy = "ensemble_consensus"

            if effective_strategy.startswith("ensemble_"):
                ens_down, ens_reason = self.health_adjuster.is_ensemble_downgraded()
                if ens_down:
                    effective_strategy = "single"
                    all_warnings.append(f"ENSEMBLE_DOWNGRADED_COST_ALARM:{ens_reason}")
                elif any("budget" in w.lower() for w in quota_res.warnings):
                    effective_strategy = "single"
                    all_warnings.append("ENSEMBLE_DOWNGRADED_FINOPS_BUDGET")

            # 7. Resilient Hybrid Provider Invocation (Value-Routed / Fallback / Circuit Breaker / Ensembling / Degraded)
            live_value_profiles = (
                self.value_engine.get_model_profiles(policy=value_routing_policy)
                if value_routing_policy.get("enabled", True)
                else None
            )
            effective_prompt_cache_cp = (
                False if eff_privacy["disable_provider_prompt_caching"] else opt_report.prompt_cache_checkpoint
            )
            prov_res = route_and_invoke(
                messages=opt_report.optimized_messages,
                system_prompt=effective_system,
                requested_model=requested_model,
                requires_thailand_residency=requires_th,
                classification=classification,
                temperature=temperature,
                max_tokens=max_tokens,
                prompt_cache_checkpoint=effective_prompt_cache_cp,
                recommended_model=opt_report.recommended_model,
                custom_invoker=self.provider_invoker,
                pricing=self.pricing,
                task_complexity=opt_report.task_complexity,
                allowed_models=ctx.ou.get("allowed_models"),
                routing_strategy=effective_strategy,
                resilience_policy=resilience_policy,
                circuit_breakers=self.circuit_breakers,
                health_adjuster=self.health_adjuster,
                rag_chunks=opt_report.optimized_rag_chunks,
                monitor=self.monitor,
                model_value_profiles=live_value_profiles,
                value_routing_policy=value_routing_policy,
                routing_objective=effective_objective,
                privacy_egress=eff_privacy,
            )

            # 8. Outbound Guard: screen LLM output for Sec 112 / CCA / Frontier Threat Packs / PII leaks
            out_law = screen_thai_compliance(prov_res.answer, compliance_policy)
            if threat_packs_policy.get("enforce_outbound", True):
                out_threat = self.threat_packs.screen(prov_res.answer, threat_packs_policy)
            else:
                out_threat = ThreatPackResult(
                    bundle_version=self.threat_packs.bundle_version,
                    bundle_sha256=self.threat_packs.bundle_sha256,
                    pack_versions=self.threat_packs.pack_versions_map(),
                )
            for w in out_threat.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)

            if out_law.blocked or out_threat.blocked:
                out_statutes = list(out_law.statutes_triggered)
                for st in out_threat.statutes_triggered:
                    if st not in out_statutes:
                        out_statutes.append(st)
                out_details = out_law.details + out_threat.block_reasons
                out_reason = f"Model output suppressed: {'; '.join(out_details)}"
                out_bundle = {
                    "version": out_threat.bundle_version,
                    "sha256": out_threat.bundle_sha256,
                    "packs": out_threat.pack_versions,
                    "hits": [h.to_dict() for h in out_threat.hits],
                }
                latency_ms = round((time.perf_counter() - t0) * 1000, 2)
                bo_meta = dict(out_threat.audit_metadata())
                bo_meta.update(
                    self._prepare_and_store_forensic(
                        event_id=turn_event_id,
                        ou_id=ou_id,
                        user_id=user_id,
                        raw_prompt=raw_prompt_join,
                        raw_output="[OUTPUT_SUPPRESSED_BY_COMPLIANCE_GUARD]",
                        resolved_model_version=prov_res.resolved_model_version or prov_res.model,
                        system_fingerprint=prov_res.system_fingerprint,
                        provider_region=prov_res.provider_region,
                        cross_border_transfer=prov_res.cross_border_transfer,
                        rag_chunks=opt_report.optimized_rag_chunks,
                        custom_pii=custom_pii,
                        aliases=active_aliases,
                        retention_days=retention_days,
                    )
                )
                evt = self.audit.log_event(
                    user_id=user_id,
                    ou_id=ou_id,
                    key_prefix=ctx.key_prefix,
                    source_ip=source_ip,
                    endpoint=endpoint,
                    action="BLOCKED_OUTPUT_COMPLIANCE",
                    statutes=out_statutes,
                    pii_summary=pii_findings_summary,
                    provider=prov_res.provider,
                    model=prov_res.model,
                    prompt_tokens=prov_res.prompt_tokens,
                    completion_tokens=prov_res.completion_tokens,
                    cost_usd=0.0,
                    latency_ms=latency_ms,
                    retention_days=retention_days,
                    metadata=bo_meta,
                    event_id=turn_event_id,
                )
                rem = self.remediation.handle_violation(
                    event=evt,
                    action="BLOCKED_OUTPUT_COMPLIANCE",
                    statutes=out_statutes,
                    reason=out_reason,
                    user_id=user_id,
                    ou_id=ou_id,
                    key_id=ctx.key_id,
                    key_prefix=ctx.key_prefix,
                    endpoint=endpoint,
                    pii_summary=pii_findings_summary,
                    metadata=out_threat.audit_metadata(),
                )
                return self._blocked_response(
                    event=evt,
                    reason=out_reason,
                    statutes=out_statutes,
                    pii_summary=pii_findings_summary,
                    warnings=all_warnings,
                    policy_bundle=out_bundle,
                    remediation=rem,
                )

            answer = prov_res.answer
            if pii_policy.get("scan_output", True):
                out_pii = scan_and_protect_pii(answer, pii_policy, custom_pii)
                answer = out_pii.transformed_text

            model_used = prov_res.model
            provider_used = prov_res.provider
            residency = prov_res.residency
            p_toks = prov_res.prompt_tokens
            c_toks = prov_res.completion_tokens

            # 8B. Pre-Client Response Quality Gate (Citations, Grounding, Numeric Fidelity, Schema & 1x Auto-Repair)
            def _attempt_repair(repair_instruction: str) -> Optional[str]:
                nonlocal extra_repair_tokens_p, extra_repair_tokens_c, extra_repair_cost_info
                try:
                    rep_msgs = list(opt_report.optimized_messages) + [
                        {"role": "assistant", "content": answer},
                        {"role": "user", "content": repair_instruction},
                    ]
                    rep_res = route_and_invoke(
                        messages=rep_msgs,
                        system_prompt=effective_system,
                        requested_model=model_used,
                        requires_thailand_residency=requires_th,
                        classification=classification,
                        temperature=0.0,
                        max_tokens=max_tokens,
                        prompt_cache_checkpoint=False,
                        recommended_model=model_used,
                        custom_invoker=self.provider_invoker,
                        pricing=self.pricing,
                        task_complexity=opt_report.task_complexity,
                        allowed_models=ctx.ou.get("allowed_models"),
                        routing_strategy="single",
                        resilience_policy=resilience_policy,
                        circuit_breakers=self.circuit_breakers,
                        health_adjuster=self.health_adjuster,
                        rag_chunks=opt_report.optimized_rag_chunks,
                        monitor=self.monitor,
                        privacy_egress=eff_privacy,
                    )
                    if rep_res.degraded:
                        return None
                    # Never bypass outbound security/PII screening on repaired text
                    rep_law = screen_thai_compliance(rep_res.answer, compliance_policy)
                    if rep_law.blocked:
                        return None
                    if threat_packs_policy.get("enforce_outbound", True):
                        rep_tp = self.threat_packs.screen(rep_res.answer, threat_packs_policy)
                        if rep_tp.blocked:
                            return None
                    rep_text = rep_res.answer
                    if pii_policy.get("scan_output", True):
                        rep_text = scan_and_protect_pii(rep_text, pii_policy, custom_pii).transformed_text
                    extra_repair_tokens_p += int(rep_res.prompt_tokens)
                    extra_repair_tokens_c += int(rep_res.completion_tokens)
                    extra_repair_cost_info = self.broker.record_usage(
                        ctx=ctx,
                        provider=rep_res.provider,
                        model=rep_res.model,
                        prompt_tokens=int(rep_res.prompt_tokens),
                        completion_tokens=int(rep_res.completion_tokens),
                        tokens_saved=0,
                        cache_hit=False,
                    )
                    return rep_text
                except Exception:
                    return None

            quality_gate_res = self.quality_gate.evaluate_and_enforce(
                answer=answer,
                query=last_user_query,
                source_manifest=source_manifest,
                rag_chunks=opt_report.optimized_rag_chunks,
                policy=quality_policy,
                mode_override=quality_mode,
                require_citations=bool(require_citations),
                response_schema=effective_schema,
                can_repair=(not prov_res.degraded and "budget" not in " ".join(quota_res.warnings).lower()),
                repair_fn=_attempt_repair,
            )
            answer = quality_gate_res["answer"]
            if quality_gate_res["verdict"] in ("FALLBACK_GROUNDED", "ABSTAINED", "REPAIRED"):
                all_warnings.append(f"QUALITY_GATE:{quality_gate_res['verdict']}")

            # Store in ACL-scoped semantic cache only for clean non-degraded deterministic passing responses
            last_sanitized_user = next((m["content"] for m in reversed(opt_report.optimized_messages) if m["role"] == "user"), "")
            if (
                not prov_res.degraded
                and optimizer_policy.get("semantic_cache_enabled", True)
                and effective_cache_control != "no-cache"
                and temperature <= float(optimizer_policy.get("max_temperature_for_cache", 0.3))
                and len(opt_report.optimized_messages) <= 2
                and last_sanitized_user
            ):
                rag_sig = "|".join(str(c.get("doc_id", c.get("source", ""))) for c in opt_report.optimized_rag_chunks)
                cache_prompt = f"{last_sanitized_user}\n__RAG:{rag_sig}" if rag_sig else last_sanitized_user
                self.optimizer.cache.put(
                    ou_id=ou_id,
                    acl_groups=acl_groups,
                    model_key=opt_report.recommended_model or requested_model,
                    prompt_text=cache_prompt,
                    response_text=answer,
                    prompt_tokens_saved=max(p_toks, opt_report.original_tokens),
                    completion_tokens_saved=c_toks,
                    ttl_seconds=int(optimizer_policy.get("semantic_cache_ttl_seconds", 3600)),
                )

            # 9. Record FinOps Usage Ledger (supports multi-model ensemble sub-invocations & 0-cost degraded fallback)
            if prov_res.degraded:
                p_toks = 0
                c_toks = 0
                cost_info = self.broker.record_usage(
                    ctx=ctx,
                    provider=provider_used,
                    model=model_used,
                    prompt_tokens=0,
                    completion_tokens=0,
                    tokens_saved=opt_report.tokens_saved,
                    cache_hit=False,
                )
            elif prov_res.sub_invocations:
                total_usd = 0.0
                total_thb = 0.0
                total_saved_usd = 0.0
                total_p = 0
                total_c = 0
                last_cost: Dict[str, float] = {}
                for idx_sub, sub in enumerate(prov_res.sub_invocations):
                    sp = int(sub["prompt_tokens"])
                    sc = int(sub["completion_tokens"])
                    total_p += sp
                    total_c += sc
                    ci = self.broker.record_usage(
                        ctx=ctx,
                        provider=str(sub["provider"]),
                        model=str(sub["model"]),
                        prompt_tokens=sp,
                        completion_tokens=sc,
                        tokens_saved=opt_report.tokens_saved if idx_sub == 0 else 0,
                        cache_hit=False,
                    )
                    total_usd += ci["cost_usd"]
                    total_thb += ci["cost_thb"]
                    total_saved_usd += ci["cost_saved_usd"]
                    last_cost = ci
                p_toks = total_p
                c_toks = total_c
                cost_info = {
                    **last_cost,
                    "cost_usd": round(total_usd, 8),
                    "cost_thb": round(total_thb, 6),
                    "cost_saved_usd": round(total_saved_usd, 8),
                }
            else:
                cost_info = self.broker.record_usage(
                    ctx=ctx,
                    provider=provider_used,
                    model=model_used,
                    prompt_tokens=p_toks,
                    completion_tokens=c_toks,
                    tokens_saved=opt_report.tokens_saved,
                    cache_hit=False,
                )

            ens_agr = prov_res.ensemble_report.get("agreement_score") if prov_res.ensemble_report else None
            quality_score = self.monitor.evaluate_response_quality(
                answer,
                opt_report.optimized_rag_chunks,
                ensemble_agreement=ens_agr,
            )
            if prov_res.ensemble_report and prov_res.ensemble_report.get("divergence_warning"):
                all_warnings.append(f"ENSEMBLE_LOW_AGREEMENT:{ens_agr}")
            if prov_res.degraded:
                all_warnings.append(f"GRACEFUL_DEGRADATION:{prov_res.degradation_mode}")

            resilience_info = {
                "routing_strategy": effective_strategy,
                "degraded": prov_res.degraded,
                "degradation_mode": prov_res.degradation_mode,
                "fallback_attempts": prov_res.fallback_attempts,
                "ensemble": prov_res.ensemble_report,
            }

        p_toks += extra_repair_tokens_p
        c_toks += extra_repair_tokens_c
        if extra_repair_cost_info:
            cost_info["cost_usd"] = round(cost_info["cost_usd"] + extra_repair_cost_info["cost_usd"], 8)
            cost_info["cost_thb"] = round(cost_info["cost_thb"] + extra_repair_cost_info["cost_thb"], 6)

        fallback_used = any(a.get("status") != "ok" for a in resilience_info.get("fallback_attempts", []))
        ens_rep = resilience_info.get("ensemble")
        if not cache_hit:
            eff_cost_total = float(cost_info["cost_usd"])
            eff_opt_saved = float(cost_info.get("cost_saved_usd", 0.0))
            turn_lat_ms = round((time.perf_counter() - t0) * 1000, 2)
            first_pass_ok = (
                quality_gate_res["verdict"] == "PASS"
                and int(quality_gate_res.get("repair_attempts", 0)) == 0
                and not resilience_info["degraded"]
            )
            repaired_flag = int(quality_gate_res.get("repair_attempts", 0)) > 0
            tier_used = prov_res.tier if prov_res.tier in ("tier1", "tier2") else ("tier1" if requires_th else "tier2")
            val_rec = self.value_engine.record_outcome(
                ou_id=ou_id,
                model=model_used,
                provider=provider_used,
                tier=tier_used,
                task_complexity=opt_report.task_complexity,
                quality_score=float(quality_score),
                groundedness_score=float(quality_gate_res["groundedness_score"]),
                first_pass_ok=first_pass_ok,
                repaired=repaired_flag,
                succeeded=(not bool(resilience_info["degraded"])),
                latency_ms=turn_lat_ms,
                prompt_tokens=p_toks,
                completion_tokens=c_toks,
                effective_cost_usd=eff_cost_total,
                optimizer_savings_usd=eff_opt_saved,
                routing_objective=effective_objective,
                event_id=turn_event_id,
                function_name=effective_function,
                user_id=user_id,
            )
            rdec = prov_res.routing_decision or {}
            prof_used = (live_value_profiles or {}).get(model_used) or {}
            value_routing_telemetry = {
                "objective": str(rdec.get("routing_objective", effective_objective)),
                "selected_model": model_used,
                "composite_performance": float(rdec.get("composite_performance", prof_used.get("composite_performance", quality_score))),
                "value_per_dollar": float(rdec.get("value_per_dollar", prof_used.get("value_per_dollar", 0.0))),
                "pareto_status": str(rdec.get("pareto_status", prof_used.get("pareto_status", "PARETO_OPTIMAL"))),
                "baseline_model": val_rec["baseline_model"],
                "baseline_cost_usd": val_rec["baseline_cost_usd"],
                "routing_savings_usd": val_rec["routing_savings_usd"],
                "routing_savings_thb": val_rec["routing_savings_thb"],
                "value_multiplier_vs_baseline": val_rec["value_multiplier_vs_baseline"],
            }

        self.monitor.record_request_outcome(
            ou_id=ou_id,
            action="ALLOWED",
            model=model_used,
            degraded=bool(resilience_info["degraded"]),
            fallback_used=fallback_used,
            cache_hit=bool(cache_hit),
            cost_usd=cost_info["cost_usd"],
            tokens_saved=opt_report.tokens_saved,
            ensemble_used=ens_rep is not None,
            ensemble_agreement=ens_rep.get("agreement_score") if ens_rep else None,
            quality_score=quality_score,
        )
        self.monitor.record_quality_outcome(
            verdict=str(quality_gate_res["verdict"]),
            groundedness_score=float(quality_gate_res["groundedness_score"]),
            invalid_citations_count=len(quality_gate_res.get("invalid_citations") or []),
        )

        # Log CCA Section 26 hash-chained traffic record
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        if td_ids and "CCA_2560_SEC_15_RAG_FILTERED" not in statutes_triggered:
            statutes_triggered.append("CCA_2560_SEC_15_RAG_FILTERED")
        if resilience_info["degraded"] and "RESILIENCE_DEGRADED_CONTINUITY" not in statutes_triggered:
            statutes_triggered.append("RESILIENCE_DEGRADED_CONTINUITY")

        quality_telemetry = {
            "verdict": quality_gate_res["verdict"],
            "mode": quality_gate_res["mode"],
            "groundedness_score": quality_gate_res["groundedness_score"],
            "citation_coverage": quality_gate_res["citation_coverage"],
            "numeric_fidelity": quality_gate_res["numeric_fidelity"],
            "invalid_citations": quality_gate_res["invalid_citations"],
            "unsupported_claims": quality_gate_res["unsupported_claims"],
            "unverified_numbers": quality_gate_res["unverified_numbers"],
            "schema_valid": quality_gate_res["schema_valid"],
            "missing_schema_keys": quality_gate_res["missing_schema_keys"],
            "repair_attempts": quality_gate_res["repair_attempts"],
            "template_id": rendered_ctx["template_id"],
            "template_version": rendered_ctx["template_version"],
            "template_sha256": rendered_ctx["template_sha256"],
            "citations": quality_gate_res["citations"],
        }

        evt_metadata = threat_res.audit_metadata()
        evt_metadata["resilience"] = resilience_info
        evt_metadata["value_routing"] = {
            "objective": value_routing_telemetry["objective"],
            "selected_model": value_routing_telemetry["selected_model"],
            "pareto_status": value_routing_telemetry["pareto_status"],
            "routing_savings_usd": value_routing_telemetry["routing_savings_usd"],
            "value_multiplier_vs_baseline": value_routing_telemetry["value_multiplier_vs_baseline"],
        }
        evt_metadata["quality"] = {
            "verdict": quality_telemetry["verdict"],
            "mode": quality_telemetry["mode"],
            "groundedness_score": quality_telemetry["groundedness_score"],
            "citation_coverage": quality_telemetry["citation_coverage"],
            "numeric_fidelity": quality_telemetry["numeric_fidelity"],
            "invalid_citations_count": len(quality_telemetry["invalid_citations"]),
            "repair_attempts": quality_telemetry["repair_attempts"],
            "template_id": quality_telemetry["template_id"],
            "template_sha256": quality_telemetry["template_sha256"],
            "citations_count": len(quality_telemetry["citations"]),
        }

        evt_metadata["input_quality"] = input_quality_report
        evt_metadata["function_name"] = effective_function
        evt_metadata.update(
            self._prepare_and_store_forensic(
                event_id=turn_event_id,
                ou_id=ou_id,
                user_id=user_id,
                raw_prompt=raw_prompt_join,
                raw_output=answer,
                resolved_model_version=model_used if cache_hit else (prov_res.resolved_model_version or model_used),
                system_fingerprint="cache_hit" if cache_hit else prov_res.system_fingerprint,
                provider_region="local-cache" if cache_hit else prov_res.provider_region,
                cross_border_transfer=False if cache_hit else prov_res.cross_border_transfer,
                rag_chunks=opt_report.optimized_rag_chunks,
                custom_pii=custom_pii,
                aliases=active_aliases,
                retention_days=retention_days,
            )
        )
        evt = self.audit.log_event(
            user_id=user_id,
            ou_id=ou_id,
            key_prefix=ctx.key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            action="ALLOWED",
            statutes=statutes_triggered,
            pii_summary=pii_findings_summary,
            provider=provider_used,
            model=model_used,
            prompt_tokens=p_toks,
            completion_tokens=c_toks,
            cost_usd=cost_info["cost_usd"],
            latency_ms=latency_ms,
            retention_days=retention_days,
            metadata=evt_metadata,
            event_id=turn_event_id,
        )

        last_sanitized_prompt = next((m["content"] for m in reversed(opt_report.optimized_messages) if m["role"] == "user"), "")
        active_alarms = self.store.list_alarms(status="active", limit=20)

        # Optional OpenAI `tools` / `tool_choice` MCP policy enforcement
        emitted_tool_calls: List[Dict[str, Any]] = []
        mcp_tool_checks: List[Dict[str, Any]] = []
        finish_reason = "stop"
        if not cache_hit and (getattr(prov_res, "tool_calls", None)):
            allowed_calls: List[Dict[str, Any]] = []
            for tc in prov_res.tool_calls:
                fn = tc.get("function") or {}
                raw_name = str(fn.get("name") or tc.get("name") or "")
                if "__" in raw_name:
                    srv, tname = raw_name.split("__", 1)
                else:
                    srv, tname = str(tc.get("server_name") or "openai_tools"), raw_name
                raw_args = fn.get("arguments", tc.get("arguments", {}))
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {"_raw": raw_args}
                elif isinstance(raw_args, dict):
                    parsed_args = raw_args
                else:
                    parsed_args = {}
                dec = self.mcp_guard.authorize_tool_call(
                    ctx=ctx,
                    server_name=srv,
                    tool_name=tname,
                    arguments=parsed_args,
                    approval_id=None,  # Never accept model-supplied HITL approval IDs
                    claimed_roles=None,  # Never trust caller-provided roles
                    source_ip=source_ip,
                    endpoint=endpoint,
                )
                mcp_tool_checks.append(dec.to_dict())
                if dec.allowed:
                    clean_tc = {
                        "id": str(tc.get("id") or f"call_{uuid.uuid4().hex[:10]}"),
                        "type": "function",
                        "function": {
                            "name": raw_name,
                            "arguments": json.dumps(dec.sanitized_arguments, ensure_ascii=False),
                        },
                    }
                    allowed_calls.append(clean_tc)
                elif dec.decision == "pending_approval":
                    answer = (
                        f"Tool call '{raw_name}' requires Human-in-the-Loop approval "
                        f"(approval_id={dec.approval_id})."
                    )
                else:
                    all_warnings.append(f"MCP_TOOL_BLOCKED:{raw_name}")
                    if "OWASP_LLM06_EXCESSIVE_AGENCY" not in statutes_triggered:
                        statutes_triggered.append("OWASP_LLM06_EXCESSIVE_AGENCY")
            if allowed_calls:
                emitted_tool_calls = allowed_calls
                finish_reason = "tool_calls"

        # Rehydrate alias tokens for authenticated caller AFTER outbound screening & audit persistence
        caller_answer = rehydrate_entity_aliases(answer, rehydrate_map) if rehydrate_map else answer
        assistant_msg: Dict[str, Any] = {"role": "assistant", "content": caller_answer}
        if emitted_tool_calls:
            assistant_msg["tool_calls"] = emitted_tool_calls

        gov_payload: Dict[str, Any] = {
            "action": "ALLOWED",
            "event_id": evt["event_id"],
            "user_id": user_id,
            "ou_id": ou_id,
            "provider": provider_used,
            "residency": residency,
            "pii_findings": pii_findings_summary,
            "aliases_applied_count": aliases_applied_count,
            "privacy_egress": caller_privacy_egress_summary(ou_id, eff_privacy),
            "statutes_triggered": statutes_triggered,
            "warnings": all_warnings,
            "policy_bundle": policy_bundle_info,
            "resilience": resilience_info,
            "value_routing": value_routing_telemetry,
            "quality": quality_telemetry,
            "input_quality": input_quality_report,
            "function_name": effective_function,
            "observability": {
                "quality_score": quality_score,
                "active_alarms_count": len(active_alarms),
            },
            "sanitized_prompt": last_sanitized_prompt,
            "takedown_suppressed_ids": td_ids,
            "finops": cost_info,
            "optimization": {
                "original_tokens": opt_report.original_tokens,
                "optimized_tokens": opt_report.optimized_tokens,
                "tokens_saved": opt_report.tokens_saved,
                "savings_pct": opt_report.savings_pct,
                "cache_hit": opt_report.cache_hit,
                "prompt_cache_checkpoint": opt_report.prompt_cache_checkpoint,
                "task_complexity": opt_report.task_complexity,
                "techniques_applied": opt_report.techniques_applied,
            },
            "audit_chain": {
                "record_hash": evt["record_hash"],
                "retention_until": evt["retention_until"],
            },
            "latency_ms": latency_ms,
        }
        if mcp_tool_checks:
            gov_payload["mcp_tool_checks"] = mcp_tool_checks
        if tools:
            gov_payload["tools_declared_count"] = len(tools)

        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "model": model_used,
            "choices": [{"index": 0, "message": assistant_msg, "finish_reason": finish_reason}],
            "usage": {
                "prompt_tokens": p_toks,
                "completion_tokens": c_toks,
                "total_tokens": p_toks + c_toks,
            },
            "governance": gov_payload,
        }

    def _preflight_screen_inbound(
        self,
        *,
        messages: List[Dict[str, str]],
        system_prompt: str,
        rag_chunks: Optional[List[Dict[str, Any]]],
        compliance_policy: Dict[str, Any],
        threat_packs_policy: Dict[str, Any],
        custom_bl: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Canonical inbound security pre-flight shared by `process_chat`, `aprocess_chat`,
        and `stream_chat` to guarantee sync/async/streaming parity (F-01 / RT-1 / OWASP LLM01).
        """
        notices = self.store.list_takedown_notices(active_only=True)
        latest_user_msg = next(
            (str(m.get("content", "")) for m in reversed(messages) if m.get("role") == "user"),
            "",
        )
        td_prompt_blocked, safe_rag_chunks, td_ids = apply_takedown_filter(
            user_text=latest_user_msg,
            rag_chunks=rag_chunks,
            takedown_notices=notices,
            enabled=compliance_policy.get("cca_2560_notice_takedown_s15", True),
        )

        # Screen all non-assistant turns (user, system, tool) + system_prompt + filtered RAG chunks
        parts: List[str] = [
            str(m.get("content", ""))
            for m in messages
            if m.get("role") != "assistant" and m.get("content")
        ]
        if system_prompt:
            parts.append(str(system_prompt))
        parts.extend(
            str(c.get("content", ""))
            for c in safe_rag_chunks
            if isinstance(c, dict) and c.get("content")
        )
        combined_inbound_text = "\n".join(parts)

        inj_res = check_injection_and_blacklist(combined_inbound_text, compliance_policy, custom_bl)
        law_res = screen_thai_compliance(combined_inbound_text, compliance_policy)
        if threat_packs_policy.get("enforce_inbound", True):
            threat_res = self.threat_packs.screen(combined_inbound_text, threat_packs_policy)
        else:
            threat_res = ThreatPackResult(
                bundle_version=self.threat_packs.bundle_version,
                bundle_sha256=self.threat_packs.bundle_sha256,
                pack_versions=self.threat_packs.pack_versions_map(),
            )

        return {
            "td_prompt_blocked": td_prompt_blocked,
            "safe_rag_chunks": safe_rag_chunks,
            "td_ids": td_ids,
            "combined_inbound_text": combined_inbound_text,
            "inj_res": inj_res,
            "law_res": law_res,
            "threat_res": threat_res,
            "blocked": bool(td_prompt_blocked or inj_res.blocked or law_res.blocked or threat_res.blocked),
        }

    async def aprocess_chat(
        self,
        authorization_header: str,
        messages: List[Dict[str, str]],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Non-blocking async entry point leveraging `aroute_and_invoke` for concurrent I/O."""
        # If provider_invoker is a coroutine function, run the upstream call natively async
        import inspect

        if inspect.iscoroutinefunction(self.provider_invoker):
            system_prompt = str(kwargs.get("system_prompt") or "")
            rag_chunks = kwargs.get("rag_chunks")
            user_text = "\n".join(str(m.get("content", "")) for m in messages) + "\n" + system_prompt
            try:
                ctx = self.broker.authenticate_key(authorization_header)
            except KeySuspendedError as exc:
                raise GatewayPipelineError(403, str(exc))
            if not ctx:
                raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

            # Full pre-flight quota + custom PII + CCA Sec. 15 takedown + injection + compliance + threat-pack gate
            est_in = estimate_tokens(user_text)
            q_res = self.broker.check_preflight_quota(
                ctx, requested_model=str(kwargs.get("requested_model") or "auto"), estimated_prompt_tokens=est_in
            )
            custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
            custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)
            comp_pol = self.store.get_policy("compliance_policy")
            tp_pol = self.store.get_policy("threat_packs_policy")
            pre = self._preflight_screen_inbound(
                messages=messages,
                system_prompt=system_prompt,
                rag_chunks=rag_chunks,
                compliance_policy=comp_pol,
                threat_packs_policy=tp_pol,
                custom_bl=custom_bl,
            )
            pii_res = scan_and_protect_pii(
                pre["combined_inbound_text"] if pre["combined_inbound_text"] else user_text,
                self.store.get_policy("pii_policy"),
                custom_rules=custom_pii,
            )
            if (not q_res.allowed) or pii_res.blocked or pre["blocked"]:
                return await asyncio.to_thread(
                    self.process_chat,
                    authorization_header=authorization_header,
                    messages=messages,
                    **kwargs,
                )

            user_only_pii = scan_and_protect_pii(user_text, self.store.get_policy("pii_policy"), custom_rules=custom_pii)
            async_aliases = self.store.list_entity_aliases(ou_id=ctx.ou["ou_id"], enabled_only=True, include_global=True)
            async_prompt_text = apply_entity_aliases(user_only_pii.transformed_text, async_aliases).transformed_text if async_aliases else user_only_pii.transformed_text
            async_sys_text = apply_entity_aliases(system_prompt, async_aliases).transformed_text if (async_aliases and system_prompt) else system_prompt
            eff_privacy_async = resolve_effective_privacy_egress(self.store.get_policy("privacy_egress"))
            prov_res = await aroute_and_invoke(
                messages=[{"role": "user", "content": async_prompt_text}],
                system_prompt=async_sys_text,
                requested_model=str(kwargs.get("requested_model") or "auto"),
                requires_thailand_residency=pii_res.requires_thailand_residency,
                classification=str(kwargs.get("classification") or "general"),
                temperature=float(kwargs.get("temperature", 0.2)),
                max_tokens=int(kwargs.get("max_tokens", 700)),
                custom_invoker=self.provider_invoker,
                pricing=self.pricing,
                resilience_policy=self.store.get_policy("resilience_policy"),
                circuit_breakers=self.circuit_breakers,
                health_adjuster=self.health_adjuster,
                monitor=self.monitor,
                value_routing_policy=self.value_engine.get_policy(),
                routing_objective=kwargs.get("routing_objective"),
                privacy_egress=eff_privacy_async,
            )
            # Never mutate self.provider_invoker under concurrency — run post-processing on a lightweight view
            scoped = object.__new__(GatewayPipeline)
            scoped.__dict__.update(self.__dict__)
            scoped.provider_invoker = lambda *a, **kw: prov_res
            return scoped.process_chat(
                authorization_header=authorization_header,
                messages=messages,
                **kwargs,
            )

        return await asyncio.to_thread(
            self.process_chat,
            authorization_header=authorization_header,
            messages=messages,
            **kwargs,
        )

    def stream_chat(
        self,
        authorization_header: str,
        messages: List[Dict[str, str]],
        chunk_size: int = 24,
        window_chars: int = 96,
        overlap_chars: int = 32,
        **kwargs: Any,
    ) -> Iterator[Dict[str, Any]]:
        """
        OpenAI-compatible SSE chunk generator guarded by `SafetyLookaheadStreamer`.
        Screens streamed deltas *before* emitting bytes and settles FinOps, CCA Sec. 26
        audit log, and `ModelValueEngine` telemetry deterministically on completion/abort.
        """
        t0 = time.perf_counter()
        stream_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        try:
            ctx = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        system_prompt = str(kwargs.get("system_prompt") or "")
        rag_chunks = kwargs.get("rag_chunks")
        all_input_text = "\n".join(str(m.get("content", "")) for m in messages) + "\n" + system_prompt
        comp_pol = self.store.get_policy("compliance_policy")
        pii_pol = self.store.get_policy("pii_policy")
        tp_pol = self.store.get_policy("threat_packs_policy")
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)
        retention_days = int(comp_pol.get("traffic_log_retention_days", 90))
        requested_model = str(kwargs.get("requested_model") or "auto")
        endpoint = str(kwargs.get("endpoint") or "/v1/chat/completions")
        source_ip = str(kwargs.get("source_ip") or "127.0.0.1")

        # Pre-flight quota/RPM check (no bypass via stream=true)
        q_res = self.broker.check_preflight_quota(
            ctx, requested_model=requested_model, estimated_prompt_tokens=estimate_tokens(all_input_text)
        )
        if not q_res.allowed:
            raise GatewayPipelineError(q_res.status_code, q_res.reason)

        # Unified inbound pre-flight screen (CCA Sec. 15 takedown + all turns + system_prompt + rag_chunks)
        pre = self._preflight_screen_inbound(
            messages=messages,
            system_prompt=system_prompt,
            rag_chunks=rag_chunks,
            compliance_policy=comp_pol,
            threat_packs_policy=tp_pol,
            custom_bl=custom_bl,
        )
        pre_pii = scan_and_protect_pii(
            pre["combined_inbound_text"] if pre["combined_inbound_text"] else all_input_text,
            pii_pol,
            custom_rules=custom_pii,
        )
        if pre_pii.blocked or pre["blocked"]:
            blocked_res = self.process_chat(authorization_header=authorization_header, messages=messages, **kwargs)
            yield {
                "id": stream_id,
                "object": "chat.completion.chunk",
                "model": blocked_res["model"],
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": blocked_res["choices"][0]["message"]["content"]},
                        "finish_reason": "content_filter",
                    }
                ],
                "governance": blocked_res["governance"],
            }
            return

        user_only_pii = scan_and_protect_pii(all_input_text, pii_pol, custom_rules=custom_pii)
        stream_aliases = self.store.list_entity_aliases(ou_id=ctx.ou["ou_id"], enabled_only=True, include_global=True)
        stream_aliases_count = 0
        stream_rehydrate_map: Dict[str, str] = {}
        stream_prompt_text = user_only_pii.transformed_text
        stream_sys_text = system_prompt
        if stream_aliases:
            ar_st = apply_entity_aliases(stream_prompt_text, stream_aliases)
            stream_prompt_text = ar_st.transformed_text
            stream_aliases_count += ar_st.applied_count
            stream_rehydrate_map.update(ar_st.rehydrate_map)
            if stream_sys_text:
                ar_sy = apply_entity_aliases(stream_sys_text, stream_aliases)
                stream_sys_text = ar_sy.transformed_text
                stream_aliases_count += ar_sy.applied_count
                stream_rehydrate_map.update(ar_sy.rehydrate_map)
        eff_privacy_stream = resolve_effective_privacy_egress(self.store.get_policy("privacy_egress"))
        iq_pol = self.store.get_policy("input_quality_policy")
        cleaned_stream_msgs, _, stream_iq_report = self.input_quality.process_messages_and_chunks(
            messages=[{"role": "user", "content": stream_prompt_text}],
            rag_chunks=None,
            policy=iq_pol,
        )
        # Invoke upstream model (in simulated/non-streaming adapters we chunk the output through the lookahead buffer)
        prov_res = route_and_invoke(
            messages=cleaned_stream_msgs,
            system_prompt=stream_sys_text,
            requested_model=requested_model,
            requires_thailand_residency=pre_pii.requires_thailand_residency,
            classification=str(kwargs.get("classification") or "general"),
            temperature=float(kwargs.get("temperature", 0.2)),
            max_tokens=int(kwargs.get("max_tokens", 700)),
            custom_invoker=self.provider_invoker,
            pricing=self.pricing,
            resilience_policy=self.store.get_policy("resilience_policy"),
            circuit_breakers=self.circuit_breakers,
            health_adjuster=self.health_adjuster,
            monitor=self.monitor,
            value_routing_policy=self.value_engine.get_policy(),
            routing_objective=kwargs.get("routing_objective"),
            privacy_egress=eff_privacy_stream,
        )

        guard = SafetyLookaheadStreamer(
            pii_policy=pii_pol,
            compliance_policy=comp_pol,
            custom_pii_rules=custom_pii,
            custom_blacklist=custom_bl,
            threat_packs=self.threat_packs,
            threat_packs_policy=tp_pol,
            rehydrate_map=stream_rehydrate_map,
            window_chars=window_chars,
            overlap_chars=overlap_chars,
        )
        raw_text = prov_res.answer or ""
        halted = False
        block_reason = ""
        step = max(8, int(chunk_size))
        emitted_any = False

        try:
            for idx in range(0, len(raw_text), step):
                dec = guard.feed(raw_text[idx : idx + step])
                if dec.blocked:
                    halted = True
                    block_reason = dec.block_reason
                    yield {
                        "id": stream_id,
                        "object": "chat.completion.chunk",
                        "model": prov_res.model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": f"\n[STREAM BLOCKED: {block_reason}]"},
                                "finish_reason": "content_filter",
                            }
                        ],
                    }
                    return
                if dec.emit_text:
                    delta_obj: Dict[str, Any] = {"content": dec.emit_text}
                    if not emitted_any:
                        delta_obj["role"] = "assistant"
                    emitted_any = True
                    yield {
                        "id": stream_id,
                        "object": "chat.completion.chunk",
                        "model": prov_res.model,
                        "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                    }

            tail = guard.flush()
            if tail.blocked:
                halted = True
                block_reason = tail.block_reason
                yield {
                    "id": stream_id,
                    "object": "chat.completion.chunk",
                    "model": prov_res.model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": f"\n[STREAM BLOCKED: {block_reason}]"},
                            "finish_reason": "content_filter",
                        }
                    ],
                }
                return
            if tail.emit_text:
                delta_obj = {"content": tail.emit_text}
                if not emitted_any:
                    delta_obj["role"] = "assistant"
                yield {
                    "id": stream_id,
                    "object": "chat.completion.chunk",
                    "model": prov_res.model,
                    "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                }

            yield {
                "id": stream_id,
                "object": "chat.completion.chunk",
                "model": prov_res.model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                "governance": {
                    "input_quality": stream_iq_report,
                    "aliases_applied_count": stream_aliases_count,
                    "privacy_egress": caller_privacy_egress_summary(ctx.ou["ou_id"], eff_privacy_stream),
                },
            }
        finally:
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            cost_info = self.broker.record_usage(
                ctx=ctx,
                provider=prov_res.provider,
                model=prov_res.model,
                prompt_tokens=prov_res.prompt_tokens,
                completion_tokens=prov_res.completion_tokens,
                tokens_saved=0,
                cache_hit=False,
            )
            action = "BLOCKED_OUTPUT_COMPLIANCE" if halted else "ALLOWED"
            stream_event_id = f"evt-{uuid.uuid4().hex[:16]}"
            stream_meta: Dict[str, Any] = {
                "stream": True,
                "halted_mid_stream": halted,
                "block_reason": block_reason,
                "input_quality": stream_iq_report,
            }
            stream_meta.update(
                self._prepare_and_store_forensic(
                    event_id=stream_event_id,
                    ou_id=ctx.ou["ou_id"],
                    user_id=ctx.user["user_id"],
                    raw_prompt=all_input_text,
                    raw_output="[OUTPUT_SUPPRESSED_BY_STREAM_GUARD]" if halted else raw_text,
                    resolved_model_version=prov_res.resolved_model_version or prov_res.model,
                    system_fingerprint=prov_res.system_fingerprint,
                    provider_region=prov_res.provider_region,
                    cross_border_transfer=prov_res.cross_border_transfer,
                    rag_chunks=rag_chunks,
                    custom_pii=custom_pii,
                    aliases=stream_aliases,
                    retention_days=retention_days,
                )
            )
            evt = self.audit.log_event(
                user_id=ctx.user["user_id"],
                ou_id=ctx.ou["ou_id"],
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action=action,
                statutes=guard.statutes,
                pii_summary=guard.findings,
                provider=prov_res.provider,
                model=prov_res.model,
                prompt_tokens=prov_res.prompt_tokens,
                completion_tokens=prov_res.completion_tokens,
                cost_usd=cost_info["cost_usd"],
                latency_ms=lat_ms,
                retention_days=retention_days,
                metadata=stream_meta,
                event_id=stream_event_id,
            )
            self.value_engine.record_outcome(
                ou_id=ctx.ou["ou_id"],
                model=prov_res.model,
                provider=prov_res.provider,
                tier=prov_res.tier if prov_res.tier in ("tier1", "tier2") else "tier1",
                task_complexity="standard",
                quality_score=0.0 if halted else 0.88,
                groundedness_score=0.0 if halted else 0.88,
                first_pass_ok=not halted,
                repaired=False,
                succeeded=not halted,
                latency_ms=lat_ms,
                prompt_tokens=prov_res.prompt_tokens,
                completion_tokens=prov_res.completion_tokens,
                effective_cost_usd=float(cost_info["cost_usd"]),
                optimizer_savings_usd=0.0,
                routing_objective=str(kwargs.get("routing_objective") or "balanced_value"),
            )
            self.monitor.record_request_outcome(
                ou_id=ctx.ou["ou_id"],
                action=action,
                model=prov_res.model,
                degraded=False,
                fallback_used=False,
                cache_hit=False,
                cost_usd=cost_info["cost_usd"],
                tokens_saved=0,
                ensemble_used=False,
                ensemble_agreement=None,
                quality_score=0.0 if halted else 0.88,
            )
            if halted:
                self.remediation.handle_violation(
                    event=evt,
                    action=action,
                    statutes=guard.statutes,
                    reason=block_reason,
                    user_id=ctx.user["user_id"],
                    ou_id=ctx.ou["ou_id"],
                    key_id=ctx.key_id,
                    key_prefix=ctx.key_prefix,
                    endpoint=endpoint,
                )

    def process_embeddings(
        self,
        authorization_header: str,
        inputs: List[str],
        model: str = "thai-embed-384-local",
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/embeddings",
    ) -> Dict[str, Any]:
        """OpenAI-compatible 100% Thailand-resident 384-dim embeddings with PDPA & CCA guardrails."""
        t0 = time.perf_counter()
        try:
            ctx = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        if not inputs:
            raise GatewayPipelineError(400, "Embedding input list cannot be empty")

        comp_pol = self.store.get_policy("compliance_policy")
        pii_pol = self.store.get_policy("pii_policy")
        custom_pii = self.store.list_custom_pii_rules()
        retention_days = int(comp_pol.get("traffic_log_retention_days", 90))
        est_tokens = sum(estimate_tokens(t) for t in inputs)

        quota_res = self.broker.check_preflight_quota(ctx, requested_model=model, estimated_prompt_tokens=est_tokens)
        if not quota_res.allowed:
            raise GatewayPipelineError(quota_res.status_code, quota_res.reason)

        vectors: List[Dict[str, Any]] = []
        pii_summary: List[Dict[str, Any]] = []
        for idx, raw in enumerate(inputs):
            pii = scan_and_protect_pii(raw, pii_pol, custom_rules=custom_pii)
            comp = screen_thai_compliance(pii.transformed_text, comp_pol)
            if pii.blocked or comp.blocked:
                statutes = list(comp.statutes_triggered) + (["THAI_PDPA_PII_POLICY"] if pii.blocked else [])
                lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                emb_blk_id = f"evt-{uuid.uuid4().hex[:16]}"
                emb_blk_meta = self._prepare_and_store_forensic(
                    event_id=emb_blk_id,
                    ou_id=ctx.ou["ou_id"],
                    user_id=ctx.user["user_id"],
                    raw_prompt=raw,
                    resolved_model_version=model,
                    provider_region="local",
                    cross_border_transfer=False,
                    custom_pii=custom_pii,
                    retention_days=retention_days,
                )
                self.audit.log_event(
                    user_id=ctx.user["user_id"],
                    ou_id=ctx.ou["ou_id"],
                    key_prefix=ctx.key_prefix,
                    source_ip=source_ip,
                    endpoint=endpoint,
                    action="BLOCKED_COMPLIANCE" if comp.blocked else "BLOCKED_PII",
                    statutes=statutes,
                    pii_summary=[{"category": f.category, "action": f.action, "count": f.count} for f in pii.findings],
                    provider="Thai Local Embeddings",
                    model=model,
                    prompt_tokens=0,
                    completion_tokens=0,
                    cost_usd=0.0,
                    latency_ms=lat_ms,
                    retention_days=retention_days,
                    metadata=emb_blk_meta,
                    event_id=emb_blk_id,
                )
                raise GatewayPipelineError(400, f"Embedding input blocked by gateway policy ({', '.join(statutes)})")
            for f in pii.findings:
                pii_summary.append({"category": f.category, "action": f.action, "count": f.count})
            vectors.append({"object": "embedding", "index": idx, "embedding": _embed_384(pii.transformed_text)})

        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        cost_info = self.broker.record_usage(
            ctx=ctx,
            provider="Thai Local Embeddings (In-VPC)",
            model=model,
            prompt_tokens=est_tokens,
            completion_tokens=0,
            tokens_saved=0,
            cache_hit=False,
        )
        emb_evt_id = f"evt-{uuid.uuid4().hex[:16]}"
        emb_meta = self._prepare_and_store_forensic(
            event_id=emb_evt_id,
            ou_id=ctx.ou["ou_id"],
            user_id=ctx.user["user_id"],
            raw_prompt="\n".join(inputs),
            resolved_model_version=model,
            provider_region="local",
            cross_border_transfer=False,
            custom_pii=custom_pii,
            retention_days=retention_days,
        )
        evt = self.audit.log_event(
            user_id=ctx.user["user_id"],
            ou_id=ctx.ou["ou_id"],
            key_prefix=ctx.key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            action="ALLOWED",
            statutes=[],
            pii_summary=pii_summary,
            provider="Thai Local Embeddings (In-VPC)",
            model=model,
            prompt_tokens=est_tokens,
            completion_tokens=0,
            cost_usd=cost_info["cost_usd"],
            latency_ms=lat_ms,
            retention_days=retention_days,
            metadata=emb_meta,
            event_id=emb_evt_id,
        )
        return {
            "object": "list",
            "model": model,
            "data": vectors,
            "usage": {"prompt_tokens": est_tokens, "total_tokens": est_tokens},
            "governance": {
                "action": "ALLOWED",
                "event_id": evt["event_id"],
                "residency": "100% Thailand In-VPC Local Embeddings",
                "pii_findings": pii_summary,
                "audit_chain": {"record_hash": evt["record_hash"]},
                "latency_ms": lat_ms,
            },
        }

    @staticmethod
    def _blocked_response(
        event: Dict[str, Any],
        reason: str,
        statutes: List[str],
        pii_summary: Optional[List[Dict[str, Any]]] = None,
        warnings: Optional[List[str]] = None,
        policy_bundle: Optional[Dict[str, Any]] = None,
        remediation: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        gov: Dict[str, Any] = {
            "action": event["action"],
            "event_id": event["event_id"],
            "user_id": event["user_id"],
            "ou_id": event["ou_id"],
            "provider": event["provider"],
            "residency": "AWS Thailand In-VPC (Blocked Pre-Egress)",
            "pii_findings": pii_summary or [],
            "statutes_triggered": statutes,
            "warnings": warnings or [],
            "reason": reason,
            "policy_bundle": policy_bundle or {},
            "audit_chain": {
                "record_hash": event["record_hash"],
                "retention_until": event["retention_until"],
            },
            "latency_ms": event["latency_ms"],
        }
        if remediation is not None:
            gov["remediation"] = remediation
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "model": event["model"],
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": f"⚠️ Request blocked by Thai Enterprise AI Security & Compliance Gateway.\nReason: {reason}",
                    },
                    "finish_reason": "content_filter",
                }
            ],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "governance": gov,
        }

    def authorize_mcp_tool(
        self,
        authorization_header: str,
        server_name: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        claimed_roles: Optional[List[str]] = None,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/mcp/authorize",
    ) -> Dict[str, Any]:
        """Authenticate virtual key and evaluate MCP tool policy (RBAC, DLP/injection, HITL)."""
        try:
            ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")
        decision = self.mcp_guard.authorize_tool_call(
            ctx=ctx,
            server_name=server_name,
            tool_name=tool_name,
            arguments=arguments or {},
            approval_id=approval_id,
            claimed_roles=claimed_roles,
            source_ip=source_ip,
            endpoint=endpoint,
        )
        return decision.to_dict()

    def call_mcp_tool(
        self,
        authorization_header: str,
        server_name: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        approval_id: Optional[str] = None,
        claimed_roles: Optional[List[str]] = None,
        simulated_output: Any = None,
        enforce_simulation_gate: bool = False,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/mcp/tools/call",
    ) -> Dict[str, Any]:
        """Authorize, execute (when allowed), inspect output, and SHA-256 log an MCP tool invocation."""
        try:
            ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        if simulated_output is not None and enforce_simulation_gate and not is_mcp_simulation_allowed():
            raise GatewayPipelineError(
                403,
                "simulated_output is disabled when GATEWAY_ALLOW_MCP_SIMULATION=false",
            )

        decision = self.mcp_guard.authorize_tool_call(
            ctx=ctx,
            server_name=server_name,
            tool_name=tool_name,
            arguments=arguments or {},
            approval_id=approval_id,
            claimed_roles=claimed_roles,
            source_ip=source_ip,
            endpoint=endpoint,
        )
        payload = decision.to_dict()
        if not decision.allowed:
            payload["executed"] = False
            payload["output"] = None
            payload["response_inspection"] = None
            return payload

        if decision.approval_id:
            consumed = self.mcp_guard.consume_approval(
                approval_id=decision.approval_id,
                ctx=ctx,
                decision=decision,
                source_ip=source_ip,
                endpoint=endpoint,
            )
            if not consumed:
                payload["decision"] = "deny"
                payload["allowed"] = False
                payload["reason"] = f"HITL approval '{decision.approval_id}' was already consumed or is no longer valid"
                payload["statutes_triggered"] = ["MCP_HITL_ALREADY_CONSUMED", "OWASP_LLM06_EXCESSIVE_AGENCY"]
                payload["executed"] = False
                payload["output"] = None
                payload["response_inspection"] = None
                return payload
            payload["approval_consumed"] = True
            payload["consumed_at"] = consumed.get("consumed_at")

        raw_output = self.mcp_guard.execute_demo_tool(
            server_name=server_name,
            tool_name=tool_name,
            sanitized_arguments=decision.sanitized_arguments,
            simulated_output=simulated_output,
        )
        resp_insp = self.mcp_guard.inspect_tool_response(
            server_name=server_name,
            tool_name=tool_name,
            output=raw_output,
            ctx=ctx,
            risk_tier=decision.risk_tier,
            caller_roles=decision.caller_roles,
            args_sha256=decision.args_sha256,
            approval_id=decision.approval_id,
            source_ip=source_ip,
            endpoint=endpoint,
        )
        payload["executed"] = not resp_insp.blocked
        payload["output"] = resp_insp.sanitized_output
        payload["response_inspection"] = {
            "blocked": resp_insp.blocked,
            "reason": resp_insp.reason,
            "statutes_triggered": resp_insp.statutes_triggered,
            "pii_findings": resp_insp.pii_findings,
            "audit_event_id": resp_insp.audit_event.get("event_id") if resp_insp.audit_event else None,
            "remediation": resp_insp.remediation,
        }
        return payload

    # ---------------- v1.5.0: Ingestion Prep & User Feedback APIs ----------------

    def prepare_ingestion_chunks(
        self,
        *,
        authorization_header: str,
        content: str,
        doc_id: str = "",
        source: str = "",
        strategy: str = "hierarchical",
        chunk_size: int = 550,
        chunk_overlap: int = 90,
        semantic_threshold: float = 0.35,
        redact_pii: bool = True,
        screen_compliance: bool = True,
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/ingest/prepare",
    ) -> Dict[str, Any]:
        """Clean, chunk, PII-redact, and compliance-screen raw documents prior to RAG indexing."""
        t0 = time.perf_counter()
        try:
            ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        # TGW-F-01: Restrict screening bypass flags strictly to admin / compliance roles
        caller_role = str(ctx.user.get("role", "member")).lower()
        pii_redaction_bypassed = not bool(redact_pii)
        compliance_screen_bypassed = not bool(screen_compliance)
        if (pii_redaction_bypassed or compliance_screen_bypassed) and caller_role not in ("admin", "compliance"):
            raise GatewayPipelineError(
                403,
                "Forbidden: disabling redact_pii or screen_compliance requires admin or compliance role",
            )

        # TGW-F-02: Enforce payload/chunker bounds & pre-flight RPM/TPM quota
        raw_content = str(content or "")
        if len(raw_content) > 200_000:
            raise GatewayPipelineError(413, "Payload Too Large: content exceeds 200,000 character limit")
        if not (50 <= int(chunk_size) <= 8000):
            raise GatewayPipelineError(400, "chunk_size must be between 50 and 8000")
        if not (0 <= int(chunk_overlap) <= 2000):
            raise GatewayPipelineError(400, "chunk_overlap must be between 0 and 2000")
        if not (0.0 <= float(semantic_threshold) <= 0.95):
            raise GatewayPipelineError(400, "semantic_threshold must be between 0.0 and 0.95")

        est_tokens = estimate_tokens(raw_content)
        quota_res = self.broker.check_preflight_quota(
            ctx,
            requested_model="auto",
            estimated_prompt_tokens=est_tokens,
        )
        if not quota_res.allowed:
            raise GatewayPipelineError(quota_res.status_code, quota_res.reason)

        norm_strategy = str(strategy or "hierarchical").strip().lower()
        if norm_strategy not in VALID_CHUNKING_STRATEGIES:
            raise GatewayPipelineError(
                400,
                f"Invalid chunking strategy '{strategy}'. Must be one of {VALID_CHUNKING_STRATEGIES}",
            )

        iq_policy = self.store.get_policy("input_quality_policy")
        pii_policy = self.store.get_policy("pii_policy")
        compliance_policy = self.store.get_policy("compliance_policy")
        threat_packs_policy = self.store.get_policy("threat_packs_policy")
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True) if redact_pii else []
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True) if screen_compliance else []
        active_takedowns = self.store.list_takedown_notices(active_only=True) if screen_compliance else []
        takedown_enabled = bool(compliance_policy.get("cca_2560_notice_takedown_s15", True))
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))

        chunked = chunk_document(
            raw_content,
            strategy=norm_strategy,
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            semantic_threshold=semantic_threshold,
            doc_id=doc_id,
            source=source,
            clean_first=True,
            input_quality_policy=iq_policy,
        )

        kept_chunks: List[Dict[str, Any]] = []
        quarantined_chunks: List[Dict[str, Any]] = []
        pii_redacted_count = 0
        statutes_seen: List[str] = []
        pii_summary: List[Dict[str, Any]] = []

        for ch in chunked["chunks"]:
            ch_text = str(ch["content"])
            blocked_reasons: List[str] = []
            if screen_compliance:
                # CCA B.E. 2560 Sec. 15 Notice & Takedown check
                td_blocked, safe_list, td_ids = apply_takedown_filter(
                    user_text=ch_text,
                    rag_chunks=[{"doc_id": chunked["doc_id"], "source": chunked["source"], "content": ch_text}],
                    takedown_notices=active_takedowns,
                    enabled=takedown_enabled,
                )
                if td_blocked or not safe_list:
                    blocked_reasons.append(f"CCA_2560_SEC_15_TAKEDOWN:{','.join(td_ids) if td_ids else 'matched'}")
                    if "CCA_2560_SEC_15_TAKEDOWN" not in statutes_seen:
                        statutes_seen.append("CCA_2560_SEC_15_TAKEDOWN")
                inj = check_injection_and_blacklist(ch_text, compliance_policy, custom_blacklist=custom_bl)
                if inj.blocked:
                    rule_desc = ", ".join(
                        str(r.get("rule") or r.get("name") or "PROMPT_INJECTION") for r in inj.matched_rules
                    ) or "PROMPT_INJECTION_OR_SECRET"
                    blocked_reasons.append(rule_desc)
                    if "SECURITY_GUARDRAIL" not in statutes_seen:
                        statutes_seen.append("SECURITY_GUARDRAIL")
                law = screen_thai_compliance(ch_text, compliance_policy)
                if law.blocked:
                    law_desc = ", ".join(law.details) if law.details else "THAI_COMPLIANCE_BLOCK"
                    blocked_reasons.append(law_desc)
                    for st in law.statutes_triggered:
                        if st not in statutes_seen:
                            statutes_seen.append(st)
                # Frontier Threat Rule Packs parity (CBRN/Biosecurity, PQC/HNDL)
                tp_res = self.threat_packs.screen(ch_text, threat_packs_policy)
                if tp_res.blocked:
                    tp_desc = ", ".join(tp_res.block_reasons) if tp_res.block_reasons else "FRONTIER_THREAT_PACK_BLOCK"
                    blocked_reasons.append(tp_desc)
                    for st in tp_res.statutes_triggered:
                        if st not in statutes_seen:
                            statutes_seen.append(st)

            if blocked_reasons:
                quarantined_chunks.append(
                    {
                        "chunk_id": ch["chunk_id"],
                        "chunk_index": ch["chunk_index"],
                        "section_path": ch["section_path"],
                        "reasons": blocked_reasons,
                    }
                )
                continue

            if redact_pii:
                pii_res = scan_and_protect_pii(ch_text, pii_policy, custom_pii)
                if pii_res.blocked:
                    quarantined_chunks.append(
                        {
                            "chunk_id": ch["chunk_id"],
                            "chunk_index": ch["chunk_index"],
                            "section_path": ch["section_path"],
                            "reasons": list(pii_res.block_reasons),
                        }
                    )
                    if "THAI_PDPA_PII_POLICY" not in statutes_seen:
                        statutes_seen.append("THAI_PDPA_PII_POLICY")
                    continue
                if pii_res.findings:
                    ch_text = pii_res.transformed_text
                    ch = {**ch, "content": ch_text, "char_count": len(ch_text), "estimated_tokens": estimate_tokens(ch_text)}
                    for f in pii_res.findings:
                        pii_redacted_count += int(f.count)
                        pii_summary.append({"category": f.category, "action": f.action, "count": f.count})

            kept_chunks.append(ch)

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        ing_evt_id = f"evt-{uuid.uuid4().hex[:16]}"
        ing_meta: Dict[str, Any] = {
            "doc_id": chunked["doc_id"],
            "strategy": norm_strategy,
            "chunks_total": chunked["total_chunks"],
            "chunks_kept": len(kept_chunks),
            "chunks_quarantined": len(quarantined_chunks),
            "pii_redacted_count": pii_redacted_count,
            "pii_redaction_bypassed": pii_redaction_bypassed,
            "compliance_screen_bypassed": compliance_screen_bypassed,
        }
        ing_meta.update(
            self._prepare_and_store_forensic(
                event_id=ing_evt_id,
                ou_id=ctx.ou["ou_id"],
                user_id=ctx.user["user_id"],
                raw_prompt=raw_content,
                resolved_model_version=f"chunker:{norm_strategy}",
                provider_region="local",
                cross_border_transfer=False,
                rag_chunks=[{"doc_id": chunked["doc_id"], "source": chunked["source"]}],
                custom_pii=custom_pii,
                retention_days=retention_days,
            )
        )
        evt = self.audit.log_event(
            user_id=ctx.user["user_id"],
            ou_id=ctx.ou["ou_id"],
            key_prefix=ctx.key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            action="INGEST_PREPARED",
            statutes=statutes_seen,
            pii_summary=pii_summary,
            provider="Input Quality & Chunker",
            model=f"chunker:{norm_strategy}",
            prompt_tokens=estimate_tokens(content),
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=latency_ms,
            retention_days=retention_days,
            metadata=ing_meta,
            event_id=ing_evt_id,
        )
        return {
            "event_id": evt["event_id"],
            "doc_id": chunked["doc_id"],
            "source": chunked["source"],
            "strategy": norm_strategy,
            "input_quality": chunked["input_quality"],
            "chunks_total": chunked["total_chunks"],
            "chunks_kept": len(kept_chunks),
            "chunks_quarantined": len(quarantined_chunks),
            "quarantined": quarantined_chunks,
            "pii_redacted_count": pii_redacted_count,
            "chunks": kept_chunks,
        }

    def record_user_feedback(
        self,
        *,
        authorization_header: str,
        event_id: str,
        task_completed: bool,
        rating: Optional[int] = None,
        outcome_category: str = "resolved",
        correction_note: str = "",
        function_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record authenticated user outcome feedback linked to a gateway event_id."""
        try:
            ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        except KeySuspendedError as exc:
            raise GatewayPipelineError(403, str(exc))
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        # TGW-F-02: Enforce pre-flight RPM quota on feedback endpoint
        quota_res = self.broker.check_preflight_quota(
            ctx,
            requested_model="auto",
            estimated_prompt_tokens=1,
        )
        if not quota_res.allowed:
            raise GatewayPipelineError(quota_res.status_code, quota_res.reason)

        clean_event_id = str(event_id or "").strip()
        if not clean_event_id:
            raise GatewayPipelineError(400, "event_id is required")

        if rating is not None and (int(rating) < 1 or int(rating) > 5):
            raise GatewayPipelineError(400, "rating must be between 1 and 5")

        telem = self.store.get_telemetry_by_event_id(clean_event_id)
        if not telem:
            raise GatewayPipelineError(404, f"EVENT_NOT_FOUND: No gateway event found for '{clean_event_id}'")

        caller_user = str(ctx.user["user_id"])
        caller_ou = str(ctx.ou["ou_id"])
        caller_role = str(ctx.user.get("role", "member")).lower()
        target_ou = str(telem.get("ou_id") or "")
        target_user = str(telem.get("user_id") or "")
        if target_ou and target_ou != caller_ou and caller_role not in ("admin", "compliance"):
            raise GatewayPipelineError(403, "Forbidden: event belongs to a different OU")
        if target_user and target_user != caller_user and caller_role not in ("admin", "compliance"):
            raise GatewayPipelineError(403, "Forbidden: event belongs to a different user")

        pii_policy = self.store.get_policy("pii_policy")
        custom_pii = self.store.list_custom_pii_rules(enabled_only=True)
        raw_note = str(correction_note or "")[:1000]
        safe_note = scan_and_protect_pii(raw_note, pii_policy, custom_pii).transformed_text if raw_note else ""

        eff_model = str(telem.get("model") or "")
        eff_func = (
            self._sanitize_function_name(function_name=function_name)
            if function_name
            else str(telem.get("function_name") or "general_chat")
        )
        return self.store.upsert_user_feedback(
            event_id=clean_event_id,
            user_id=target_user or caller_user,
            ou_id=target_ou or caller_ou,
            model=eff_model,
            function_name=eff_func,
            task_completed=bool(task_completed),
            rating=(int(rating) if rating is not None else None),
            outcome_category=str(outcome_category or "resolved")[:64],
            correction_note=safe_note,
        )
