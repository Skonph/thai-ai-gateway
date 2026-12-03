"""
Core Commercial AI Gateway Orchestration Pipeline.
Connects:
  Virtual Key Auth -> Quota & RPM Check -> Sec 15 Takedown ->
  Injection Guard & Thai Law Compliance (CCA B.E. 2560 + Criminal Code Sec 112) ->
  Customizable PII/PDPA Engine -> 5-Stage Token Optimizer & ACL Semantic Cache ->
  Hybrid Provider Routing -> Outbound Guard -> FinOps Ledger -> CCA Sec 26 Hash-Chained Log
"""

import time
import uuid
from typing import Any, Callable, Dict, List, Optional

from .audit.traffic_logger import TrafficAuditLogger
from .finops.pricing import PricingCatalog
from .finops.quota_broker import AuthContext, QuotaBroker
from .optimizer.token_optimizer import TokenOptimizer, estimate_tokens
from .routing.providers import ProviderResult, route_and_invoke
from .security.injection_guard import check_injection_and_blacklist
from .security.pii_engine import scan_and_protect_pii
from .security.thai_compliance import apply_takedown_filter, screen_thai_compliance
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
        store: Optional[SqliteGatewayStore] = None,
        db_path: str = "./data/gateway.db",
        provider_invoker: Optional[Callable[..., ProviderResult]] = None,
    ):
        self.store = store or SqliteGatewayStore(db_path=db_path)
        self.pricing = PricingCatalog()
        self.broker = QuotaBroker(store=self.store, pricing=self.pricing)
        self.optimizer = TokenOptimizer()
        self.audit = TrafficAuditLogger(store=self.store)
        self.provider_invoker = provider_invoker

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
        source_ip: str = "127.0.0.1",
        endpoint: str = "/v1/chat/completions",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()

        # 1. Authenticate Virtual Key
        ctx: Optional[AuthContext] = self.broker.authenticate_key(authorization_header)
        if not ctx:
            raise GatewayPipelineError(401, "Invalid or revoked virtual API key")

        user_id = ctx.user["user_id"]
        ou_id = ctx.ou["ou_id"]
        est_input_tokens = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)

        compliance_policy = self.store.get_policy("compliance_policy")
        pii_policy = self.store.get_policy("pii_policy")
        optimizer_policy = self.store.get_policy("optimizer_policy")
        retention_days = int(compliance_policy.get("traffic_log_retention_days", 90))

        # 2. Pre-flight Quota & RPM Rate Limit (User + OU)
        quota_res = self.broker.check_preflight_quota(ctx, requested_model=requested_model, estimated_prompt_tokens=est_input_tokens)
        if not quota_res.allowed:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.audit.log_event(
                user_id=user_id,
                ou_id=ou_id,
                key_prefix=ctx.key_prefix,
                source_ip=source_ip,
                endpoint=endpoint,
                action="QUOTA_EXCEEDED" if quota_res.status_code == 429 else "FORBIDDEN",
                statutes=["FINOPS_QUOTA" if quota_res.status_code == 429 else "MODEL_POLICY"],
                pii_summary=[],
                provider="AI Gateway Broker",
                model=requested_model,
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                retention_days=retention_days,
            )
            raise GatewayPipelineError(quota_res.status_code, quota_res.reason)

        # 3. CCA Section 15 Notice & Takedown Filter
        notices = self.store.list_takedown_notices(active_only=True)
        latest_user_msg = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        td_prompt_blocked, safe_rag_chunks, td_ids = apply_takedown_filter(
            user_text=latest_user_msg,
            rag_chunks=rag_chunks,
            takedown_notices=notices,
            enabled=compliance_policy.get("cca_2560_notice_takedown_s15", True),
        )
        if td_prompt_blocked:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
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
            )
            return self._blocked_response(
                event=evt,
                reason=f"Blocked under CCA B.E. 2560 Section 15 Notice & Takedown ({', '.join(td_ids)})",
                statutes=["CCA_2560_SEC_15_TAKEDOWN"],
                warnings=quota_res.warnings,
            )

        # 4. Inbound Injection Guard + Custom Blacklist + CCA B.E. 2560 + Criminal Code Sec 112
        custom_bl = self.store.list_custom_blacklist_rules(enabled_only=True)
        all_user_text = "\n".join(m.get("content", "") for m in messages if m.get("role") == "user")
        inj_res = check_injection_and_blacklist(all_user_text, compliance_policy, custom_bl)
        law_res = screen_thai_compliance(all_user_text, compliance_policy)

        statutes_triggered = list(law_res.statutes_triggered)
        for mr in inj_res.matched_rules:
            if mr["statute"] not in statutes_triggered:
                statutes_triggered.append(mr["statute"])

        if inj_res.blocked or law_res.blocked:
            reasons = law_res.details + [f"{r['category']}:{r['rule']}" for r in inj_res.matched_rules if r["action"] == "block"]
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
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
            )
            return self._blocked_response(
                event=evt,
                reason="; ".join(reasons),
                statutes=statutes_triggered,
                warnings=quota_res.warnings,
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
        for ch in safe_rag_chunks:
            if pii_policy.get("scan_rag_context", True):
                ch_res = scan_and_protect_pii(str(ch.get("content", "")), pii_policy, custom_pii)
                if ch_res.requires_thailand_residency:
                    requires_th = True
                if ch_res.blocked:
                    pii_block_reasons.extend(ch_res.block_reasons)
                new_ch = dict(ch)
                new_ch["content"] = ch_res.transformed_text
                sanitized_chunks.append(new_ch)
            else:
                sanitized_chunks.append(ch)

        if pii_block_reasons:
            dedup_reasons = sorted(set(pii_block_reasons))
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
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
            )
            return self._blocked_response(
                event=evt,
                reason=f"Request blocked by PII/PDPA policy: {', '.join(dedup_reasons)}",
                statutes=["THAI_PDPA_PII_POLICY"],
                pii_summary=pii_findings_summary,
                warnings=quota_res.warnings,
            )

        # 6. 5-Stage Quality-Preserving Token Optimizer + ACL Semantic Cache
        opt_report, cache_hit = self.optimizer.optimize(
            messages=sanitized_messages,
            system_prompt=sanitized_sys,
            rag_chunks=sanitized_chunks,
            policy=optimizer_policy,
            ou_id=ou_id,
            acl_groups=acl_groups,
            requested_model=requested_model,
            temperature=temperature,
            cache_control=cache_control,
        )

        # Merge surviving RAG chunks into effective system prompt cleanly
        effective_system = opt_report.optimized_system_prompt
        if opt_report.optimized_rag_chunks:
            rag_text = "\n\n".join(
                f"[{c.get('source', c.get('doc_id', 'doc'))}]\n{c.get('content', '')}"
                for c in opt_report.optimized_rag_chunks
            )
            effective_system = f"{effective_system}\n\nAUTHORIZED CONTEXT:\n{rag_text}".strip()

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
        else:
            # 7. Hybrid Provider Invocation
            prov_res = route_and_invoke(
                messages=opt_report.optimized_messages,
                system_prompt=effective_system,
                requested_model=requested_model,
                requires_thailand_residency=requires_th,
                classification=classification,
                temperature=temperature,
                max_tokens=max_tokens,
                prompt_cache_checkpoint=opt_report.prompt_cache_checkpoint,
                recommended_model=opt_report.recommended_model,
                custom_invoker=self.provider_invoker,
            )

            # 8. Outbound Guard: screen LLM output for Sec 112 / CCA / PII leaks
            out_law = screen_thai_compliance(prov_res.answer, compliance_policy)
            if out_law.blocked:
                latency_ms = round((time.perf_counter() - t0) * 1000, 2)
                evt = self.audit.log_event(
                    user_id=user_id,
                    ou_id=ou_id,
                    key_prefix=ctx.key_prefix,
                    source_ip=source_ip,
                    endpoint=endpoint,
                    action="BLOCKED_OUTPUT_COMPLIANCE",
                    statutes=out_law.statutes_triggered,
                    pii_summary=pii_findings_summary,
                    provider=prov_res.provider,
                    model=prov_res.model,
                    prompt_tokens=prov_res.prompt_tokens,
                    completion_tokens=prov_res.completion_tokens,
                    cost_usd=0.0,
                    latency_ms=latency_ms,
                    retention_days=retention_days,
                )
                return self._blocked_response(
                    event=evt,
                    reason=f"Model output suppressed: {'; '.join(out_law.details)}",
                    statutes=out_law.statutes_triggered,
                    pii_summary=pii_findings_summary,
                    warnings=quota_res.warnings,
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

            # Store in ACL-scoped semantic cache if deterministic
            last_sanitized_user = next((m["content"] for m in reversed(opt_report.optimized_messages) if m["role"] == "user"), "")
            if (
                optimizer_policy.get("semantic_cache_enabled", True)
                and cache_control != "no-cache"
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

            # 9. Record FinOps Usage Ledger
            cost_info = self.broker.record_usage(
                ctx=ctx,
                provider=provider_used,
                model=model_used,
                prompt_tokens=p_toks,
                completion_tokens=c_toks,
                tokens_saved=opt_report.tokens_saved,
                cache_hit=False,
            )

        # Log CCA Section 26 hash-chained traffic record
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        if td_ids and "CCA_2560_SEC_15_RAG_FILTERED" not in statutes_triggered:
            statutes_triggered.append("CCA_2560_SEC_15_RAG_FILTERED")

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
        )

        last_sanitized_prompt = next((m["content"] for m in reversed(opt_report.optimized_messages) if m["role"] == "user"), "")
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "model": model_used,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": answer}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": p_toks,
                "completion_tokens": c_toks,
                "total_tokens": p_toks + c_toks,
            },
            "governance": {
                "action": "ALLOWED",
                "event_id": evt["event_id"],
                "user_id": user_id,
                "ou_id": ou_id,
                "provider": provider_used,
                "residency": residency,
                "pii_findings": pii_findings_summary,
                "statutes_triggered": statutes_triggered,
                "warnings": quota_res.warnings + inj_res.warnings,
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
                    "techniques_applied": opt_report.techniques_applied,
                },
                "audit_chain": {
                    "record_hash": evt["record_hash"],
                    "retention_until": evt["retention_until"],
                },
                "latency_ms": latency_ms,
            },
        }

    @staticmethod
    def _blocked_response(
        event: Dict[str, Any],
        reason: str,
        statutes: List[str],
        pii_summary: Optional[List[Dict[str, Any]]] = None,
        warnings: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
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
            "governance": {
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
                "audit_chain": {
                    "record_hash": event["record_hash"],
                    "retention_until": event["retention_until"],
                },
                "latency_ms": event["latency_ms"],
            },
        }
