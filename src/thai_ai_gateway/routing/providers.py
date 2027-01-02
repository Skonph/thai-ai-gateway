"""
Hybrid Residency & Cost-Aware LLM Provider Router:
  - Tier-1 (100% Thailand Residency): Amazon Bedrock Converse API (ap-southeast-7)
    with inference-profile resolution & optional Prompt Caching checkpoint hints.
  - Tier-2 (PII-Clean / Redacted Non-Sensitive Only): Cloudflare Workers AI or OpenAI-compatible.
  - Works out-of-the-box locally via deterministic simulated provider when cloud credentials are unset.
"""

import asyncio
import inspect
import json
import os
import time
import urllib.request
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from ..optimizer.token_optimizer import estimate_tokens
from ..security.privacy_egress import resolve_effective_privacy_egress, sanitize_outbound_payload
from .ensembler import execute_ensemble, score_response_quality
from .http_transport import post_json_async, post_json_sync
from .resilience import (
    DynamicHealthAdjuster,
    ModelCircuitBreakerRegistry,
    build_degraded_response,
    build_fallback_chain,
    infer_model_tier,
)

if TYPE_CHECKING:
    from ..finops.pricing import PricingCatalog
    from ..observability.monitor import ObservabilityMonitor


@dataclass
class ProviderResult:
    answer: str
    provider: str
    model: str
    tier: str
    residency: str
    prompt_tokens: int
    completion_tokens: int
    is_live: bool
    degraded: bool = False
    degradation_mode: Optional[str] = None
    fallback_attempts: List[Dict[str, Any]] = field(default_factory=list)
    ensemble_report: Optional[Dict[str, Any]] = None
    sub_invocations: List[Dict[str, Any]] = field(default_factory=list)
    routing_decision: Optional[Dict[str, Any]] = None
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    resolved_model_version: str = ""
    system_fingerprint: str = ""
    provider_region: str = ""
    cross_border_transfer: bool = False


_THAILAND_SAFE_REGIONS = frozenset(
    {"ap-southeast-7", "ap-bangkok", "thailand", "local", "local-simulated", "in-vpc"}
)


def _is_cross_border_region(region: str) -> bool:
    norm = (region or "").strip().lower()
    if not norm:
        return False
    return norm not in _THAILAND_SAFE_REGIONS


def _simulate_answer(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    tier: str,
    provider_label: str,
    residency: str,
) -> ProviderResult:
    last_user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
    p_toks = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)
    answer = (
        f"[SIMULATED {provider_label} — Set cloud credentials in .env for live inference]\n"
        f"Residency: {residency} | Model: {model}\n"
        f"Sanitized input received: \"{last_user[:220]}\""
    )
    c_toks = estimate_tokens(answer)
    return ProviderResult(
        answer=answer,
        provider=provider_label,
        model=model,
        tier=tier,
        residency=residency,
        prompt_tokens=p_toks,
        completion_tokens=c_toks,
        is_live=False,
        resolved_model_version=model,
        system_fingerprint="simulated",
        provider_region="local-simulated",
        cross_border_transfer=False,
    )


def build_openai_outbound_payload(
    *,
    model: str,
    messages: List[Dict[str, Any]],
    temperature: float = 0.2,
    max_tokens: int = 700,
    extra: Optional[Dict[str, Any]] = None,
    privacy_egress: Optional[Dict[str, Any]] = None,
    provider_kind: str = "openai",
) -> Dict[str, Any]:
    """Build an OpenAI/OpenRouter-compatible outbound payload sanitized by `privacy_egress`."""
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if extra:
        payload.update(extra)
    return sanitize_outbound_payload(payload, provider_kind=provider_kind, privacy_egress=privacy_egress)


def _invoke_bedrock(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    temperature: float,
    max_tokens: int,
    prompt_cache_checkpoint: bool,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    region = os.getenv("AWS_REGION", "ap-southeast-7")
    demo_fallback = os.getenv("BEDROCK_DEMO_FALLBACK", "true").lower() in ("1", "true", "yes")
    residency = f"100% Thailand / APAC Profile (AWS {region})"
    eff_privacy = resolve_effective_privacy_egress(privacy_egress)

    try:
        import boto3
    except ImportError:
        return _simulate_answer(messages, system_prompt, model, "tier1", f"Amazon Bedrock ({region})", residency)

    converse_msgs = [
        {"role": m["role"], "content": [{"text": m["content"]}]}
        for m in messages
        if m["role"] in ("user", "assistant")
    ]
    sys_blocks: List[Dict] = []
    if system_prompt:
        sys_blocks.append({"text": system_prompt})
        if prompt_cache_checkpoint and not eff_privacy["disable_provider_prompt_caching"]:
            sys_blocks.append({"cachePoint": {"type": "default"}})

    try:
        client = boto3.client("bedrock-runtime", region_name=region)
        resp = client.converse(
            modelId=model,
            messages=converse_msgs,
            system=sys_blocks,
            inferenceConfig={"maxTokens": max_tokens, "temperature": temperature},
        )
        parts = resp["output"]["message"]["content"]
        answer = "".join(p.get("text", "") for p in parts)
        usage = resp.get("usage", {})
        return ProviderResult(
            answer=answer,
            provider=f"Amazon Bedrock ({region})",
            model=model,
            tier="tier1",
            residency=residency,
            prompt_tokens=int(usage.get("inputTokens", 0)),
            completion_tokens=int(usage.get("outputTokens", 0)),
            is_live=True,
            resolved_model_version=str(resp.get("modelId") or model),
            system_fingerprint=str(resp.get("stopReason") or ""),
            provider_region=region,
            cross_border_transfer=_is_cross_border_region(region),
        )
    except Exception as exc:
        msg = str(exc).lower()
        pending_markers = ("operation not allowed", "currently being verified", "no credentials", "unable to locate credentials", "accessdenied")
        if demo_fallback and any(k in msg for k in pending_markers):
            return _simulate_answer(messages, system_prompt, model, "tier1", f"Amazon Bedrock ({region} — Fallback)", residency)
        raise


def _invoke_cloudflare(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    temperature: float,
    max_tokens: int,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    api_token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    residency = "Global Edge / Anycast (PII-Redacted Only)"
    if not account_id or not api_token:
        return _simulate_answer(messages, system_prompt, model, "tier2", "Cloudflare Workers AI", residency)

    payload_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions"
    payload = sanitize_outbound_payload(
        {
            "model": model,
            "messages": payload_msgs,
            "max_tokens": max_tokens,
            "temperature": temperature,
        },
        provider_kind="cloudflare",
        privacy_egress=privacy_egress,
    )
    data = post_json_sync(
        url,
        payload=payload,
        headers={"Authorization": f"Bearer {api_token}"},
        timeout_s=30.0,
    )
    usage = data.get("usage", {})
    cf_region = os.getenv("CLOUDFLARE_REGION", "cloudflare-global").strip() or "cloudflare-global"
    return ProviderResult(
        answer=data["choices"][0]["message"]["content"],
        provider="Cloudflare Workers AI",
        model=model,
        tier="tier2",
        residency=residency,
        prompt_tokens=int(usage.get("prompt_tokens", 0)),
        completion_tokens=int(usage.get("completion_tokens", 0)),
        is_live=True,
        resolved_model_version=str(data.get("model") or model),
        system_fingerprint=str(data.get("system_fingerprint") or ""),
        provider_region=cf_region,
        cross_border_transfer=_is_cross_border_region(cf_region),
    )


async def _ainvoke_cloudflare(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    temperature: float,
    max_tokens: int,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    api_token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    residency = "Global Edge / Anycast (PII-Redacted Only)"
    if not account_id or not api_token:
        return _simulate_answer(messages, system_prompt, model, "tier2", "Cloudflare Workers AI", residency)

    payload_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions"
    payload = sanitize_outbound_payload(
        {
            "model": model,
            "messages": payload_msgs,
            "max_tokens": max_tokens,
            "temperature": temperature,
        },
        provider_kind="cloudflare",
        privacy_egress=privacy_egress,
    )
    data = await post_json_async(
        url,
        payload=payload,
        headers={"Authorization": f"Bearer {api_token}"},
        timeout_s=30.0,
    )
    usage = data.get("usage", {})
    cf_region = os.getenv("CLOUDFLARE_REGION", "cloudflare-global").strip() or "cloudflare-global"
    return ProviderResult(
        answer=data["choices"][0]["message"]["content"],
        provider="Cloudflare Workers AI",
        model=model,
        tier="tier2",
        residency=residency,
        prompt_tokens=int(usage.get("prompt_tokens", 0)),
        completion_tokens=int(usage.get("completion_tokens", 0)),
        is_live=True,
        resolved_model_version=str(data.get("model") or model),
        system_fingerprint=str(data.get("system_fingerprint") or ""),
        provider_region=cf_region,
        cross_border_transfer=_is_cross_border_region(cf_region),
    )


async def ainvoke_model_direct(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    tier: str,
    temperature: float = 0.2,
    max_tokens: int = 700,
    prompt_cache_checkpoint: bool = False,
    custom_invoker=None,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    if custom_invoker is not None:
        out = custom_invoker(messages, system_prompt, model, tier)
        if inspect.isawaitable(out):
            return await out
        return out
    if tier == "tier1":
        return await asyncio.to_thread(
            _invoke_bedrock, messages, system_prompt, model, temperature, max_tokens, prompt_cache_checkpoint, privacy_egress
        )
    return await _ainvoke_cloudflare(messages, system_prompt, model, temperature, max_tokens, privacy_egress)


def invoke_model_direct(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    tier: str,
    temperature: float = 0.2,
    max_tokens: int = 700,
    prompt_cache_checkpoint: bool = False,
    custom_invoker=None,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    if custom_invoker is not None:
        return custom_invoker(messages, system_prompt, model, tier)
    if tier == "tier1":
        return _invoke_bedrock(messages, system_prompt, model, temperature, max_tokens, prompt_cache_checkpoint, privacy_egress)
    return _invoke_cloudflare(messages, system_prompt, model, temperature, max_tokens, privacy_egress)


def route_and_invoke(
    messages: List[Dict[str, str]],
    system_prompt: str,
    requested_model: str,
    requires_thailand_residency: bool,
    classification: str = "general",
    temperature: float = 0.2,
    max_tokens: int = 700,
    prompt_cache_checkpoint: bool = False,
    recommended_model: Optional[str] = None,
    custom_invoker=None,
    pricing: Optional["PricingCatalog"] = None,
    task_complexity: str = "standard",
    allowed_models: Optional[List[str]] = None,
    routing_strategy: str = "single",
    resilience_policy: Optional[Dict[str, Any]] = None,
    circuit_breakers: Optional[ModelCircuitBreakerRegistry] = None,
    health_adjuster: Optional[DynamicHealthAdjuster] = None,
    rag_chunks: Optional[List[Dict[str, Any]]] = None,
    monitor: Optional["ObservabilityMonitor"] = None,
    model_value_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    value_routing_policy: Optional[Dict[str, Any]] = None,
    routing_objective: Optional[str] = None,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    """
    Resilient Residency-Aware LLM Router supporting:
      - Lowest-cost reliable single-model routing with dynamic health/alarm penalties
      - Ordered residency-safe fallback chains & per-model circuit breakers
      - Policy-gated multi-model ensembling (consensus / synthesize / best_of)
      - Deterministic extractive RAG / rule-based graceful degradation when all FMs fail
    """
    default_bedrock = os.getenv("BEDROCK_MODEL_ID", "apac.amazon.nova-lite-v1:0")
    default_cf = os.getenv("CLOUDFLARE_MODEL_ID", "@cf/meta/llama-3.1-8b-instruct-fp8-fast")
    est_in = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)

    res_pol = resilience_policy or {}
    cb_cfg = res_pol.get("circuit_breaker", {}) or {}
    resilience_enabled = bool(res_pol.get("enabled", True))
    open_set = circuit_breakers.open_models() if (circuit_breakers and resilience_enabled) else set()
    penalties = health_adjuster.get_penalties() if health_adjuster else {}

    routing_decision: Optional[Dict[str, Any]] = None
    pin_tier1 = requires_thailand_residency or classification in ("confidential", "restricted", "internal")
    if pin_tier1:
        if requested_model == "auto" and pricing is not None:
            routing_decision = pricing.select_optimal_model(
                task_complexity=task_complexity,
                requires_thailand_residency=True,
                allowed_models=allowed_models,
                provider_filter="bedrock",
                est_input_tokens=est_in,
                est_output_tokens=max_tokens,
                reliability_adjustments=penalties,
                excluded_models=open_set,
                model_value_profiles=model_value_profiles,
                value_routing_policy=value_routing_policy,
                routing_objective=routing_objective,
            )
            primary_model = routing_decision["model"]
        else:
            primary_model = recommended_model or (
                requested_model if requested_model not in ("auto", default_cf, "gpt-4o-mini", "gpt-4o") else default_bedrock
            )
    elif requested_model.startswith(("apac.", "global.", "amazon.", "anthropic.")):
        primary_model = requested_model
    elif requested_model == "auto":
        if pricing is not None:
            routing_decision = pricing.select_optimal_model(
                task_complexity=task_complexity,
                requires_thailand_residency=False,
                allowed_models=allowed_models,
                provider_filter="cloudflare",
                est_input_tokens=est_in,
                est_output_tokens=max_tokens,
                reliability_adjustments=penalties,
                excluded_models=open_set,
                model_value_profiles=model_value_profiles,
                value_routing_policy=value_routing_policy,
                routing_objective=routing_objective,
            )
            primary_model = routing_decision["model"]
        else:
            primary_model = default_cf
    else:
        primary_model = requested_model

    if resilience_enabled:
        chain = build_fallback_chain(
            primary_model=primary_model,
            pin_tier1=pin_tier1,
            task_complexity=task_complexity,
            allowed_models=allowed_models,
            resilience_policy=res_pol,
            pricing=pricing,
        )
    else:
        chain = [(primary_model, "tier1" if pin_tier1 else infer_model_tier(primary_model, pricing))]

    if not chain:
        chain = [(primary_model, "tier1" if pin_tier1 else infer_model_tier(primary_model, pricing))]

    def _on_attempt(mid: str, prov: str, tr: str, ok: bool, lat_ms: float, qual: float, err: str) -> None:
        if circuit_breakers and resilience_enabled:
            if ok:
                circuit_breakers.record_success(mid)
            else:
                circuit_breakers.record_failure(mid, err, cb_cfg)
        if monitor is not None:
            monitor.record_model_attempt(
                model=mid,
                provider=prov,
                tier=tr,
                success=ok,
                latency_ms=lat_ms,
                quality_score=qual,
                error_msg=err,
            )

    def _invoke_fn(msgs: List[Dict[str, str]], sys_p: str, mid: str, tr: str) -> ProviderResult:
        return invoke_model_direct(
            messages=msgs,
            system_prompt=sys_p,
            model=mid,
            tier=tr,
            temperature=temperature,
            max_tokens=max_tokens,
            prompt_cache_checkpoint=prompt_cache_checkpoint,
            custom_invoker=custom_invoker,
            privacy_egress=privacy_egress,
        )

    # Multi-model ensembling path
    if routing_strategy.startswith("ensemble_") and len(chain) >= 2:
        healthy_specs = [
            (mid, tr)
            for mid, tr in chain
            if not (circuit_breakers and resilience_enabled and not circuit_breakers.allow_request(mid, cb_cfg))
        ]
        if len(healthy_specs) >= 2:
            win_res, ens_rep = execute_ensemble(
                candidate_specs=healthy_specs,
                strategy=routing_strategy,
                messages=messages,
                system_prompt=system_prompt,
                invoke_fn=_invoke_fn,
                resilience_policy=res_pol,
                pricing=pricing,
                rag_chunks=rag_chunks,
                pin_tier1=pin_tier1,
                on_attempt=_on_attempt,
            )
            if win_res is not None:
                win_res.ensemble_report = {k: v for k, v in ens_rep.items() if k != "sub_invocations"}
                win_res.sub_invocations = ens_rep.get("sub_invocations", [])
                win_res.routing_decision = routing_decision
                return win_res

    # Single-model invocation + ordered fallback chain + circuit breaker gating
    attempts: List[Dict[str, Any]] = []
    last_exc: Optional[Exception] = None
    for mid, tr in chain:
        if circuit_breakers and resilience_enabled and not circuit_breakers.allow_request(mid, cb_cfg):
            attempts.append({"model": mid, "tier": tr, "status": "skipped_circuit_open"})
            continue

        t0 = time.perf_counter()
        try:
            res = _invoke_fn(messages, system_prompt, mid, tr)
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            qual = score_response_quality(res.answer, rag_chunks)
            _on_attempt(mid, res.provider, res.tier, True, lat_ms, qual, "")
            attempts.append({"model": res.model, "tier": res.tier, "status": "ok", "latency_ms": lat_ms})
            res.fallback_attempts = attempts
            res.routing_decision = routing_decision
            return res
        except Exception as exc:
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            last_exc = exc
            _on_attempt(mid, tr, tr, False, lat_ms, 0.0, str(exc))
            attempts.append({"model": mid, "tier": tr, "status": "error", "latency_ms": lat_ms, "error": str(exc)[:180]})
            if not resilience_enabled:
                raise

    if res_pol.get("enable_rule_based_degradation", True):
        deg = build_degraded_response(
            messages=messages,
            rag_chunks=rag_chunks,
            pin_tier1=pin_tier1,
            reason=f"All upstream FMs unavailable ({last_exc or 'open_circuit_breakers'})",
        )
        attempts.append({"model": deg["model"], "tier": deg["tier"], "status": "degraded_fallback"})
        return ProviderResult(
            answer=deg["answer"],
            provider=deg["provider"],
            model=deg["model"],
            tier=deg["tier"],
            residency=deg["residency"],
            prompt_tokens=0,
            completion_tokens=0,
            is_live=False,
            degraded=True,
            degradation_mode=deg["degradation_mode"],
            fallback_attempts=attempts,
            routing_decision=routing_decision,
            resolved_model_version=str(deg["model"]),
            system_fingerprint="degraded",
            provider_region="local",
            cross_border_transfer=False,
        )

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("No healthy foundation models available for invocation")


async def aroute_and_invoke(
    messages: List[Dict[str, str]],
    system_prompt: str,
    requested_model: str,
    requires_thailand_residency: bool,
    classification: str = "general",
    temperature: float = 0.2,
    max_tokens: int = 700,
    prompt_cache_checkpoint: bool = False,
    recommended_model: Optional[str] = None,
    custom_invoker=None,
    pricing: Optional["PricingCatalog"] = None,
    task_complexity: str = "standard",
    allowed_models: Optional[List[str]] = None,
    routing_strategy: str = "single",
    resilience_policy: Optional[Dict[str, Any]] = None,
    circuit_breakers: Optional[ModelCircuitBreakerRegistry] = None,
    health_adjuster: Optional[DynamicHealthAdjuster] = None,
    rag_chunks: Optional[List[Dict[str, Any]]] = None,
    monitor: Optional["ObservabilityMonitor"] = None,
    model_value_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    value_routing_policy: Optional[Dict[str, Any]] = None,
    routing_objective: Optional[str] = None,
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> ProviderResult:
    """Async non-blocking equivalent of `route_and_invoke` supporting concurrent httpx & coroutine invokers."""
    if custom_invoker is not None and inspect.iscoroutinefunction(custom_invoker):
        default_bedrock = os.getenv("BEDROCK_MODEL_ID", "apac.amazon.nova-lite-v1:0")
        default_cf = os.getenv("CLOUDFLARE_MODEL_ID", "@cf/meta/llama-3.1-8b-instruct-fp8-fast")
        pin_tier1 = requires_thailand_residency or classification in ("confidential", "restricted", "internal")
        est_in = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)
        res_pol = resilience_policy or {}
        cb_cfg = res_pol.get("circuit_breaker", {}) or {}
        resilience_enabled = bool(res_pol.get("enabled", True))
        open_set = circuit_breakers.open_models() if (circuit_breakers and resilience_enabled) else set()
        penalties = health_adjuster.get_penalties() if health_adjuster else {}
        routing_decision: Optional[Dict[str, Any]] = None
        if requested_model == "auto" and pricing is not None:
            routing_decision = pricing.select_optimal_model(
                task_complexity=task_complexity,
                requires_thailand_residency=pin_tier1,
                allowed_models=allowed_models,
                provider_filter="bedrock" if pin_tier1 else "cloudflare",
                est_input_tokens=est_in,
                est_output_tokens=max_tokens,
                reliability_adjustments=penalties,
                excluded_models=open_set,
                model_value_profiles=model_value_profiles,
                value_routing_policy=value_routing_policy,
                routing_objective=routing_objective,
            )
            primary_model = routing_decision["model"]
        elif pin_tier1:
            primary_model = recommended_model or (
                requested_model if requested_model not in ("auto", default_cf, "gpt-4o-mini", "gpt-4o") else default_bedrock
            )
        else:
            primary_model = requested_model if requested_model != "auto" else default_cf
        tier = "tier1" if pin_tier1 else infer_model_tier(primary_model, pricing)
        t0 = time.perf_counter()
        res = await ainvoke_model_direct(
            messages, system_prompt, primary_model, tier, temperature, max_tokens, prompt_cache_checkpoint, custom_invoker, privacy_egress
        )
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if circuit_breakers and resilience_enabled:
            circuit_breakers.record_success(primary_model)
        if monitor is not None:
            monitor.record_model_attempt(
                model=primary_model,
                provider=res.provider,
                tier=res.tier,
                success=True,
                latency_ms=lat_ms,
                quality_score=score_response_quality(res.answer, rag_chunks),
                error_msg="",
            )
        res.routing_decision = routing_decision
        res.fallback_attempts = [{"model": res.model, "tier": res.tier, "status": "ok", "latency_ms": lat_ms}]
        return res

    # Live Tier-2 Cloudflare uses native async httpx; Tier-1 boto3 & sync invokers run off the event loop
    pin_tier1 = requires_thailand_residency or classification in ("confidential", "restricted", "internal")
    if custom_invoker is None and not pin_tier1 and os.getenv("CLOUDFLARE_API_TOKEN", "").strip():
        primary = requested_model if requested_model != "auto" else os.getenv("CLOUDFLARE_MODEL_ID", "@cf/meta/llama-3.1-8b-instruct-fp8-fast")
        if routing_strategy == "single" and infer_model_tier(primary, pricing) == "tier2":
            t0 = time.perf_counter()
            try:
                res = await _ainvoke_cloudflare(messages, system_prompt, primary, temperature, max_tokens, privacy_egress)
                lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if circuit_breakers:
                    circuit_breakers.record_success(primary)
                if monitor is not None:
                    monitor.record_model_attempt(
                        model=primary, provider=res.provider, tier=res.tier, success=True,
                        latency_ms=lat_ms, quality_score=score_response_quality(res.answer, rag_chunks), error_msg="",
                    )
                res.fallback_attempts = [{"model": res.model, "tier": res.tier, "status": "ok", "latency_ms": lat_ms}]
                return res
            except Exception:
                pass

    return await asyncio.to_thread(
        route_and_invoke,
        messages=messages,
        system_prompt=system_prompt,
        requested_model=requested_model,
        requires_thailand_residency=requires_thailand_residency,
        classification=classification,
        temperature=temperature,
        max_tokens=max_tokens,
        prompt_cache_checkpoint=prompt_cache_checkpoint,
        recommended_model=recommended_model,
        custom_invoker=custom_invoker,
        pricing=pricing,
        task_complexity=task_complexity,
        allowed_models=allowed_models,
        routing_strategy=routing_strategy,
        resilience_policy=resilience_policy,
        circuit_breakers=circuit_breakers,
        health_adjuster=health_adjuster,
        rag_chunks=rag_chunks,
        monitor=monitor,
        model_value_profiles=model_value_profiles,
        value_routing_policy=value_routing_policy,
        routing_objective=routing_objective,
        privacy_egress=privacy_egress,
    )
