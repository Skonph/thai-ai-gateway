"""
Hybrid Residency & Cost-Aware LLM Provider Router:
  - Tier-1 (100% Thailand Residency): Amazon Bedrock Converse API (ap-southeast-7)
    with inference-profile resolution & optional Prompt Caching checkpoint hints.
  - Tier-2 (PII-Clean / Redacted Non-Sensitive Only): Cloudflare Workers AI or OpenAI-compatible.
  - Works out-of-the-box locally via deterministic simulated provider when cloud credentials are unset.
"""

import json
import os
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, List, Optional

from ..optimizer.token_optimizer import estimate_tokens

if TYPE_CHECKING:
    from ..finops.pricing import PricingCatalog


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
    )


def _invoke_bedrock(
    messages: List[Dict[str, str]],
    system_prompt: str,
    model: str,
    temperature: float,
    max_tokens: int,
    prompt_cache_checkpoint: bool,
) -> ProviderResult:
    region = os.getenv("AWS_REGION", "ap-southeast-7")
    demo_fallback = os.getenv("BEDROCK_DEMO_FALLBACK", "true").lower() in ("1", "true", "yes")
    residency = f"100% Thailand / APAC Profile (AWS {region})"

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
        if prompt_cache_checkpoint:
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
) -> ProviderResult:
    account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    api_token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    residency = "Global Edge / Anycast (PII-Redacted Only)"
    if not account_id or not api_token:
        return _simulate_answer(messages, system_prompt, model, "tier2", "Cloudflare Workers AI", residency)

    payload_msgs = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + messages
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions"
    req = urllib.request.Request(
        url,
        data=json.dumps(
            {
                "model": model,
                "messages": payload_msgs,
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
        ).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    usage = data.get("usage", {})
    return ProviderResult(
        answer=data["choices"][0]["message"]["content"],
        provider="Cloudflare Workers AI",
        model=model,
        tier="tier2",
        residency=residency,
        prompt_tokens=int(usage.get("prompt_tokens", 0)),
        completion_tokens=int(usage.get("completion_tokens", 0)),
        is_live=True,
    )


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
) -> ProviderResult:
    """Select Tier-1 vs Tier-2 provider enforcing Thailand residency and lowest-cost reliable auto routing."""
    default_bedrock = os.getenv("BEDROCK_MODEL_ID", "apac.amazon.nova-lite-v1:0")
    default_cf = os.getenv("CLOUDFLARE_MODEL_ID", "@cf/meta/llama-3.1-8b-instruct-fp8-fast")
    est_in = estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages)

    pin_tier1 = requires_thailand_residency or classification in ("confidential", "restricted", "internal")
    if pin_tier1:
        if requested_model == "auto" and pricing is not None:
            chosen_model = pricing.select_optimal_model(
                task_complexity=task_complexity,
                requires_thailand_residency=True,
                allowed_models=allowed_models,
                provider_filter="bedrock",
                est_input_tokens=est_in,
                est_output_tokens=max_tokens,
            )["model"]
        else:
            chosen_model = recommended_model or (
                requested_model if requested_model not in ("auto", default_cf, "gpt-4o-mini", "gpt-4o") else default_bedrock
            )
        if custom_invoker is not None:
            return custom_invoker(messages, system_prompt, chosen_model, "tier1")
        return _invoke_bedrock(messages, system_prompt, chosen_model, temperature, max_tokens, prompt_cache_checkpoint)

    # Non-sensitive, PII-clean traffic: allow Tier-2 (Cloudflare) unless user explicitly chose a Bedrock model
    if requested_model.startswith(("apac.", "global.", "amazon.", "anthropic.")):
        if custom_invoker is not None:
            return custom_invoker(messages, system_prompt, requested_model, "tier1")
        return _invoke_bedrock(messages, system_prompt, requested_model, temperature, max_tokens, prompt_cache_checkpoint)

    if requested_model == "auto":
        if pricing is not None:
            chosen_cf = pricing.select_optimal_model(
                task_complexity=task_complexity,
                requires_thailand_residency=False,
                allowed_models=allowed_models,
                provider_filter="cloudflare",
                est_input_tokens=est_in,
                est_output_tokens=max_tokens,
            )["model"]
        else:
            chosen_cf = default_cf
        if custom_invoker is not None:
            return custom_invoker(messages, system_prompt, chosen_cf, "tier2")
        return _invoke_cloudflare(messages, system_prompt, chosen_cf, temperature, max_tokens)

    chosen_model = requested_model
    if custom_invoker is not None:
        return custom_invoker(messages, system_prompt, chosen_model, "tier2")
    return _invoke_cloudflare(messages, system_prompt, chosen_model, temperature, max_tokens)
