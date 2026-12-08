"""
Policy-Gated Multi-Model Ensembling Engine.
Combines outputs across 2-3 distinct healthy FMs within the same residency boundary
to reduce single-model dependency and quantify cross-model agreement:
  - ensemble_consensus: selects highest pairwise-agreement candidate
  - ensemble_synthesize: merges candidate responses via a tier-matched synthesizer FM
  - ensemble_best_of: selects highest heuristic quality & RAG-grounding candidate
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..finops.pricing import PricingCatalog
from .resilience import infer_model_tier

VALID_ROUTING_STRATEGIES = (
    "single",
    "ensemble_consensus",
    "ensemble_synthesize",
    "ensemble_best_of",
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9\u0E00-\u0E7F]{2,}")
_ERROR_MARKERS = ("traceback", "internal server error", "i cannot fulfill", "error:", "rate limit exceeded")


def compute_text_agreement(text_a: str, text_b: str) -> float:
    """Compute symmetric lexical unigram + bigram overlap between two FM responses (0.0 - 1.0)."""
    toks_a = [t.lower() for t in _TOKEN_RE.findall(text_a or "")]
    toks_b = [t.lower() for t in _TOKEN_RE.findall(text_b or "")]
    if not toks_a or not toks_b:
        return 0.0
    set_a = set(toks_a)
    set_b = set(toks_b)
    unigram_j = len(set_a & set_b) / max(1, len(set_a | set_b))

    bigrams_a = set(zip(toks_a, toks_a[1:])) if len(toks_a) > 1 else set()
    bigrams_b = set(zip(toks_b, toks_b[1:])) if len(toks_b) > 1 else set()
    if bigrams_a or bigrams_b:
        bigram_j = len(bigrams_a & bigrams_b) / max(1, len(bigrams_a | bigrams_b))
        return round(0.65 * unigram_j + 0.35 * bigram_j, 4)
    return round(unigram_j, 4)


def score_response_quality(text: str, rag_chunks: Optional[List[Dict[str, Any]]] = None) -> float:
    """Fast zero-LLM heuristic quality score (0.0 - 1.0)."""
    clean = (text or "").strip()
    if not clean:
        return 0.0
    score = 0.55
    toks = _TOKEN_RE.findall(clean)
    if len(toks) >= 8:
        score += 0.20
    elif len(toks) >= 3:
        score += 0.10
    low = clean.lower()
    if any(m in low for m in _ERROR_MARKERS):
        score -= 0.35
    if rag_chunks:
        rag_terms = set()
        for c in rag_chunks:
            rag_terms.update(t.lower() for t in _TOKEN_RE.findall(str(c.get("content", ""))))
        if rag_terms:
            ans_terms = {t.lower() for t in toks}
            overlap = len(rag_terms & ans_terms) / min(10, len(rag_terms))
            score += min(0.25, overlap * 0.25)
    else:
        score += 0.20
    return round(max(0.0, min(1.0, score)), 4)


def execute_ensemble(
    candidate_specs: List[Tuple[str, str]],
    strategy: str,
    messages: List[Dict[str, str]],
    system_prompt: str,
    invoke_fn: Callable[[List[Dict[str, str]], str, str, str], Any],
    resilience_policy: Optional[Dict[str, Any]] = None,
    pricing: Optional[PricingCatalog] = None,
    rag_chunks: Optional[List[Dict[str, Any]]] = None,
    pin_tier1: bool = False,
    on_attempt: Optional[Callable[[str, str, str, bool, float, float, str], None]] = None,
) -> Tuple[Optional[Any], Dict[str, Any]]:
    """
    Execute candidates in parallel and combine outputs per strategy.
    Returns (winning_provider_result_or_None, ensemble_metadata_with_sub_invocations).
    """
    ens_cfg = (resilience_policy or {}).get("ensemble", {}) or {}
    max_models = max(2, int(ens_cfg.get("max_models", 3)))
    min_agreement = float(ens_cfg.get("min_agreement_threshold", 0.45))
    per_model_timeout = float(ens_cfg.get("per_model_timeout_seconds", 15.0))

    # Enforce residency invariant: filter strictly to tier1 when pin_tier1=True
    selected: List[Tuple[str, str]] = []
    for mid, tier in candidate_specs:
        if pin_tier1 and tier != "tier1":
            continue
        selected.append((mid, tier))
        if len(selected) >= max_models:
            break

    candidate_records: List[Dict[str, Any]] = []
    successes: List[Dict[str, Any]] = []
    sub_invocations: List[Dict[str, Any]] = []

    def _run_one(mid: str, tier: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            res = invoke_fn(messages, system_prompt, mid, tier)
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            qual = score_response_quality(res.answer, rag_chunks)
            if on_attempt is not None:
                on_attempt(mid, res.provider, res.tier, True, lat_ms, qual, "")
            return {"ok": True, "model": mid, "tier": res.tier, "res": res, "latency_ms": lat_ms, "quality": qual}
        except Exception as exc:
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if on_attempt is not None:
                on_attempt(mid, tier, tier, False, lat_ms, 0.0, str(exc))
            return {"ok": False, "model": mid, "tier": tier, "error": str(exc)[:200], "latency_ms": lat_ms}

    with ThreadPoolExecutor(max_workers=len(selected) or 1) as pool:
        future_map = {pool.submit(_run_one, mid, tier): (mid, tier) for mid, tier in selected}
        for fut in as_completed(future_map, timeout=per_model_timeout + 1.0):
            rec = fut.result()
            if rec["ok"]:
                res = rec["res"]
                successes.append(rec)
                sub_invocations.append(
                    {
                        "provider": res.provider,
                        "model": res.model,
                        "tier": res.tier,
                        "prompt_tokens": int(res.prompt_tokens),
                        "completion_tokens": int(res.completion_tokens),
                        "role": "ensemble_candidate",
                    }
                )
                candidate_records.append(
                    {
                        "model": res.model,
                        "provider": res.provider,
                        "tier": res.tier,
                        "status": "ok",
                        "latency_ms": rec["latency_ms"],
                        "quality_score": rec["quality"],
                        "prompt_tokens": int(res.prompt_tokens),
                        "completion_tokens": int(res.completion_tokens),
                    }
                )
            else:
                candidate_records.append(
                    {
                        "model": rec["model"],
                        "tier": rec["tier"],
                        "status": "error",
                        "latency_ms": rec["latency_ms"],
                        "error": rec["error"],
                    }
                )

    if not successes:
        return None, {
            "strategy": strategy,
            "candidates": candidate_records,
            "agreement_score": 0.0,
            "divergence_warning": True,
            "synthesizer_used": False,
            "sub_invocations": [],
        }

    # Compute pairwise agreement for every successful candidate
    pair_scores: List[float] = []
    for idx, item in enumerate(successes):
        peers = [
            compute_text_agreement(item["res"].answer, other["res"].answer)
            for j, other in enumerate(successes)
            if j != idx
        ]
        item["agreement"] = round(sum(peers) / len(peers), 4) if peers else 1.0
        if peers:
            pair_scores.extend(peers)

    avg_agreement = round(sum(pair_scores) / len(pair_scores), 4) if pair_scores else 1.0
    divergence_warning = len(successes) >= 2 and avg_agreement < min_agreement

    # Attach peer agreement to candidate_records
    agr_by_model = {s["res"].model: s["agreement"] for s in successes}
    for cr in candidate_records:
        if cr["status"] == "ok":
            cr["peer_agreement"] = agr_by_model.get(cr["model"], 1.0)

    def _model_reliability(mid: str) -> float:
        if pricing is not None and mid in pricing.models:
            return float(pricing.models[mid].get("reliability_score", 0.85))
        return 0.85

    if strategy == "ensemble_best_of":
        winner = max(
            successes,
            key=lambda s: (s["quality"], s["agreement"], _model_reliability(s["res"].model)),
        )
    else:
        winner = max(
            successes,
            key=lambda s: (s["agreement"], s["quality"], _model_reliability(s["res"].model)),
        )

    final_res = winner["res"]
    synthesizer_used = False
    synthesizer_model: Optional[str] = None

    if strategy == "ensemble_synthesize" and len(successes) >= 2:
        synth_model = str(
            ens_cfg.get("tier1_synthesizer_model", "apac.amazon.nova-pro-v1:0")
            if pin_tier1
            else ens_cfg.get("tier2_synthesizer_model", "@cf/meta/llama-3.3-70b-instruct-fp8-fast")
        )
        synth_tier = infer_model_tier(synth_model, pricing)
        if not (pin_tier1 and synth_tier != "tier1"):
            last_q = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), "")
            drafts = "\n\n".join(
                f"[Candidate {i + 1}: {s['res'].model}]\n{s['res'].answer}"
                for i, s in enumerate(successes)
            )
            synth_messages = [
                {
                    "role": "user",
                    "content": (
                        f"Original user query: {last_q}\n\n"
                        f"Combine the accurate facts from the {len(successes)} model candidates below into one clear, faithful response:\n\n{drafts}"
                    ),
                }
            ]
            t_syn = time.perf_counter()
            try:
                syn_res = invoke_fn(synth_messages, system_prompt, synth_model, synth_tier)
                lat_syn = round((time.perf_counter() - t_syn) * 1000.0, 2)
                syn_qual = score_response_quality(syn_res.answer, rag_chunks)
                if on_attempt is not None:
                    on_attempt(synth_model, syn_res.provider, syn_res.tier, True, lat_syn, syn_qual, "")
                sub_invocations.append(
                    {
                        "provider": syn_res.provider,
                        "model": syn_res.model,
                        "tier": syn_res.tier,
                        "prompt_tokens": int(syn_res.prompt_tokens),
                        "completion_tokens": int(syn_res.completion_tokens),
                        "role": "ensemble_synthesizer",
                    }
                )
                final_res = syn_res
                synthesizer_used = True
                synthesizer_model = syn_res.model
            except Exception as exc:
                lat_syn = round((time.perf_counter() - t_syn) * 1000.0, 2)
                if on_attempt is not None:
                    on_attempt(synth_model, synth_tier, synth_tier, False, lat_syn, 0.0, str(exc))

    report = {
        "strategy": strategy,
        "selected_model": final_res.model,
        "candidate_count": len(selected),
        "successful_count": len(successes),
        "agreement_score": avg_agreement,
        "divergence_warning": divergence_warning,
        "synthesizer_used": synthesizer_used,
        "synthesizer_model": synthesizer_model,
        "candidates": candidate_records,
        "sub_invocations": sub_invocations,
    }
    return final_res, report
