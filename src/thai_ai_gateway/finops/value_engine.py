"""
AWS AIP-C01 Domain 4: Price-to-Performance Ratio Measurement & Business Value Engine.

Quantifies value delivered per USD/THB spent across foundation models using:
  - Composite performance score (Quality, Reliability, First-Pass Yield, Latency Utility)
  - Empirical-Bayes prior smoothing so cold-start models stay stable until enough live samples accrue
  - Per-tier Pareto frontier classification (PARETO_OPTIMAL vs DOMINATED)
  - Quality-gated routing savings & value multiplier against configured frontier baselines
  - Per-OU Business Value showback and actionable FinOps recommendations
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..routing.resilience import DynamicHealthAdjuster
from ..storage.sqlite_store import SqliteGatewayStore
from .pricing import PricingCatalog

VALID_OPTIMIZATION_OBJECTIVES: Tuple[str, ...] = (
    "balanced_value",
    "max_value_per_dollar",
    "min_cost",
    "max_quality",
)

_CAPABILITY_RANK: Dict[str, int] = {"simple": 1, "standard": 2, "complex": 3}

DEFAULT_VALUE_ROUTING_POLICY: Dict[str, Any] = {
    "enabled": True,
    "optimization_objective": "balanced_value",
    "cost_exponent_alpha": 0.65,
    "min_quality_floor": 0.70,
    "prior_smoothing_k": 5,
    "feedback_smoothing_k": 5,
    "lookback_days": 30,
    "weights": {
        "quality": 0.40,
        "reliability": 0.25,
        "first_pass": 0.10,
        "task_completion": 0.10,
        "latency": 0.15,
    },
    "latency_target_ms": 1000.0,
    "latency_max_ms": 5000.0,
    "tier1_baseline_model": "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "tier2_baseline_model": "gpt-4o",
    "exploration_epsilon": 0.0,
}


def merge_value_policy(policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    merged = dict(DEFAULT_VALUE_ROUTING_POLICY)
    merged["weights"] = dict(DEFAULT_VALUE_ROUTING_POLICY["weights"])
    if policy:
        for k, v in policy.items():
            if k == "weights" and isinstance(v, dict):
                merged["weights"].update(v)
            else:
                merged[k] = v
    return merged


def latency_utility(latency_ms: float, target_ms: float = 1000.0, max_ms: float = 5000.0) -> float:
    if latency_ms <= target_ms:
        return 1.0
    if latency_ms >= max_ms or max_ms <= target_ms:
        return 0.0
    return max(0.0, min(1.0, 1.0 - ((latency_ms - target_ms) / (max_ms - target_ms))))


def compute_composite_performance(
    quality: float,
    reliability: float,
    first_pass_rate: float,
    latency_ms: float,
    policy: Optional[Dict[str, Any]] = None,
    task_completion_rate: Optional[float] = None,
) -> Dict[str, float]:
    pol = merge_value_policy(policy)
    w = pol["weights"]
    w_q = float(w.get("quality", 0.40))
    w_r = float(w.get("reliability", 0.25))
    w_f = float(w.get("first_pass", 0.10))
    w_t = float(w.get("task_completion", 0.10)) if task_completion_rate is not None else 0.0
    w_l = float(w.get("latency", 0.15))
    w_sum = max(w_q + w_r + w_f + w_t + w_l, 1e-9)

    lat_u = latency_utility(
        float(latency_ms),
        float(pol.get("latency_target_ms", 1000.0)),
        float(pol.get("latency_max_ms", 5000.0)),
    )
    tc_val = max(0.0, min(1.0, float(task_completion_rate))) if task_completion_rate is not None else 0.0
    score = (
        w_q * max(0.0, min(1.0, float(quality)))
        + w_r * max(0.0, min(1.0, float(reliability)))
        + w_f * max(0.0, min(1.0, float(first_pass_rate)))
        + w_t * tc_val
        + w_l * lat_u
    ) / w_sum
    return {
        "composite_performance": round(max(0.0, min(1.0, score)), 4),
        "latency_utility": round(lat_u, 4),
    }


def classify_pareto_frontier(profiles: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """
    Annotate each model profile with pareto_status ('PARETO_OPTIMAL' or 'DOMINATED')
    strictly within its own residency tier (Tier-1 Thailand vs Tier-2 Global Edge).
    """
    by_tier: Dict[str, List[str]] = {}
    for mid, prof in profiles.items():
        tr = str(prof.get("tier", "tier1"))
        by_tier.setdefault(tr, []).append(mid)

    for tr, mids in by_tier.items():
        for a_id in mids:
            a = profiles[a_id]
            a_rank = _CAPABILITY_RANK.get(str(a.get("capability_tier", "standard")), 2)
            a_cost = float(a.get("avg_cost_per_1k_usd", 0.0))
            a_perf = float(a.get("composite_performance", 0.0))
            dominated_by: Optional[str] = None
            for b_id in mids:
                if b_id == a_id:
                    continue
                b = profiles[b_id]
                b_rank = _CAPABILITY_RANK.get(str(b.get("capability_tier", "standard")), 2)
                b_cost = float(b.get("avg_cost_per_1k_usd", 0.0))
                b_perf = float(b.get("composite_performance", 0.0))
                if (
                    b_rank >= a_rank
                    and b_cost <= a_cost + 1e-12
                    and b_perf >= a_perf - 1e-12
                    and (b_cost < a_cost - 1e-12 or b_perf > a_perf + 1e-12)
                ):
                    dominated_by = b_id
                    break
            a["pareto_status"] = "DOMINATED" if dominated_by else "PARETO_OPTIMAL"
            a["dominated_by"] = dominated_by
    return profiles


class ModelValueEngine:
    def __init__(
        self,
        store: SqliteGatewayStore,
        pricing: PricingCatalog,
        health_adjuster: Optional[DynamicHealthAdjuster] = None,
    ):
        self.store = store
        self.pricing = pricing
        self.health_adjuster = health_adjuster

    def get_policy(self) -> Dict[str, Any]:
        return merge_value_policy(self.store.get_policy("value_routing_policy"))

    def _baseline_model_for_tier(self, tier: str, policy: Dict[str, Any]) -> str:
        if tier == "tier1":
            return str(policy.get("tier1_baseline_model", "global.anthropic.claude-sonnet-4-5-20250929-v1:0"))
        return str(policy.get("tier2_baseline_model", "gpt-4o"))

    def _baseline_composite_prior(self, model_id: str, policy: Dict[str, Any]) -> float:
        meta = self.pricing.models.get(model_id, {})
        q = float(meta.get("baseline_quality_score", 0.95))
        rel = float(meta.get("reliability_score", 0.97))
        lat = float(meta.get("baseline_latency_ms", 1500.0))
        return compute_composite_performance(q, rel, 0.92, lat, policy)["composite_performance"]

    def get_model_profiles(
        self,
        lookback_days: Optional[int] = None,
        ou_id: Optional[str] = None,
        tier: Optional[str] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        pol = merge_value_policy(policy if policy is not None else self.store.get_policy("value_routing_policy"))
        days = int(lookback_days if lookback_days is not None else pol.get("lookback_days", 30))
        since_utc = (datetime.now(timezone.utc) - timedelta(days=max(days, 1))).isoformat()
        rows = self.store.query_model_value_telemetry(since_utc=since_utc, ou_id=ou_id, tier=tier, limit=10000)
        fb_rows = self.store.query_user_feedback(since_utc=since_utc, ou_id=ou_id, limit=10000)
        fb_by_model: Dict[str, Dict[str, Any]] = {}
        for fb in fb_rows:
            fm = str(fb.get("model") or "")
            if not fm:
                continue
            fmb = fb_by_model.setdefault(
                fm, {"count": 0, "completed": 0, "rating_sum": 0, "rating_count": 0}
            )
            fmb["count"] += 1
            fmb["completed"] += 1 if int(fb.get("task_completed", 0)) else 0
            if fb.get("rating") is not None:
                fmb["rating_sum"] += int(fb["rating"])
                fmb["rating_count"] += 1

        agg: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            mid = str(r["model"])
            bucket = agg.setdefault(
                mid,
                {
                    "n": 0,
                    "sum_q": 0.0,
                    "sum_g": 0.0,
                    "sum_ok": 0,
                    "sum_fp": 0,
                    "sum_rep": 0,
                    "sum_lat": 0.0,
                    "sum_toks": 0,
                    "sum_cost": 0.0,
                    "sum_base_cost": 0.0,
                    "sum_savings": 0.0,
                    "sum_opt_savings": 0.0,
                },
            )
            bucket["n"] += 1
            bucket["sum_q"] += float(r["quality_score"])
            bucket["sum_g"] += float(r["groundedness_score"])
            bucket["sum_ok"] += int(r["succeeded"])
            bucket["sum_fp"] += int(r["first_pass_ok"])
            bucket["sum_rep"] += int(r["repaired"])
            bucket["sum_lat"] += float(r["latency_ms"])
            bucket["sum_toks"] += int(r["prompt_tokens"]) + int(r["completion_tokens"])
            bucket["sum_cost"] += float(r["effective_cost_usd"])
            bucket["sum_base_cost"] += float(r["baseline_cost_usd"])
            bucket["sum_savings"] += float(r["routing_savings_usd"])
            bucket["sum_opt_savings"] += float(r.get("optimizer_savings_usd", 0.0))

        k = max(0, int(pol.get("prior_smoothing_k", 5)))
        fb_k = max(0, int(pol.get("feedback_smoothing_k", 5)))
        alpha = float(pol.get("cost_exponent_alpha", 0.65))
        penalties = self.health_adjuster.get_penalties() if self.health_adjuster else {}

        profiles: Dict[str, Dict[str, Any]] = {}
        for mid, meta in self.pricing.models.items():
            m_tier = str(meta.get("tier", "tier1"))
            if tier and m_tier != tier:
                continue
            in_rate = float(meta.get("input_per_1m_usd", 0.15))
            out_rate = float(meta.get("output_per_1m_usd", 0.60))
            prior_q = float(meta.get("baseline_quality_score", 0.85))
            prior_rel = float(meta.get("reliability_score", 0.85))
            prior_fp = 0.92
            prior_lat = float(meta.get("baseline_latency_ms", 900.0))
            prior_cost_1k = (600.0 * in_rate + 400.0 * out_rate) / 1_000_000.0

            b = agg.get(mid)
            n = int(b["n"]) if b else 0
            denom = float(k + n) if (k + n) > 0 else 1.0

            if n > 0 and b is not None:
                live_q = b["sum_q"] / n
                live_g = b["sum_g"] / n
                live_ok = b["sum_ok"] / n
                live_fp = b["sum_fp"] / n
                live_lat = b["sum_lat"] / n
                obs_cost_1k = (b["sum_cost"] / (b["sum_toks"] / 1000.0)) if b["sum_toks"] > 0 else prior_cost_1k
                smoothed_q = (k * prior_q + b["sum_q"]) / denom
                smoothed_rel = (k * prior_rel + b["sum_ok"]) / denom
                smoothed_fp = (k * prior_fp + b["sum_fp"]) / denom
                smoothed_lat = (k * prior_lat + b["sum_lat"]) / denom
                smoothed_cost_1k = (k * prior_cost_1k + n * obs_cost_1k) / denom
                total_spend = b["sum_cost"]
                total_base = b["sum_base_cost"]
                total_save = b["sum_savings"]
                total_opt_save = b["sum_opt_savings"]
            else:
                live_q = prior_q
                live_g = prior_q
                live_ok = prior_rel
                live_fp = prior_fp
                live_lat = prior_lat
                smoothed_q = prior_q
                smoothed_rel = prior_rel
                smoothed_fp = prior_fp
                smoothed_lat = prior_lat
                smoothed_cost_1k = prior_cost_1k
                total_spend = 0.0
                total_base = 0.0
                total_save = 0.0
                total_opt_save = 0.0

            fmb = fb_by_model.get(mid)
            fb_count = int(fmb["count"]) if fmb else 0
            fb_completed = int(fmb["completed"]) if fmb else 0
            verified_tc_rate = round(fb_completed / fb_count, 4) if fb_count > 0 else None
            avg_rating = (
                round(fmb["rating_sum"] / fmb["rating_count"], 2)
                if (fmb and fmb["rating_count"] > 0)
                else None
            )
            tc_denom = float(fb_k + fb_count) if (fb_k + fb_count) > 0 else 1.0
            smoothed_tc = (fb_k * smoothed_fp + fb_completed) / tc_denom if fb_count > 0 else smoothed_fp

            penalty = float(penalties.get(mid, 0.0))
            eff_rel = max(0.0, min(1.0, smoothed_rel - penalty))
            comp = compute_composite_performance(
                smoothed_q,
                eff_rel,
                smoothed_fp,
                smoothed_lat,
                pol,
                task_completion_rate=smoothed_tc,
            )
            comp_perf = comp["composite_performance"]
            cost_floor = max(smoothed_cost_1k, 1e-6)
            cost_1k_thb = smoothed_cost_1k * self.pricing.thb_per_usd
            vpd = comp_perf / cost_floor
            vp_1k_thb = comp_perf / max(cost_1k_thb, 1e-6)
            bal_score = comp_perf / (cost_floor ** alpha)

            profiles[mid] = {
                "model": mid,
                "provider": str(meta.get("provider", "bedrock")),
                "tier": m_tier,
                "residency": str(meta.get("residency", "thailand_apac")),
                "capability_tier": str(meta.get("capability_tier", "standard")),
                "input_per_1m_usd": in_rate,
                "output_per_1m_usd": out_rate,
                "sample_count": n,
                "quality_score": round(smoothed_q, 4),
                "reliability_score": round(eff_rel, 4),
                "first_pass_rate": round(smoothed_fp, 4),
                "feedback_count": fb_count,
                "verified_task_completion_rate": verified_tc_rate,
                "smoothed_task_completion_rate": round(smoothed_tc, 4),
                "avg_user_rating": avg_rating,
                "avg_latency_ms": round(smoothed_lat, 2),
                "latency_utility": comp["latency_utility"],
                "health_penalty": round(penalty, 4),
                "composite_performance": comp_perf,
                "avg_cost_per_1k_usd": round(smoothed_cost_1k, 6),
                "avg_cost_per_1k_thb": round(cost_1k_thb, 4),
                "value_per_dollar": round(vpd, 2),
                "value_per_1k_thb": round(vp_1k_thb, 2),
                "balanced_value_score": round(bal_score, 4),
                "live_quality_avg": round(live_q, 4),
                "live_groundedness_avg": round(live_g, 4),
                "live_success_rate": round(live_ok, 4),
                "live_first_pass_rate": round(live_fp, 4),
                "live_avg_latency_ms": round(live_lat, 2),
                "total_spend_usd": round(total_spend, 6),
                "total_baseline_cost_usd": round(total_base, 6),
                "total_routing_savings_usd": round(total_save, 6),
                "total_routing_savings_thb": round(total_save * self.pricing.thb_per_usd, 4),
                "total_optimizer_savings_usd": round(total_opt_save, 6),
                "pareto_status": "PARETO_OPTIMAL",
                "dominated_by": None,
            }

        return classify_pareto_frontier(profiles)

    def record_outcome(
        self,
        *,
        ou_id: str,
        model: str,
        provider: str,
        tier: str,
        task_complexity: str,
        quality_score: float,
        groundedness_score: float,
        first_pass_ok: bool,
        repaired: bool,
        succeeded: bool,
        latency_ms: float,
        prompt_tokens: int,
        completion_tokens: int,
        effective_cost_usd: float,
        optimizer_savings_usd: float = 0.0,
        routing_objective: str = "balanced_value",
        event_id: str = "",
        function_name: str = "general_chat",
        user_id: str = "",
        timestamp_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        pol = self.get_policy()
        min_q = float(pol.get("min_quality_floor", 0.70))
        norm_tier = tier if tier in ("tier1", "tier2") else ("tier1" if "bedrock" in provider.lower() else "tier2")
        baseline_model = self._baseline_model_for_tier(norm_tier, pol)
        baseline_cost_usd, _ = self.pricing.calculate_cost(baseline_model, prompt_tokens, completion_tokens)

        # Quality-gated routing savings: never claim savings on failed/degraded or below-floor responses
        if succeeded and quality_score >= min_q:
            routing_savings_usd = round(max(0.0, baseline_cost_usd - float(effective_cost_usd)), 8)
        else:
            routing_savings_usd = 0.0

        self.store.insert_model_value_telemetry(
            ou_id=ou_id,
            model=model,
            provider=provider,
            tier=norm_tier,
            task_complexity=task_complexity,
            quality_score=float(quality_score),
            groundedness_score=float(groundedness_score),
            first_pass_ok=bool(first_pass_ok),
            repaired=bool(repaired),
            succeeded=bool(succeeded),
            latency_ms=float(latency_ms),
            prompt_tokens=int(prompt_tokens),
            completion_tokens=int(completion_tokens),
            effective_cost_usd=float(effective_cost_usd),
            baseline_model=baseline_model,
            baseline_cost_usd=float(baseline_cost_usd),
            routing_savings_usd=routing_savings_usd,
            optimizer_savings_usd=float(optimizer_savings_usd),
            routing_objective=routing_objective,
            event_id=str(event_id or ""),
            function_name=str(function_name or "general_chat"),
            user_id=str(user_id or ""),
            timestamp_utc=timestamp_utc,
        )

        eff_perf = compute_composite_performance(
            quality_score,
            1.0 if succeeded else 0.0,
            1.0 if first_pass_ok else 0.0,
            latency_ms,
            pol,
        )["composite_performance"]
        base_perf = self._baseline_composite_prior(baseline_model, pol)
        if effective_cost_usd > 0 and baseline_cost_usd > 0 and succeeded:
            val_mult = round((eff_perf / effective_cost_usd) / max(base_perf / baseline_cost_usd, 1e-9), 2)
        else:
            val_mult = 1.0

        return {
            "baseline_model": baseline_model,
            "baseline_cost_usd": round(baseline_cost_usd, 8),
            "routing_savings_usd": routing_savings_usd,
            "routing_savings_thb": round(routing_savings_usd * self.pricing.thb_per_usd, 6),
            "value_multiplier_vs_baseline": val_mult,
        }

    def get_business_value_analytics(
        self,
        days: int = 30,
        ou_id: Optional[str] = None,
        tier: Optional[str] = None,
    ) -> Dict[str, Any]:
        pol = self.get_policy()
        days_clamped = max(1, min(365, int(days)))
        since_utc = (datetime.now(timezone.utc) - timedelta(days=days_clamped)).isoformat()
        rows = self.store.query_model_value_telemetry(since_utc=since_utc, ou_id=ou_id, tier=tier, limit=10000)
        fb_rows = self.store.query_user_feedback(since_utc=since_utc, ou_id=ou_id, limit=10000)
        fb_by_event: Dict[str, Dict[str, Any]] = {
            str(fb["event_id"]): fb for fb in fb_rows if fb.get("event_id")
        }
        profiles = self.get_model_profiles(lookback_days=days_clamped, ou_id=ou_id, tier=tier, policy=pol)

        total_reqs = len(rows)
        actual_usd = sum(float(r["effective_cost_usd"]) for r in rows)
        baseline_usd = sum(float(r["baseline_cost_usd"]) for r in rows)
        route_save_usd = sum(float(r["routing_savings_usd"]) for r in rows)
        opt_save_usd = sum(float(r.get("optimizer_savings_usd", 0.0)) for r in rows)
        total_save_usd = route_save_usd + opt_save_usd
        denom_base = baseline_usd + opt_save_usd
        savings_pct = round((total_save_usd / denom_base) * 100.0, 2) if denom_base > 0 else 0.0

        if total_reqs > 0:
            avg_q = sum(float(r["quality_score"]) for r in rows) / total_reqs
            avg_ok = sum(int(r["succeeded"]) for r in rows) / total_reqs
            avg_fp = sum(int(r["first_pass_ok"]) for r in rows) / total_reqs
            avg_lat = sum(float(r["latency_ms"]) for r in rows) / total_reqs
            avg_perf = compute_composite_performance(avg_q, avg_ok, avg_fp, avg_lat, pol)["composite_performance"]
            base_perf_sum = sum(self._baseline_composite_prior(str(r["baseline_model"]), pol) for r in rows)
            avg_base_perf = base_perf_sum / total_reqs
            if actual_usd > 0 and baseline_usd > 0:
                val_mult = round((avg_perf / actual_usd) / max(avg_base_perf / baseline_usd, 1e-9), 2)
            else:
                val_mult = 1.0
        else:
            avg_q = 0.0
            avg_fp = 0.0
            avg_lat = 0.0
            avg_perf = 0.0
            val_mult = 1.0

        # Daily trend by ICT date + OU showback + Function-level business metrics
        daily_map: Dict[str, Dict[str, Any]] = {}
        ou_map: Dict[str, Dict[str, Any]] = {}
        func_map: Dict[str, Dict[str, Any]] = {}
        total_fb = 0
        total_verified_completed = 0
        total_est_completed = 0
        total_rated = 0
        total_satisfied = 0

        for r in rows:
            d = str(r.get("date_ict") or r.get("date_utc") or "")
            db = daily_map.setdefault(
                d,
                {
                    "date_ict": d,
                    "requests": 0,
                    "actual_spend_usd": 0.0,
                    "baseline_spend_usd": 0.0,
                    "savings_usd": 0.0,
                    "quality_sum": 0.0,
                },
            )
            db["requests"] += 1
            db["actual_spend_usd"] += float(r["effective_cost_usd"])
            db["baseline_spend_usd"] += float(r["baseline_cost_usd"])
            db["savings_usd"] += float(r["routing_savings_usd"]) + float(r.get("optimizer_savings_usd", 0.0))
            db["quality_sum"] += float(r["quality_score"])

            ou = str(r["ou_id"])
            ob = ou_map.setdefault(
                ou,
                {
                    "ou_id": ou,
                    "requests": 0,
                    "actual_spend_usd": 0.0,
                    "baseline_spend_usd": 0.0,
                    "savings_usd": 0.0,
                    "optimizer_savings_usd": 0.0,
                    "quality_sum": 0.0,
                },
            )
            ob["requests"] += 1
            ob["actual_spend_usd"] += float(r["effective_cost_usd"])
            ob["baseline_spend_usd"] += float(r["baseline_cost_usd"])
            ob["savings_usd"] += float(r["routing_savings_usd"])
            ob["optimizer_savings_usd"] += float(r.get("optimizer_savings_usd", 0.0))
            ob["quality_sum"] += float(r["quality_score"])

            fn_name = str(r.get("function_name") or "general_chat")
            ev_id = str(r.get("event_id") or "")
            fb = fb_by_event.get(ev_id) if ev_id else None
            fn_b = func_map.setdefault(
                fn_name,
                {
                    "function_name": fn_name,
                    "requests": 0,
                    "actual_spend_usd": 0.0,
                    "feedback_count": 0,
                    "verified_completed_tasks": 0,
                    "estimated_completed_tasks": 0,
                    "rated_count": 0,
                    "satisfied_count": 0,
                },
            )
            fn_b["requests"] += 1
            fn_b["actual_spend_usd"] += float(r["effective_cost_usd"])
            if fb is not None:
                is_done = bool(int(fb.get("task_completed", 0)))
                fn_b["feedback_count"] += 1
                total_fb += 1
                if is_done:
                    fn_b["verified_completed_tasks"] += 1
                    fn_b["estimated_completed_tasks"] += 1
                    total_verified_completed += 1
                    total_est_completed += 1
                if fb.get("rating") is not None:
                    r_val = int(fb["rating"])
                    fn_b["rated_count"] += 1
                    total_rated += 1
                    if r_val >= 4:
                        fn_b["satisfied_count"] += 1
                        total_satisfied += 1
            else:
                if int(r["succeeded"]) and int(r["first_pass_ok"]):
                    fn_b["estimated_completed_tasks"] += 1
                    total_est_completed += 1

        daily_trend = [
            {
                "date_ict": b["date_ict"],
                "requests": b["requests"],
                "actual_spend_usd": round(b["actual_spend_usd"], 6),
                "baseline_spend_usd": round(b["baseline_spend_usd"], 6),
                "savings_usd": round(b["savings_usd"], 6),
                "avg_quality": round(b["quality_sum"] / b["requests"], 4),
            }
            for b in sorted(daily_map.values(), key=lambda x: x["date_ict"])
        ]

        fx = self.pricing.thb_per_usd
        by_function: List[Dict[str, Any]] = []
        for b in sorted(func_map.values(), key=lambda x: x["actual_spend_usd"], reverse=True):
            reqs = max(1, b["requests"])
            est_done = b["estimated_completed_tasks"]
            fb_c = b["feedback_count"]
            cost_fn_usd = b["actual_spend_usd"] / reqs
            cost_done_usd = (b["actual_spend_usd"] / est_done) if est_done > 0 else None
            by_function.append(
                {
                    "function_name": b["function_name"],
                    "requests": b["requests"],
                    "actual_spend_usd": round(b["actual_spend_usd"], 6),
                    "actual_spend_thb": round(b["actual_spend_usd"] * fx, 4),
                    "cost_per_function_usd": round(cost_fn_usd, 6),
                    "cost_per_function_thb": round(cost_fn_usd * fx, 4),
                    "feedback_count": fb_c,
                    "verified_completed_tasks": b["verified_completed_tasks"],
                    "estimated_completed_tasks": est_done,
                    "verified_task_completion_rate": round(b["verified_completed_tasks"] / fb_c, 4) if fb_c > 0 else None,
                    "task_completion_rate": round(est_done / reqs, 4),
                    "cost_per_completed_task_usd": round(cost_done_usd, 6) if cost_done_usd is not None else None,
                    "cost_per_completed_task_thb": round(cost_done_usd * fx, 4) if cost_done_usd is not None else None,
                    "user_satisfaction_rate": (
                        round(b["satisfied_count"] / b["rated_count"], 4) if b["rated_count"] > 0 else None
                    ),
                }
            )
        ou_showback = []
        for b in sorted(ou_map.values(), key=lambda x: x["savings_usd"] + x["optimizer_savings_usd"], reverse=True):
            tot_s = b["savings_usd"] + b["optimizer_savings_usd"]
            den = b["baseline_spend_usd"] + b["optimizer_savings_usd"]
            ou_showback.append(
                {
                    "ou_id": b["ou_id"],
                    "requests": b["requests"],
                    "actual_spend_usd": round(b["actual_spend_usd"], 6),
                    "actual_spend_thb": round(b["actual_spend_usd"] * fx, 4),
                    "baseline_spend_usd": round(b["baseline_spend_usd"], 6),
                    "savings_usd": round(tot_s, 6),
                    "savings_thb": round(tot_s * fx, 4),
                    "routing_savings_usd": round(b["savings_usd"], 6),
                    "optimizer_savings_usd": round(b["optimizer_savings_usd"], 6),
                    "savings_pct": round((tot_s / den) * 100.0, 2) if den > 0 else 0.0,
                    "avg_quality": round(b["quality_sum"] / b["requests"], 4),
                }
            )

        models_sorted = sorted(
            profiles.values(),
            key=lambda m: (m["balanced_value_score"], m["value_per_dollar"], m["composite_performance"]),
            reverse=True,
        )

        # Actionable AIP-C01 FinOps recommendations
        recommendations: List[Dict[str, Any]] = []
        min_q = float(pol.get("min_quality_floor", 0.70))
        for m in models_sorted:
            if m["pareto_status"] == "DOMINATED" and m["sample_count"] > 0:
                recommendations.append(
                    {
                        "type": "SHIFT_DOMINATED_MODEL",
                        "severity": "medium",
                        "model": m["model"],
                        "recommended_replacement": m["dominated_by"],
                        "message": (
                            f"Model '{m['model']}' ({m['sample_count']} reqs) is Pareto-dominated by "
                            f"'{m['dominated_by']}' inside {m['tier']}. Switch callers to model='auto' to capture better value per dollar."
                        ),
                    }
                )
            elif m["sample_count"] >= 3 and m["quality_score"] < min_q:
                recommendations.append(
                    {
                        "type": "QUALITY_BELOW_FLOOR",
                        "severity": "high",
                        "model": m["model"],
                        "recommended_replacement": "auto",
                        "message": (
                            f"Model '{m['model']}' smoothed quality ({m['quality_score']:.2f}) is below floor ({min_q:.2f}); "
                            "auto-router has deprioritized it."
                        ),
                    }
                )
        if not recommendations:
            recommendations.append(
                {
                    "type": "OPTIMAL_POSTURE",
                    "severity": "info",
                    "model": None,
                    "recommended_replacement": None,
                    "message": "Active traffic is operating on Pareto-optimal models above the configured quality floor.",
                }
            )

        return {
            "window_days": days_clamped,
            "thb_per_usd": fx,
            "policy": pol,
            "kpis": {
                "requests_measured": total_reqs,
                "actual_spend_usd": round(actual_usd, 6),
                "actual_spend_thb": round(actual_usd * fx, 4),
                "baseline_equivalent_usd": round(baseline_usd, 6),
                "baseline_equivalent_thb": round(baseline_usd * fx, 4),
                "smart_routing_savings_usd": round(route_save_usd, 6),
                "smart_routing_savings_thb": round(route_save_usd * fx, 4),
                "optimizer_savings_usd": round(opt_save_usd, 6),
                "optimizer_savings_thb": round(opt_save_usd * fx, 4),
                "total_business_value_saved_usd": round(total_save_usd, 6),
                "total_business_value_saved_thb": round(total_save_usd * fx, 4),
                "savings_pct": savings_pct,
                "avg_composite_performance": round(avg_perf, 4),
                "avg_quality_score": round(avg_q, 4),
                "first_pass_rate": round(avg_fp, 4),
                "avg_latency_ms": round(avg_lat, 2),
                "value_multiplier_vs_baseline": val_mult,
                "feedback_count": total_fb,
                "verified_task_completion_rate": (
                    round(total_verified_completed / total_fb, 4) if total_fb > 0 else None
                ),
                "overall_task_completion_rate": (
                    round(total_est_completed / total_reqs, 4) if total_reqs > 0 else 0.0
                ),
                "avg_cost_per_completed_task_usd": (
                    round(actual_usd / total_est_completed, 6) if total_est_completed > 0 else None
                ),
                "avg_cost_per_completed_task_thb": (
                    round((actual_usd / total_est_completed) * fx, 4) if total_est_completed > 0 else None
                ),
                "user_satisfaction_rate": (
                    round(total_satisfied / total_rated, 4) if total_rated > 0 else None
                ),
            },
            "models": models_sorted,
            "by_function": by_function,
            "daily_trend": daily_trend,
            "ou_showback": ou_showback,
            "recommendations": recommendations,
        }

    def simulate_routing(
        self,
        task_complexity: str = "standard",
        requires_thailand_residency: bool = False,
        allowed_models: Optional[List[str]] = None,
        est_input_tokens: int = 800,
        est_output_tokens: int = 400,
        routing_objective: Optional[str] = None,
    ) -> Dict[str, Any]:
        pol = self.get_policy()
        profiles = self.get_model_profiles(policy=pol)
        effective_obj = (routing_objective or pol.get("optimization_objective", "balanced_value")).strip().lower()
        if effective_obj not in VALID_OPTIMIZATION_OBJECTIVES:
            raise ValueError(f"Invalid routing_objective '{effective_obj}'. Must be one of {VALID_OPTIMIZATION_OBJECTIVES}")
        prov_filter = "bedrock" if requires_thailand_residency else None
        decision = self.pricing.select_optimal_model(
            task_complexity=task_complexity,
            requires_thailand_residency=requires_thailand_residency,
            allowed_models=allowed_models,
            provider_filter=prov_filter,
            est_input_tokens=est_input_tokens,
            est_output_tokens=est_output_tokens,
            reliability_adjustments=self.health_adjuster.get_penalties() if self.health_adjuster else None,
            model_value_profiles=profiles,
            value_routing_policy=pol,
            routing_objective=effective_obj,
            return_candidates=True,
        )
        tier = "tier1" if requires_thailand_residency else "tier2"
        baseline_model = self._baseline_model_for_tier(tier, pol)
        base_cost_usd, base_cost_thb = self.pricing.calculate_cost(baseline_model, est_input_tokens, est_output_tokens)
        est_cost = float(decision.get("estimated_cost_usd", 0.0))
        saved_usd = max(0.0, base_cost_usd - est_cost)
        return {
            "selected": {k: v for k, v in decision.items() if k != "candidates"},
            "routing_objective": effective_obj,
            "baseline_model": baseline_model,
            "baseline_estimated_cost_usd": round(base_cost_usd, 8),
            "baseline_estimated_cost_thb": round(base_cost_thb, 6),
            "estimated_savings_usd": round(saved_usd, 8),
            "estimated_savings_thb": round(saved_usd * self.pricing.thb_per_usd, 6),
            "candidates": decision.get("candidates", []),
        }
