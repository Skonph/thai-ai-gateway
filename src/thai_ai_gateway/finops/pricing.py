"""Model pricing catalog, USD/THB FinOps cost calculator & reliability/cost-aware auto-selector."""

from typing import Any, Dict, List, Optional, Set, Tuple

from ..config import get_pricing_catalog

_CAPABILITY_RANK: Dict[str, int] = {"simple": 1, "standard": 2, "complex": 3}


class PricingCatalog:
    def __init__(self, catalog: Dict[str, Any] | None = None):
        data = catalog if catalog is not None else get_pricing_catalog()
        self.thb_per_usd: float = float(data.get("thb_per_usd", 34.5))
        self.models: Dict[str, Dict[str, Any]] = data.get("models", {})

    def get_model_rates(self, model: str) -> Tuple[float, float]:
        """Return (input_per_1m_usd, output_per_1m_usd)."""
        meta = self.models.get(model)
        if meta:
            return float(meta["input_per_1m_usd"]), float(meta["output_per_1m_usd"])
        # Sensible default fallback for uncatalogued custom model IDs
        return 0.15, 0.60

    def calculate_cost(self, model: str, prompt_tokens: int, completion_tokens: int) -> Tuple[float, float]:
        """Return (cost_usd, cost_thb)."""
        in_rate, out_rate = self.get_model_rates(model)
        cost_usd = (prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0
        cost_thb = cost_usd * self.thb_per_usd
        return round(cost_usd, 8), round(cost_thb, 6)

    def estimate_savings_usd(self, model: str, tokens_saved: int, cache_hit: bool = False, completion_tokens_avoided: int = 0) -> float:
        in_rate, out_rate = self.get_model_rates(model)
        if cache_hit:
            usd = (tokens_saved * in_rate + completion_tokens_avoided * out_rate) / 1_000_000.0
        else:
            usd = (tokens_saved * in_rate) / 1_000_000.0
        return round(usd, 8)

    def select_optimal_model(
        self,
        task_complexity: str = "standard",
        requires_thailand_residency: bool = False,
        allowed_models: Optional[List[str]] = None,
        min_reliability: float = 0.85,
        provider_filter: Optional[str] = None,
        est_input_tokens: int = 500,
        est_output_tokens: int = 250,
        reliability_adjustments: Optional[Dict[str, float]] = None,
        excluded_models: Optional[Set[str]] = None,
        model_value_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
        value_routing_policy: Optional[Dict[str, Any]] = None,
        routing_objective: Optional[str] = None,
        return_candidates: bool = False,
    ) -> Dict[str, Any]:
        """
        Select the optimal model satisfying task complexity, reliability floor,
        quality floor, dynamic health/alarm adjustments, circuit-breaker exclusions,
        OU model allow-list, and Thailand residency requirements.

        When value routing is active (via model_value_profiles, value_routing_policy,
        or routing_objective), ranks candidates using AIP-C01 Domain 4 Price-to-Performance
        objectives:
          - balanced_value (default): composite_perf / est_cost^alpha
          - max_value_per_dollar:     composite_perf / est_cost
          - min_cost:                 lowest est_cost above reliability/quality floors
          - max_quality:              highest composite_perf
        """
        req_rank = _CAPABILITY_RANK.get(task_complexity, 2)
        allow_set = set(allowed_models) if allowed_models and "*" not in allowed_models else None
        penalties = reliability_adjustments or {}
        excluded = excluded_models or set()

        v_pol = value_routing_policy or {}
        use_value_mode = (
            (model_value_profiles is not None and bool(v_pol.get("enabled", True)))
            or (routing_objective is not None)
            or bool(v_pol.get("enabled", False) and value_routing_policy is not None)
        )
        effective_objective = (
            routing_objective
            or str(v_pol.get("optimization_objective", "balanced_value"))
        ).strip().lower()
        alpha = float(v_pol.get("cost_exponent_alpha", 0.65))
        min_quality_floor = float(v_pol.get("min_quality_floor", 0.70)) if use_value_mode else 0.0
        weights = (v_pol.get("weights") or {}) if use_value_mode else {}
        w_q = float(weights.get("quality", 0.40))
        w_r = float(weights.get("reliability", 0.25))
        w_f = float(weights.get("first_pass", 0.20))
        w_l = float(weights.get("latency", 0.15))
        w_sum = max(w_q + w_r + w_f + w_l, 1e-9)
        lat_target = float(v_pol.get("latency_target_ms", 1000.0))
        lat_max = float(v_pol.get("latency_max_ms", 5000.0))

        def _score_model(model_id: str, meta: Dict[str, Any], rel: float, est_cost: float) -> Dict[str, Any]:
            prof = (model_value_profiles or {}).get(model_id)
            if prof:
                q_score = float(prof.get("quality_score", meta.get("baseline_quality_score", 0.85)))
                fp_rate = float(prof.get("first_pass_rate", 0.92))
                avg_lat = float(prof.get("avg_latency_ms", meta.get("baseline_latency_ms", 900.0)))
                pareto_status = str(prof.get("pareto_status", "PARETO_OPTIMAL"))
                # Respect fresh reliability adjustments passed by caller even if profile was cached
                prof_rel = float(prof.get("reliability_score", rel))
                eff_rel = min(rel, prof_rel) if penalties.get(model_id, 0.0) > 0 else prof_rel
                comp_perf = float(prof.get("composite_performance", 0.0))
                if penalties.get(model_id, 0.0) > 0 or comp_perf <= 0.0:
                    lat_u = 1.0 if avg_lat <= lat_target else (0.0 if avg_lat >= lat_max else 1.0 - ((avg_lat - lat_target) / max(lat_max - lat_target, 1.0)))
                    comp_perf = (w_q * q_score + w_r * eff_rel + w_f * fp_rate + w_l * lat_u) / w_sum
                else:
                    eff_rel = prof_rel
            else:
                q_score = float(meta.get("baseline_quality_score", 0.85))
                fp_rate = 0.92
                avg_lat = float(meta.get("baseline_latency_ms", 900.0))
                lat_u = 1.0 if avg_lat <= lat_target else (0.0 if avg_lat >= lat_max else 1.0 - ((avg_lat - lat_target) / max(lat_max - lat_target, 1.0)))
                eff_rel = rel
                comp_perf = (w_q * q_score + w_r * eff_rel + w_f * fp_rate + w_l * lat_u) / w_sum
                pareto_status = "PARETO_OPTIMAL"

            comp_perf = max(0.0, min(1.0, comp_perf))
            cost_safe = max(est_cost, 1e-9)
            vpd_1k = comp_perf / max((est_cost * 1000.0 / max(est_input_tokens + est_output_tokens, 1)), 1e-6)
            bal_score = comp_perf / (cost_safe ** alpha)
            raw_vpd = comp_perf / cost_safe

            if not use_value_mode or effective_objective == "min_cost":
                sort_key = (est_cost, -comp_perf, -eff_rel, model_id)
            elif effective_objective == "max_quality":
                sort_key = (-comp_perf, est_cost, -eff_rel, model_id)
            elif effective_objective == "max_value_per_dollar":
                sort_key = (-raw_vpd, est_cost, -eff_rel, model_id)
            else:
                sort_key = (-bal_score, est_cost, -eff_rel, model_id)

            return {
                "model": model_id,
                "provider": meta.get("provider", "bedrock"),
                "tier": meta.get("tier", "tier1"),
                "capability_tier": meta.get("capability_tier", "standard"),
                "reliability_score": round(eff_rel, 4),
                "quality_score": round(q_score, 4),
                "composite_performance": round(comp_perf, 4),
                "avg_latency_ms": round(avg_lat, 2),
                "input_per_1m_usd": float(meta.get("input_per_1m_usd", 0.15)),
                "output_per_1m_usd": float(meta.get("output_per_1m_usd", 0.60)),
                "estimated_cost_usd": round(est_cost, 8),
                "estimated_cost_thb": round(est_cost * self.thb_per_usd, 6),
                "value_per_dollar": round(vpd_1k, 2),
                "balanced_value_score": round(bal_score, 4),
                "pareto_status": pareto_status,
                "_sort_key": sort_key,
            }

        def _filter_candidates(
            enforce_capability: bool,
            reliability_floor: float,
            quality_floor: float,
            respect_exclusions: bool = True,
        ) -> List[Dict[str, Any]]:
            candidates: List[Dict[str, Any]] = []
            for model_id, meta in self.models.items():
                if requires_thailand_residency and meta.get("tier") != "tier1":
                    continue
                if provider_filter and meta.get("provider") != provider_filter:
                    continue
                if allow_set is not None and model_id not in allow_set:
                    continue
                if respect_exclusions and model_id in excluded:
                    continue
                cap_rank = _CAPABILITY_RANK.get(str(meta.get("capability_tier", "standard")), 2)
                if enforce_capability and cap_rank < req_rank:
                    continue
                base_rel = float(meta.get("reliability_score", 0.85))
                rel = max(0.0, min(1.0, base_rel - float(penalties.get(model_id, 0.0))))
                if rel < reliability_floor:
                    continue
                in_rate = float(meta.get("input_per_1m_usd", 0.15))
                out_rate = float(meta.get("output_per_1m_usd", 0.60))
                est_cost = (est_input_tokens * in_rate + est_output_tokens * out_rate) / 1_000_000.0
                scored = _score_model(model_id, meta, rel, est_cost)
                if quality_floor > 0.0 and scored["quality_score"] < quality_floor:
                    continue
                if use_value_mode and effective_objective != "min_cost" and scored["reliability_score"] < reliability_floor:
                    continue
                candidates.append(scored)
            candidates.sort(key=lambda item: item["_sort_key"])
            return candidates

        ranked = _filter_candidates(True, min_reliability, min_quality_floor, True)
        if not ranked and min_quality_floor > 0.0:
            ranked = _filter_candidates(True, min_reliability, 0.0, True)
        if not ranked:
            ranked = _filter_candidates(True, 0.0, 0.0, True)
        if not ranked:
            ranked = _filter_candidates(False, 0.0, 0.0, True)
        if not ranked and excluded:
            ranked = _filter_candidates(False, 0.0, 0.0, False)

        if not ranked:
            fallback_id = "apac.amazon.nova-lite-v1:0" if requires_thailand_residency else "@cf/meta/llama-3.1-8b-instruct-fp8-fast"
            out = {
                "model": fallback_id,
                "provider": "bedrock" if requires_thailand_residency else "cloudflare",
                "tier": "tier1" if requires_thailand_residency else "tier2",
                "capability_tier": task_complexity,
                "reliability_score": 0.90,
                "quality_score": 0.85,
                "composite_performance": 0.87,
                "input_per_1m_usd": self.get_model_rates(fallback_id)[0],
                "output_per_1m_usd": self.get_model_rates(fallback_id)[1],
                "estimated_cost_usd": 0.0,
                "value_per_dollar": 0.0,
                "balanced_value_score": 0.0,
                "pareto_status": "PARETO_OPTIMAL",
                "routing_objective": effective_objective if use_value_mode else "min_cost",
                "task_complexity": task_complexity,
            }
            if return_candidates:
                out["candidates"] = []
            return out

        best = {k: v for k, v in ranked[0].items() if k != "_sort_key"}
        best["routing_objective"] = effective_objective if use_value_mode else "min_cost"
        best["task_complexity"] = task_complexity
        if return_candidates:
            best["candidates"] = [{k: v for k, v in c.items() if k != "_sort_key"} for c in ranked]
        return best
