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
    ) -> Dict[str, Any]:
        """
        Select the lowest-cost model that satisfies task complexity, reliability floor,
        dynamic health/alarm adjustments, circuit-breaker exclusions, OU model allow-list,
        and Thailand residency requirements.
        """
        req_rank = _CAPABILITY_RANK.get(task_complexity, 2)
        allow_set = set(allowed_models) if allowed_models and "*" not in allowed_models else None
        penalties = reliability_adjustments or {}
        excluded = excluded_models or set()

        def _filter_candidates(
            enforce_capability: bool,
            reliability_floor: float,
            respect_exclusions: bool = True,
        ) -> List[Tuple[float, float, str, Dict[str, Any]]]:
            candidates: List[Tuple[float, float, str, Dict[str, Any]]] = []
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
                # Sort ascending by estimated blended cost, tie-break by highest adjusted reliability
                candidates.append((est_cost, -rel, model_id, meta))
            candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            return candidates

        ranked = _filter_candidates(enforce_capability=True, reliability_floor=min_reliability, respect_exclusions=True)
        if not ranked:
            ranked = _filter_candidates(enforce_capability=True, reliability_floor=0.0, respect_exclusions=True)
        if not ranked:
            ranked = _filter_candidates(enforce_capability=False, reliability_floor=0.0, respect_exclusions=True)
        if not ranked and excluded:
            ranked = _filter_candidates(enforce_capability=False, reliability_floor=0.0, respect_exclusions=False)
        if not ranked:
            fallback_id = "apac.amazon.nova-lite-v1:0" if requires_thailand_residency else "@cf/meta/llama-3.1-8b-instruct-fp8-fast"
            return {
                "model": fallback_id,
                "provider": "bedrock" if requires_thailand_residency else "cloudflare",
                "tier": "tier1" if requires_thailand_residency else "tier2",
                "capability_tier": task_complexity,
                "reliability_score": 0.90,
                "input_per_1m_usd": self.get_model_rates(fallback_id)[0],
                "output_per_1m_usd": self.get_model_rates(fallback_id)[1],
                "estimated_cost_usd": 0.0,
                "task_complexity": task_complexity,
            }

        est_cost, neg_rel, best_id, best_meta = ranked[0]
        return {
            "model": best_id,
            "provider": best_meta.get("provider", "bedrock"),
            "tier": best_meta.get("tier", "tier1"),
            "capability_tier": best_meta.get("capability_tier", "standard"),
            "reliability_score": round(-neg_rel, 4),
            "input_per_1m_usd": float(best_meta["input_per_1m_usd"]),
            "output_per_1m_usd": float(best_meta["output_per_1m_usd"]),
            "estimated_cost_usd": round(est_cost, 8),
            "task_complexity": task_complexity,
        }
