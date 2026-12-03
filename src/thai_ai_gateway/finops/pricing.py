"""Model pricing catalog & USD/THB FinOps cost calculator."""

from typing import Any, Dict, Tuple

from ..config import get_pricing_catalog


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
