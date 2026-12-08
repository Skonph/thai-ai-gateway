"""
Graceful Degradation, Circuit Breakers, Dynamic Health Demotion & Deterministic Fallbacks.

Strict PDPA Invariant:
  When requires_thailand_residency=True (or confidential/restricted/internal traffic),
  fallback chains stay 100% pinned to Tier-1 (AWS Bedrock ap-southeast-7 / APAC profiles)
  and NEVER cross into Tier-2 providers. If all Tier-1 FMs fail, the gateway degrades
  to an in-VPC deterministic extractive RAG or rule-based responder.
"""

from dataclasses import dataclass
import re
import threading
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from ..finops.pricing import PricingCatalog


_WORD_RE = re.compile(r"[A-Za-z0-9\u0E00-\u0E7F]{2,}")


@dataclass
class _CircuitEntry:
    state: str = "closed"  # closed | open | half_open
    consecutive_failures: int = 0
    opened_at: float = 0.0
    recovery_timeout_seconds: float = 60.0
    half_open_in_flight: int = 0
    last_error: str = ""
    total_trips: int = 0


class ModelCircuitBreakerRegistry:
    """Thread-safe per-model circuit breaker preventing cascading FM failure latency."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._circuits: Dict[str, _CircuitEntry] = {}

    def _refresh_state_locked(self, entry: _CircuitEntry, now: float) -> str:
        if entry.state == "open" and (now - entry.opened_at) >= entry.recovery_timeout_seconds:
            entry.state = "half_open"
            entry.half_open_in_flight = 0
        return entry.state

    def allow_request(self, model_id: str, cfg: Optional[Dict[str, Any]] = None) -> bool:
        cb_cfg = cfg or {}
        max_probes = int(cb_cfg.get("half_open_max_probes", 1))
        now = time.monotonic()
        with self._lock:
            entry = self._circuits.setdefault(model_id, _CircuitEntry())
            state = self._refresh_state_locked(entry, now)
            if state == "closed":
                return True
            if state == "open":
                return False
            # half_open
            if entry.half_open_in_flight < max_probes:
                entry.half_open_in_flight += 1
                return True
            return False

    def record_success(self, model_id: str) -> None:
        with self._lock:
            entry = self._circuits.setdefault(model_id, _CircuitEntry())
            entry.state = "closed"
            entry.consecutive_failures = 0
            entry.half_open_in_flight = 0
            entry.last_error = ""

    def record_failure(
        self,
        model_id: str,
        error_msg: str = "",
        cfg: Optional[Dict[str, Any]] = None,
    ) -> str:
        cb_cfg = cfg or {}
        threshold = max(1, int(cb_cfg.get("failure_threshold", 3)))
        recovery = max(1.0, float(cb_cfg.get("recovery_timeout_seconds", 60.0)))
        now = time.monotonic()
        with self._lock:
            entry = self._circuits.setdefault(model_id, _CircuitEntry())
            entry.recovery_timeout_seconds = recovery
            entry.consecutive_failures += 1
            entry.last_error = str(error_msg)[:200]
            if entry.state == "half_open" or entry.consecutive_failures >= threshold:
                entry.state = "open"
                entry.opened_at = now
                entry.half_open_in_flight = 0
                entry.total_trips += 1
            return entry.state

    def trip(self, model_id: str, reason: str = "alarm_remediation", recovery_timeout_seconds: float = 60.0) -> str:
        now = time.monotonic()
        with self._lock:
            entry = self._circuits.setdefault(model_id, _CircuitEntry())
            was_open = entry.state == "open"
            entry.state = "open"
            entry.opened_at = now
            entry.recovery_timeout_seconds = max(1.0, float(recovery_timeout_seconds))
            entry.half_open_in_flight = 0
            entry.last_error = str(reason)[:200]
            if not was_open:
                entry.total_trips += 1
            return entry.state

    def reset(self, model_id: str) -> Dict[str, Any]:
        with self._lock:
            entry = self._circuits.setdefault(model_id, _CircuitEntry())
            entry.state = "closed"
            entry.consecutive_failures = 0
            entry.opened_at = 0.0
            entry.half_open_in_flight = 0
            entry.last_error = ""
            return {
                "model_id": model_id,
                "state": entry.state,
                "consecutive_failures": entry.consecutive_failures,
                "total_trips": entry.total_trips,
            }

    def get_state(self, model_id: str) -> str:
        now = time.monotonic()
        with self._lock:
            entry = self._circuits.get(model_id)
            if not entry:
                return "closed"
            return self._refresh_state_locked(entry, now)

    def open_models(self) -> Set[str]:
        now = time.monotonic()
        with self._lock:
            out: Set[str] = set()
            for model_id, entry in self._circuits.items():
                if self._refresh_state_locked(entry, now) == "open":
                    out.add(model_id)
            return out

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            snap: Dict[str, Dict[str, Any]] = {}
            for model_id, entry in sorted(self._circuits.items()):
                st = self._refresh_state_locked(entry, now)
                remaining = max(0.0, entry.recovery_timeout_seconds - (now - entry.opened_at)) if st == "open" else 0.0
                snap[model_id] = {
                    "state": st,
                    "consecutive_failures": entry.consecutive_failures,
                    "total_trips": entry.total_trips,
                    "recovery_remaining_seconds": round(remaining, 1),
                    "last_error": entry.last_error,
                }
            return snap


class DynamicHealthAdjuster:
    """Thread-safe TTL reliability penalties + ensemble cost protection driven by alarms."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._demotions: Dict[str, Tuple[float, float, str]] = {}  # model -> (penalty, expires_at_mono, reason)
        self._ensemble_downgrade_until: float = 0.0
        self._ensemble_downgrade_reason: str = ""

    def demote(self, model_id: str, penalty: float = 0.20, ttl_seconds: float = 300.0, reason: str = "") -> None:
        now = time.monotonic()
        with self._lock:
            self._demotions[model_id] = (max(0.0, float(penalty)), now + max(1.0, float(ttl_seconds)), reason[:180])

    def clear(self, model_id: str) -> None:
        with self._lock:
            self._demotions.pop(model_id, None)

    def get_penalties(self) -> Dict[str, float]:
        now = time.monotonic()
        with self._lock:
            expired = [m for m, (_, exp, _) in self._demotions.items() if exp <= now]
            for m in expired:
                del self._demotions[m]
            return {m: pen for m, (pen, _, _) in self._demotions.items()}

    def activate_ensemble_downgrade(self, ttl_seconds: float = 300.0, reason: str = "cost_velocity_alarm") -> None:
        now = time.monotonic()
        with self._lock:
            self._ensemble_downgrade_until = now + max(1.0, float(ttl_seconds))
            self._ensemble_downgrade_reason = reason[:180]

    def is_ensemble_downgraded(self) -> Tuple[bool, str]:
        now = time.monotonic()
        with self._lock:
            if now < self._ensemble_downgrade_until:
                return True, self._ensemble_downgrade_reason
            return False, ""

    def snapshot(self) -> Dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            demotions = {
                m: {
                    "penalty": pen,
                    "ttl_remaining_seconds": round(max(0.0, exp - now), 1),
                    "reason": reason,
                }
                for m, (pen, exp, reason) in sorted(self._demotions.items())
                if exp > now
            }
            ens_rem = round(max(0.0, self._ensemble_downgrade_until - now), 1)
            return {
                "demotions": demotions,
                "ensemble_downgraded": ens_rem > 0,
                "ensemble_downgrade_remaining_seconds": ens_rem,
                "ensemble_downgrade_reason": self._ensemble_downgrade_reason if ens_rem > 0 else "",
            }


def infer_model_tier(model_id: str, pricing: Optional["PricingCatalog"] = None) -> str:
    if pricing is not None and model_id in pricing.models:
        return str(pricing.models[model_id].get("tier", "tier1"))
    if model_id.startswith(("apac.", "global.", "amazon.", "anthropic.")):
        return "tier1"
    return "tier2"


def build_fallback_chain(
    primary_model: str,
    pin_tier1: bool,
    task_complexity: str = "standard",
    allowed_models: Optional[List[str]] = None,
    resilience_policy: Optional[Dict[str, Any]] = None,
    pricing: Optional["PricingCatalog"] = None,
) -> List[Tuple[str, str]]:
    """
    Build an ordered, deduplicated, residency-safe fallback chain of (model_id, tier).
    Tier-1 pinned traffic NEVER includes Tier-2 models.
    """
    pol = resilience_policy or {}
    chains = pol.get("fallback_chains", {}) or {}
    allow_set = set(allowed_models) if allowed_models and "*" not in allowed_models else None

    is_complex = task_complexity == "complex"
    raw_candidates: List[str] = [primary_model]

    if pin_tier1 or infer_model_tier(primary_model, pricing) == "tier1":
        raw_candidates.extend(chains.get("tier1_complex" if is_complex else "tier1_standard", []))
        raw_candidates.extend(chains.get("tier1_standard" if is_complex else "tier1_complex", []))
        if not raw_candidates[1:]:
            raw_candidates.extend(["apac.amazon.nova-pro-v1:0", "apac.amazon.nova-lite-v1:0", "apac.amazon.nova-micro-v1:0"])
    else:
        raw_candidates.extend(chains.get("tier2_complex" if is_complex else "tier2_standard", []))
        raw_candidates.extend(chains.get("tier2_standard" if is_complex else "tier2_complex", []))
        if pol.get("allow_tier2_fallback_to_tier1", True):
            raw_candidates.extend(chains.get("tier1_standard", ["apac.amazon.nova-lite-v1:0", "apac.amazon.nova-micro-v1:0"]))

    result: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for mid in raw_candidates:
        if not mid or mid in seen:
            continue
        tier = infer_model_tier(mid, pricing)
        if pin_tier1 and tier != "tier1":
            continue
        if allow_set is not None and mid not in allow_set:
            continue
        seen.add(mid)
        result.append((mid, tier))

    return result


def build_degraded_response(
    messages: List[Dict[str, str]],
    rag_chunks: Optional[List[Dict[str, Any]]] = None,
    pin_tier1: bool = False,
    reason: str = "Upstream foundation models unavailable",
) -> Dict[str, Any]:
    """
    Deterministic graceful degradation responder when all upstream FMs fail or are circuit-broken.
    Uses authorized extractive RAG grounding when available, else structured rule-based fallback.
    """
    last_user = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), "").strip()
    query_terms = {w.lower() for w in _WORD_RE.findall(last_user)}
    residency = "AWS ap-southeast-7 In-VPC (Degraded Local Continuity)" if pin_tier1 else "Gateway Local Continuity (Degraded Mode)"

    clean_chunks = [c for c in (rag_chunks or []) if str(c.get("content", "")).strip()]
    if clean_chunks:
        scored: List[Tuple[float, str, str]] = []
        for idx, ch in enumerate(clean_chunks):
            txt = str(ch.get("content", "")).strip()
            src = str(ch.get("source") or ch.get("doc_id") or f"doc-{idx + 1}")
            txt_terms = {w.lower() for w in _WORD_RE.findall(txt)}
            overlap = len(query_terms & txt_terms) / max(1, len(query_terms)) if query_terms else 0.0
            base_score = float(ch.get("score", 0.5))
            scored.append((overlap * 2.0 + base_score, src, txt))
        scored.sort(key=lambda x: x[0], reverse=True)
        top = scored[:3]
        bullets = "\n".join(f"- [{src}] {txt}" for _, src, txt in top)
        answer = (
            "[DEGRADED MODE: Extractive RAG Grounded Fallback — Upstream FMs Unavailable]\n"
            f"Summary extracted from authorized enterprise knowledge snippets:\n{bullets}"
        )
        return {
            "answer": answer,
            "provider": "Thai AI Gateway Continuity (Extractive RAG)",
            "model": "rule-based-extractive-rag-v1",
            "tier": "tier1" if pin_tier1 else "local",
            "residency": residency,
            "degradation_mode": "extractive_rag",
            "reason": reason,
        }

    preview = last_user[:160] + ("..." if len(last_user) > 160 else "")
    answer = (
        "[DEGRADED MODE: Rule-Based Continuity Fallback — Upstream FMs Unavailable]\n"
        "Security, PDPA, CCA B.E. 2560, and Frontier Threat controls remain active, "
        "but upstream model inference is temporarily degraded. "
        f"Request summary received: \"{preview}\". Please retry shortly or provide authorized RAG context."
    )
    return {
        "answer": answer,
        "provider": "Thai AI Gateway Continuity (Rule-Based)",
        "model": "rule-based-fallback-v1",
        "tier": "tier1" if pin_tier1 else "local",
        "residency": residency,
        "degradation_mode": "rule_based_fallback",
        "reason": reason,
    }
