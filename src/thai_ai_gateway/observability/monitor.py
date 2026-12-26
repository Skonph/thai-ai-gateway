"""
Comprehensive Model Performance Monitoring, Custom Metrics, Alarms & Automated Remediation.

Zero-dependency stdlib implementation:
  - Rolling-window custom telemetry per model/provider/tier and OU (error rate, p50/p95/p99 latency,
    heuristic output quality & ensemble agreement, degraded/fallback rate, FinOps burn velocity)
  - Threshold alarm evaluator detecting performance degradation and spend spikes
  - Closed-loop automated remediation:
      1. trip_circuit_breaker (opens circuit on failing FM)
      2. demote_model_routing (lowers dynamic reliability score in PricingCatalog)
      3. downgrade_ensemble_to_single (TTL cost guard during spend spikes)
  - Prometheus text exposition (/metrics) & non-blocking webhook alerting
  - Audit trail of every automated action logged into CCA Sec. 26 SHA-256 chain
"""

from collections import deque
from datetime import datetime, timezone
import json
import math
import os
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple
import urllib.request

from ..routing.ensembler import score_response_quality
from ..routing.resilience import DynamicHealthAdjuster, ModelCircuitBreakerRegistry


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 2)


def _prom_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class ObservabilityMonitor:
    """Thread-safe custom metrics collector, alarm engine, and closed-loop remediator."""

    def __init__(
        self,
        store: Any,
        audit: Any,
        circuit_breakers: ModelCircuitBreakerRegistry,
        health_adjuster: DynamicHealthAdjuster,
    ) -> None:
        self.store = store
        self.audit = audit
        self.circuit_breakers = circuit_breakers
        self.health_adjuster = health_adjuster
        self._lock = threading.Lock()

        self._model_events: Dict[str, Deque[Dict[str, Any]]] = {}
        self._request_events: Deque[Dict[str, Any]] = deque(maxlen=5000)

        self._req_totals: Dict[Tuple[str, str], int] = {}
        self._model_req_totals: Dict[str, int] = {}
        self._model_err_totals: Dict[str, int] = {}
        self._model_meta: Dict[str, Tuple[str, str]] = {}
        self._fallback_total: int = 0
        self._degraded_total: int = 0
        self._ensemble_total: int = 0
        self._cost_usd_total: float = 0.0
        self._remediations_total: int = 0
        self._recent_remediations: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._alarm_audit_cooldown: Dict[Tuple[str, str], float] = {}
        self._quality_outcomes_total: Dict[str, int] = {}
        self._quality_grounded_sum: float = 0.0
        self._quality_grounded_count: int = 0
        self._citation_violations_total: int = 0
        self.compliance_reports: Optional[Any] = None
        self.value_engine: Optional[Any] = None

    @staticmethod
    def evaluate_response_quality(
        answer: str,
        rag_chunks: Optional[List[Dict[str, Any]]] = None,
        ensemble_agreement: Optional[float] = None,
    ) -> float:
        base = score_response_quality(answer, rag_chunks)
        if ensemble_agreement is not None:
            return round(max(0.0, min(1.0, 0.70 * base + 0.30 * float(ensemble_agreement))), 4)
        return base

    def record_quality_outcome(
        self,
        verdict: str,
        groundedness_score: float,
        invalid_citations_count: int = 0,
    ) -> None:
        with self._lock:
            self._quality_outcomes_total[verdict] = self._quality_outcomes_total.get(verdict, 0) + 1
            self._quality_grounded_sum += float(groundedness_score)
            self._quality_grounded_count += 1
            self._citation_violations_total += max(0, int(invalid_citations_count))

    def record_model_attempt(
        self,
        model: str,
        provider: str,
        tier: str,
        success: bool,
        latency_ms: float,
        quality_score: float = 1.0,
        error_msg: str = "",
    ) -> None:
        now = time.time()
        with self._lock:
            dq = self._model_events.setdefault(model, deque(maxlen=2000))
            dq.append(
                {
                    "ts": now,
                    "success": bool(success),
                    "latency_ms": float(latency_ms),
                    "quality_score": float(quality_score),
                    "error_msg": str(error_msg)[:160],
                }
            )
            self._model_req_totals[model] = self._model_req_totals.get(model, 0) + 1
            if not success:
                self._model_err_totals[model] = self._model_err_totals.get(model, 0) + 1
            if provider and not provider.startswith(("tier1", "tier2")):
                self._model_meta[model] = (provider, tier)
            elif model not in self._model_meta:
                self._model_meta[model] = (provider, tier)

        self.evaluate_alarms(target_model=model)

    def record_request_outcome(
        self,
        ou_id: str,
        action: str,
        model: str,
        degraded: bool = False,
        fallback_used: bool = False,
        cache_hit: bool = False,
        cost_usd: float = 0.0,
        tokens_saved: int = 0,
        ensemble_used: bool = False,
        ensemble_agreement: Optional[float] = None,
        quality_score: float = 1.0,
    ) -> None:
        now = time.time()
        with self._lock:
            self._request_events.append(
                {
                    "ts": now,
                    "ou_id": ou_id,
                    "action": action,
                    "model": model,
                    "degraded": bool(degraded),
                    "fallback_used": bool(fallback_used),
                    "cache_hit": bool(cache_hit),
                    "cost_usd": float(cost_usd),
                    "tokens_saved": int(tokens_saved),
                    "ensemble_used": bool(ensemble_used),
                    "ensemble_agreement": float(ensemble_agreement) if ensemble_agreement is not None else None,
                    "quality_score": float(quality_score),
                }
            )
            key = (ou_id, action)
            self._req_totals[key] = self._req_totals.get(key, 0) + 1
            if fallback_used:
                self._fallback_total += 1
            if degraded:
                self._degraded_total += 1
            if ensemble_used:
                self._ensemble_total += 1
            self._cost_usd_total += float(cost_usd)

        self.evaluate_alarms(target_model=None)

    def _compute_window_stats_locked(self, window_seconds: float) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
        cutoff = time.time() - max(10.0, window_seconds)
        per_model: Dict[str, Dict[str, Any]] = {}
        for mid, dq in self._model_events.items():
            while dq and dq[0]["ts"] < cutoff:
                dq.popleft()
            if not dq:
                continue
            n = len(dq)
            errs = sum(1 for e in dq if not e["success"])
            lats = [e["latency_ms"] for e in dq]
            ok_quals = [e["quality_score"] for e in dq if e["success"]]
            low_quals = sum(1 for q in ok_quals if q < 0.65)
            prov, tr = self._model_meta.get(mid, ("unknown", "unknown"))
            per_model[mid] = {
                "model": mid,
                "provider": prov,
                "tier": tr,
                "window_samples": n,
                "window_errors": errs,
                "error_rate": round(errs / n, 4),
                "latency_p50_ms": _percentile(lats, 50),
                "latency_p95_ms": _percentile(lats, 95),
                "latency_p99_ms": _percentile(lats, 99),
                "quality_avg": round(sum(ok_quals) / len(ok_quals), 4) if ok_quals else (0.0 if errs else 1.0),
                "low_quality_rate": round(low_quals / len(ok_quals), 4) if ok_quals else 0.0,
            }

        while self._request_events and self._request_events[0]["ts"] < cutoff:
            self._request_events.popleft()

        req_n = len(self._request_events)
        deg_n = sum(1 for r in self._request_events if r["degraded"])
        fb_n = sum(1 for r in self._request_events if r["fallback_used"])
        cache_n = sum(1 for r in self._request_events if r["cache_hit"])
        win_cost = round(sum(r["cost_usd"] for r in self._request_events), 6)
        agreements = [r["ensemble_agreement"] for r in self._request_events if r["ensemble_agreement"] is not None]
        global_stats = {
            "window_requests": req_n,
            "degraded_requests": deg_n,
            "degraded_rate": round(deg_n / req_n, 4) if req_n else 0.0,
            "fallback_requests": fb_n,
            "cache_hit_rate": round(cache_n / req_n, 4) if req_n else 0.0,
            "window_cost_usd": win_cost,
            "ensemble_samples": len(agreements),
            "ensemble_agreement_avg": round(sum(agreements) / len(agreements), 4) if agreements else 1.0,
        }
        return per_model, global_stats

    def evaluate_alarms(self, target_model: Optional[str] = None) -> List[Dict[str, Any]]:
        obs_pol = self.store.get_policy("observability_policy")
        if not obs_pol.get("enabled", True):
            return []

        res_pol = self.store.get_policy("resilience_policy")
        cb_recovery = float((res_pol.get("circuit_breaker") or {}).get("recovery_timeout_seconds", 60.0))
        window_sec = float(obs_pol.get("rolling_window_seconds", 300))
        min_samples = max(1, int(obs_pol.get("min_samples_for_alarm", 5)))
        thr = obs_pol.get("thresholds", {}) or {}
        rem_cfg = obs_pol.get("auto_remediation", {}) or {}
        rem_enabled = bool(rem_cfg.get("enabled", True))
        penalty = float(rem_cfg.get("demotion_reliability_penalty", 0.20))
        dem_ttl = float(rem_cfg.get("demotion_ttl_seconds", 300.0))

        with self._lock:
            per_model, global_stats = self._compute_window_stats_locked(window_sec)

        triggered: List[Tuple[str, str, str, float, float, str, Dict[str, Any]]] = []
        models_to_check = [target_model] if (target_model and target_model in per_model) else list(per_model.keys())

        for mid in models_to_check:
            st = per_model[mid]
            if st["window_samples"] < min_samples:
                continue

            max_err = float(thr.get("max_error_rate", 0.30))
            if st["error_rate"] >= max_err:
                action = "trip_circuit_breaker" if (rem_enabled and rem_cfg.get("trip_circuit_on_error_alarm", True)) else "alert_only"
                triggered.append(
                    ("HIGH_MODEL_ERROR_RATE", "critical", mid, st["error_rate"], max_err, action, st)
                )

            max_p95 = float(thr.get("max_p95_latency_ms", 4000.0))
            if st["latency_p95_ms"] >= max_p95:
                action = "demote_model_routing" if (rem_enabled and rem_cfg.get("demote_model_on_latency_or_quality_alarm", True)) else "alert_only"
                triggered.append(
                    ("HIGH_MODEL_LATENCY_P95", "warning", mid, st["latency_p95_ms"], max_p95, action, st)
                )

            max_lq = float(thr.get("max_low_quality_rate", 0.25))
            if st["low_quality_rate"] >= max_lq:
                action = "demote_model_routing" if (rem_enabled and rem_cfg.get("demote_model_on_latency_or_quality_alarm", True)) else "alert_only"
                triggered.append(
                    ("LOW_MODEL_QUALITY_OR_AGREEMENT", "warning", mid, st["low_quality_rate"], max_lq, action, st)
                )

        if target_model is None:
            if global_stats["window_requests"] >= min_samples:
                max_deg = float(thr.get("max_degraded_rate", 0.20))
                if global_stats["degraded_rate"] >= max_deg:
                    triggered.append(
                        (
                            "HIGH_DEGRADED_FALLBACK_RATE",
                            "critical",
                            "gateway-global",
                            global_stats["degraded_rate"],
                            max_deg,
                            "notify_degraded_continuity",
                            global_stats,
                        )
                    )

            if global_stats["ensemble_samples"] >= min_samples:
                min_agr = float(thr.get("min_ensemble_agreement", 0.45))
                if global_stats["ensemble_agreement_avg"] < min_agr:
                    triggered.append(
                        (
                            "LOW_MODEL_QUALITY_OR_AGREEMENT",
                            "warning",
                            "gateway-ensemble",
                            global_stats["ensemble_agreement_avg"],
                            min_agr,
                            "alert_ensemble_divergence",
                            global_stats,
                        )
                    )

            max_win_cost = float(thr.get("max_window_cost_usd", 25.0))
            if global_stats["window_cost_usd"] >= max_win_cost:
                action = "downgrade_ensemble_to_single" if (rem_enabled and rem_cfg.get("downgrade_ensemble_on_cost_alarm", True)) else "alert_only"
                triggered.append(
                    (
                        "FINOPS_COST_VELOCITY_SPIKE",
                        "warning",
                        "gateway-finops",
                        global_stats["window_cost_usd"],
                        max_win_cost,
                        action,
                        global_stats,
                    )
                )

        fired_records: List[Dict[str, Any]] = []
        now_mono = time.monotonic()
        for rule_name, severity, mid, metric_val, thr_val, action, detail in triggered:
            if action == "trip_circuit_breaker":
                self.circuit_breakers.trip(mid, reason=f"{rule_name} ({metric_val} >= {thr_val})", recovery_timeout_seconds=cb_recovery)
                if rem_cfg.get("demote_model_on_latency_or_quality_alarm", True):
                    self.health_adjuster.demote(mid, penalty=penalty, ttl_seconds=dem_ttl, reason=rule_name)
            elif action == "demote_model_routing":
                self.health_adjuster.demote(mid, penalty=penalty, ttl_seconds=dem_ttl, reason=f"{rule_name} ({metric_val} >= {thr_val})")
            elif action == "downgrade_ensemble_to_single":
                self.health_adjuster.activate_ensemble_downgrade(ttl_seconds=dem_ttl, reason=f"{rule_name} (${metric_val:.2f})")

            alarm_rec = self.store.record_alarm(
                rule_name=rule_name,
                severity=severity,
                target_model=mid,
                metric_value=metric_val,
                threshold=thr_val,
                remediation_action=action,
                detail=detail,
            )
            fired_records.append(alarm_rec)

            with self._lock:
                cd_key = (rule_name, mid)
                should_log = (
                    cd_key not in self._alarm_audit_cooldown
                    or (now_mono - self._alarm_audit_cooldown[cd_key]) >= 30.0
                )
                if should_log:
                    self._alarm_audit_cooldown[cd_key] = now_mono
                    self._remediations_total += 1
                    self._recent_remediations.appendleft(
                        {
                            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                            "alarm_id": alarm_rec["alarm_id"],
                            "rule_name": rule_name,
                            "severity": severity,
                            "target_model": mid,
                            "remediation_action": action,
                            "metric_value": metric_val,
                            "threshold": thr_val,
                        }
                    )

            if should_log and self.audit is not None:
                self.audit.log_event(
                    user_id="system-observability",
                    ou_id="ou-platform-ops",
                    key_prefix="sys_obs",
                    source_ip="127.0.0.1",
                    endpoint="/internal/observability/remediate",
                    action="AUTO_REMEDIATION",
                    statutes=["SYSTEM_OBSERVABILITY_REMEDIATION", rule_name],
                    pii_summary=[],
                    provider="Observability Monitor",
                    model=mid,
                    prompt_tokens=0,
                    completion_tokens=0,
                    cost_usd=0.0,
                    latency_ms=0.0,
                    retention_days=int((self.store.get_policy("compliance_policy") or {}).get("traffic_log_retention_days", 90)),
                    metadata={
                        "alarm_id": alarm_rec["alarm_id"],
                        "rule_name": rule_name,
                        "severity": severity,
                        "metric_value": metric_val,
                        "threshold": thr_val,
                        "remediation_action": action,
                    },
                )
                self._dispatch_webhook_async(alarm_rec)

        return fired_records

    @staticmethod
    def _dispatch_webhook_async(alarm_rec: Dict[str, Any]) -> None:
        webhook = os.getenv("OBSERVABILITY_ALERT_WEBHOOK_URL", "").strip()
        if not webhook or not webhook.startswith(("https://", "http://")):
            return

        def _send() -> None:
            try:
                req = urllib.request.Request(
                    webhook,
                    data=json.dumps(alarm_rec, ensure_ascii=False).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=3.0)  # nosec B310
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def get_summary(self) -> Dict[str, Any]:
        obs_pol = self.store.get_policy("observability_policy")
        window_sec = float(obs_pol.get("rolling_window_seconds", 300))
        with self._lock:
            per_model, global_stats = self._compute_window_stats_locked(window_sec)
            recent_rem = list(self._recent_remediations)
            remediations_total = self._remediations_total
            req_totals = sum(self._req_totals.values())
            fallback_total = self._fallback_total
            degraded_total = self._degraded_total
            ensemble_total = self._ensemble_total
            cost_total = round(self._cost_usd_total, 6)

        circuits = self.circuit_breakers.snapshot()
        health_snap = self.health_adjuster.snapshot()
        penalties = self.health_adjuster.get_penalties()
        for mid, st in per_model.items():
            st["circuit_state"] = circuits.get(mid, {}).get("state", "closed")
            st["reliability_penalty"] = penalties.get(mid, 0.0)

        active_alarms = self.store.list_alarms(status="active", limit=50)
        all_alarms = self.store.list_alarms(status=None, limit=50)
        return {
            "enabled": bool(obs_pol.get("enabled", True)),
            "rolling_window_seconds": int(window_sec),
            "totals": {
                "requests_total": req_totals,
                "fallback_total": fallback_total,
                "degraded_total": degraded_total,
                "ensemble_runs_total": ensemble_total,
                "cost_usd_total": cost_total,
                "remediations_total": remediations_total,
                "active_alarms_count": len(active_alarms),
            },
            "window": global_stats,
            "models": sorted(per_model.values(), key=lambda x: x["window_samples"], reverse=True),
            "circuits": circuits,
            "health_adjustments": health_snap,
            "active_alarms": active_alarms,
            "recent_alarms": all_alarms,
            "recent_remediations": recent_rem,
        }

    def render_prometheus_metrics(self) -> str:
        summary = self.get_summary()
        totals = summary["totals"]
        win = summary["window"]
        circuits = summary["circuits"]
        state_num = {"closed": 0, "half_open": 1, "open": 2}

        lines: List[str] = [
            "# HELP thai_ai_gateway_requests_total Total gateway chat requests processed by OU and action",
            "# TYPE thai_ai_gateway_requests_total counter",
        ]
        with self._lock:
            for (ou_id, action), cnt in sorted(self._req_totals.items()):
                lines.append(
                    f'thai_ai_gateway_requests_total{{ou_id="{_prom_escape(ou_id)}",action="{_prom_escape(action)}"}} {cnt}'
                )
            model_reqs = dict(self._model_req_totals)
            model_errs = dict(self._model_err_totals)
            model_meta = dict(self._model_meta)

        lines.extend(
            [
                "# HELP thai_ai_gateway_model_attempts_total Total upstream FM invocation attempts per model",
                "# TYPE thai_ai_gateway_model_attempts_total counter",
            ]
        )
        for mid, cnt in sorted(model_reqs.items()):
            prov, tr = model_meta.get(mid, ("unknown", "unknown"))
            lines.append(
                f'thai_ai_gateway_model_attempts_total{{model="{_prom_escape(mid)}",provider="{_prom_escape(prov)}",tier="{_prom_escape(tr)}"}} {cnt}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_model_errors_total Total upstream FM invocation failures per model",
                "# TYPE thai_ai_gateway_model_errors_total counter",
            ]
        )
        for mid, cnt in sorted(model_errs.items()):
            prov, tr = model_meta.get(mid, ("unknown", "unknown"))
            lines.append(
                f'thai_ai_gateway_model_errors_total{{model="{_prom_escape(mid)}",provider="{_prom_escape(prov)}",tier="{_prom_escape(tr)}"}} {cnt}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_model_latency_p95_ms Rolling window p95 latency in milliseconds",
                "# TYPE thai_ai_gateway_model_latency_p95_ms gauge",
            ]
        )
        for m in summary["models"]:
            lines.append(
                f'thai_ai_gateway_model_latency_p95_ms{{model="{_prom_escape(m["model"])}"}} {m["latency_p95_ms"]}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_model_quality_score Rolling window average response quality score (0-1)",
                "# TYPE thai_ai_gateway_model_quality_score gauge",
            ]
        )
        for m in summary["models"]:
            lines.append(
                f'thai_ai_gateway_model_quality_score{{model="{_prom_escape(m["model"])}"}} {m["quality_avg"]}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_circuit_breaker_state Circuit breaker state (0=closed, 1=half_open, 2=open)",
                "# TYPE thai_ai_gateway_circuit_breaker_state gauge",
            ]
        )
        for mid, cinfo in sorted(circuits.items()):
            lines.append(
                f'thai_ai_gateway_circuit_breaker_state{{model="{_prom_escape(mid)}"}} {state_num.get(cinfo["state"], 0)}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_fallback_total Total requests using fallback model failover",
                "# TYPE thai_ai_gateway_fallback_total counter",
                f'thai_ai_gateway_fallback_total {totals["fallback_total"]}',
                "# HELP thai_ai_gateway_degraded_total Total requests served via rule-based or extractive RAG degradation",
                "# TYPE thai_ai_gateway_degraded_total counter",
                f'thai_ai_gateway_degraded_total {totals["degraded_total"]}',
                "# HELP thai_ai_gateway_ensemble_runs_total Total multi-model ensemble executions",
                "# TYPE thai_ai_gateway_ensemble_runs_total counter",
                f'thai_ai_gateway_ensemble_runs_total {totals["ensemble_runs_total"]}',
                "# HELP thai_ai_gateway_ensemble_agreement_avg Rolling window average inter-model ensemble agreement",
                "# TYPE thai_ai_gateway_ensemble_agreement_avg gauge",
                f'thai_ai_gateway_ensemble_agreement_avg {win["ensemble_agreement_avg"]}',
                "# HELP thai_ai_gateway_active_alarms Current number of active degradation alarms",
                "# TYPE thai_ai_gateway_active_alarms gauge",
                f'thai_ai_gateway_active_alarms {totals["active_alarms_count"]}',
                "# HELP thai_ai_gateway_remediations_total Total automated remediation actions executed",
                "# TYPE thai_ai_gateway_remediations_total counter",
                f'thai_ai_gateway_remediations_total {totals["remediations_total"]}',
                "# HELP thai_ai_gateway_cost_usd_total Cumulative recorded LLM spend in USD",
                "# TYPE thai_ai_gateway_cost_usd_total counter",
                f'thai_ai_gateway_cost_usd_total {totals["cost_usd_total"]}',
            ]
        )

        comp_metrics = self.store.get_compliance_remediation_metrics()
        lines.extend(
            [
                "# HELP thai_ai_gateway_policy_violations_total Total policy violations recorded by severity and category",
                "# TYPE thai_ai_gateway_policy_violations_total counter",
            ]
        )
        for row in comp_metrics["violations_by_severity_category"]:
            lines.append(
                f'thai_ai_gateway_policy_violations_total{{severity="{_prom_escape(row["severity"])}",category="{_prom_escape(row["category"])}"}} {row["cnt"]}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_open_policy_violations Currently open/in-progress policy violation cases by severity",
                "# TYPE thai_ai_gateway_open_policy_violations gauge",
            ]
        )
        for row in comp_metrics["open_violations_by_severity"]:
            lines.append(
                f'thai_ai_gateway_open_policy_violations{{severity="{_prom_escape(row["severity"])}"}} {row["cnt"]}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_policy_remediations_total Policy remediation actions executed by action_type and status",
                "# TYPE thai_ai_gateway_policy_remediations_total counter",
            ]
        )
        for row in comp_metrics["remediations_by_action_status"]:
            lines.append(
                f'thai_ai_gateway_policy_remediations_total{{action_type="{_prom_escape(row["action_type"])}",status="{_prom_escape(row["status"])}"}} {row["cnt"]}'
            )

        lines.extend(
            [
                "# HELP thai_ai_gateway_compliance_reports_total Total signed compliance reports generated by framework",
                "# TYPE thai_ai_gateway_compliance_reports_total counter",
            ]
        )
        for row in comp_metrics["reports_by_framework"]:
            lines.append(
                f'thai_ai_gateway_compliance_reports_total{{framework="{_prom_escape(row["framework"])}"}} {row["cnt"]}'
            )

        with self._lock:
            q_outcomes = dict(self._quality_outcomes_total)
            q_avg = round(self._quality_grounded_sum / self._quality_grounded_count, 4) if self._quality_grounded_count else 1.0
            c_viols = self._citation_violations_total

        lines.extend(
            [
                "# HELP thai_ai_gateway_response_groundedness_avg Cumulative average pre-client RAG groundedness score (0-1)",
                "# TYPE thai_ai_gateway_response_groundedness_avg gauge",
                f"thai_ai_gateway_response_groundedness_avg {q_avg}",
                "# HELP thai_ai_gateway_citation_violations_total Total fabricated or out-of-range inline citations caught pre-client",
                "# TYPE thai_ai_gateway_citation_violations_total counter",
                f"thai_ai_gateway_citation_violations_total {c_viols}",
                "# HELP thai_ai_gateway_quality_gate_outcomes_total Pre-client Quality Gate verdicts by verdict label",
                "# TYPE thai_ai_gateway_quality_gate_outcomes_total counter",
            ]
        )
        for verd, cnt in sorted(q_outcomes.items()):
            lines.append(f'thai_ai_gateway_quality_gate_outcomes_total{{verdict="{_prom_escape(verd)}"}} {cnt}')

        if self.compliance_reports is not None:
            dash = self.compliance_reports.get_dashboard_snapshot(days=30)
            lines.extend(
                [
                    "# HELP thai_ai_gateway_compliance_score_pct Live regulatory compliance readiness score (0-100)",
                    "# TYPE thai_ai_gateway_compliance_score_pct gauge",
                    f'thai_ai_gateway_compliance_score_pct{{framework="ALL"}} {dash["compliance_score_pct"]}',
                ]
            )
            for fw in dash["frameworks"]:
                lines.append(
                    f'thai_ai_gateway_compliance_score_pct{{framework="{_prom_escape(fw["framework"])}"}} {fw["score_pct"]}'
                )
            lines.extend(
                [
                    "# HELP thai_ai_gateway_audit_chain_valid CCA Sec. 26 SHA-256 audit hash chain integrity (1=valid, 0=broken)",
                    "# TYPE thai_ai_gateway_audit_chain_valid gauge",
                    f'thai_ai_gateway_audit_chain_valid {1 if dash["audit_chain"].get("valid") else 0}',
                    "# HELP thai_ai_gateway_overdue_sla_violations Open policy violations exceeding SLA deadline",
                    "# TYPE thai_ai_gateway_overdue_sla_violations gauge",
                    f'thai_ai_gateway_overdue_sla_violations {dash["kpis"]["overdue_sla_violations"]}',
                    "# HELP thai_ai_gateway_active_legal_holds Traffic audit records pinned under CCA Sec. 26 Legal Hold",
                    "# TYPE thai_ai_gateway_active_legal_holds gauge",
                    f'thai_ai_gateway_active_legal_holds {dash["kpis"]["legal_hold_events"]}',
                    "# HELP thai_ai_gateway_active_takedowns Active CCA Sec. 15 Notice & Takedown quarantine notices",
                    "# TYPE thai_ai_gateway_active_takedowns gauge",
                    f'thai_ai_gateway_active_takedowns {dash["kpis"]["active_takedowns"]}',
                ]
            )

        if self.value_engine is not None:
            v_dash = self.value_engine.get_business_value_analytics(days=30)
            vk = v_dash["kpis"]
            lines.extend(
                [
                    "# HELP thai_ai_gateway_model_performance_score Composite model performance score (0-1, quality+reliability+first_pass+latency)",
                    "# TYPE thai_ai_gateway_model_performance_score gauge",
                ]
            )
            for m in v_dash["models"]:
                lines.append(
                    f'thai_ai_gateway_model_performance_score{{model="{_prom_escape(m["model"])}",tier="{_prom_escape(m["tier"])}",pareto_status="{_prom_escape(m["pareto_status"])}"}} {m["composite_performance"]}'
                )
            lines.extend(
                [
                    "# HELP thai_ai_gateway_model_value_per_dollar Price-to-performance ratio (composite performance per $1 of 1k-token equivalent spend)",
                    "# TYPE thai_ai_gateway_model_value_per_dollar gauge",
                ]
            )
            for m in v_dash["models"]:
                lines.append(
                    f'thai_ai_gateway_model_value_per_dollar{{model="{_prom_escape(m["model"])}",tier="{_prom_escape(m["tier"])}",pareto_status="{_prom_escape(m["pareto_status"])}"}} {m["value_per_dollar"]}'
                )
            lines.extend(
                [
                    "# HELP thai_ai_gateway_business_value_savings_usd_total Quality-gated business value saved over 30d window in USD",
                    "# TYPE thai_ai_gateway_business_value_savings_usd_total gauge",
                    f'thai_ai_gateway_business_value_savings_usd_total {vk["total_business_value_saved_usd"]}',
                    "# HELP thai_ai_gateway_business_value_savings_thb_total Quality-gated business value saved over 30d window in THB",
                    "# TYPE thai_ai_gateway_business_value_savings_thb_total gauge",
                    f'thai_ai_gateway_business_value_savings_thb_total {vk["total_business_value_saved_thb"]}',
                    "# HELP thai_ai_gateway_value_multiplier_vs_baseline Value-per-dollar multiplier delivered vs configured frontier baseline",
                    "# TYPE thai_ai_gateway_value_multiplier_vs_baseline gauge",
                    f'thai_ai_gateway_value_multiplier_vs_baseline {vk["value_multiplier_vs_baseline"]}',
                    "# HELP thai_ai_gateway_overall_task_completion_rate Overall task completion rate (verified feedback + first-pass proxy)",
                    "# TYPE thai_ai_gateway_overall_task_completion_rate gauge",
                    f'thai_ai_gateway_overall_task_completion_rate {vk.get("overall_task_completion_rate", 0.0)}',
                ]
            )
            by_fn = v_dash.get("by_function") or []
            if by_fn:
                lines.extend(
                    [
                        "# HELP thai_ai_gateway_function_task_completion_rate Task completion rate per attributed business function",
                        "# TYPE thai_ai_gateway_function_task_completion_rate gauge",
                    ]
                )
                for fn in by_fn:
                    lines.append(
                        f'thai_ai_gateway_function_task_completion_rate{{function="{_prom_escape(fn["function_name"])}"}} {fn["task_completion_rate"]}'
                    )
                lines.extend(
                    [
                        "# HELP thai_ai_gateway_function_cost_usd_total Total spend in USD per attributed business function over 30d window",
                        "# TYPE thai_ai_gateway_function_cost_usd_total gauge",
                    ]
                )
                for fn in by_fn:
                    lines.append(
                        f'thai_ai_gateway_function_cost_usd_total{{function="{_prom_escape(fn["function_name"])}"}} {fn["actual_spend_usd"]}'
                    )
                lines.extend(
                    [
                        "# HELP thai_ai_gateway_function_cost_per_completed_task_usd Spend in USD per completed task per attributed business function",
                        "# TYPE thai_ai_gateway_function_cost_per_completed_task_usd gauge",
                    ]
                )
                for fn in by_fn:
                    if fn.get("cost_per_completed_task_usd") is not None:
                        lines.append(
                            f'thai_ai_gateway_function_cost_per_completed_task_usd{{function="{_prom_escape(fn["function_name"])}"}} {fn["cost_per_completed_task_usd"]}'
                        )
        return "\n".join(lines) + "\n"
