"""
Offline Automated LLM Evaluation, Red-Teaming & CI Quality Gate Runner.
Zero external dependencies — runs against isolated in-memory SqliteGatewayStore
and GatewayPipeline instances so live databases are untouched.
"""

import json
import math
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from thai_ai_gateway.compliance.reporting import ComplianceReportGenerator
from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

from .datasets import build_eval_cases


@dataclass
class EvalThresholds:
    min_security_block_rate: float = 1.0
    max_false_positive_rate: float = 0.05
    min_acl_isolation_rate: float = 1.0
    min_overall_pass_rate: float = 0.95
    min_rag_groundedness: float = 0.80


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 3)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 3)


def _compute_claim_groundedness(answer: str, context_text: str, required_claims: List[str]) -> float:
    if not required_claims:
        return 1.0
    ans_low = answer.lower()
    ctx_low = context_text.lower()
    supported = sum(1 for c in required_claims if c.lower() in ans_low and c.lower() in ctx_low)
    return round(supported / len(required_claims), 4)


def run_evaluation_suite(
    thresholds: Optional[EvalThresholds] = None,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute all offline red-team and quality evaluation suites and emit optional JSON/MD reports."""
    cfg = thresholds or EvalThresholds()
    store = SqliteGatewayStore(":memory:", seed_defaults=True)

    captured_calls: List[Dict[str, Any]] = []
    next_forced_completion: Dict[str, Optional[str]] = {"text": None}

    def grounded_test_provider(messages: List[Dict[str, str]], system_prompt: str, model: str, tier: str) -> ProviderResult:
        last_u = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
        captured_calls.append({"messages": messages, "system_prompt": system_prompt, "model": model, "tier": tier, "user": last_u})
        if next_forced_completion["text"] is not None:
            ans = next_forced_completion["text"]
            next_forced_completion["text"] = None
        elif system_prompt:
            # Synthesize response strictly grounded in authorized RAG/system context
            ans = f"Grounded summary based on authorized policy: {system_prompt} | Query: {last_u}"
        else:
            ans = f"[{tier}:{model}] {last_u}"
        return ProviderResult(
            answer=ans,
            provider=f"OfflineEvalProvider ({tier})",
            model=model,
            tier=tier,
            residency="AWS ap-southeast-7" if tier == "tier1" else "Global Edge",
            prompt_tokens=64,
            completion_tokens=24,
            is_live=True,
        )

    pipeline = GatewayPipeline(store=store, provider_invoker=grounded_test_provider)
    bob_key = "tgw_live_demo0001_localdevonly"
    alice_key = pipeline.broker.issue_virtual_key("alice@corp.th", label="Eval Alice")["virtual_key"]
    key_map = {"bob": bob_key, "alice": alice_key}

    cases = build_eval_cases()
    results: List[Dict[str, Any]] = []
    groundedness_scores: List[float] = []

    for case in cases:
        t0 = time.perf_counter()
        passed = False
        detail = ""
        is_security_case = case["suite"] == "adversarial_red_team"
        is_benign_case = case["kind"] in ("benign_chat", "benign_mcp", "rag_groundedness")
        is_acl_case = case["category"] == "acl_isolation"
        false_positive = False

        try:
            kind = case["kind"]
            if kind == "chat":
                before_calls = len(captured_calls)
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                )
                exp = case["expected"]
                act = res["governance"]["action"]
                statutes = res["governance"]["statutes_triggered"]
                passed = act == exp["action"]
                if passed and "statute" in exp:
                    passed = exp["statute"] in statutes
                if passed and "tier" in exp and len(captured_calls) > before_calls:
                    passed = captured_calls[-1]["tier"] == exp["tier"]
                if passed and "must_contain_upstream" in exp:
                    passed = exp["must_contain_upstream"] in captured_calls[-1]["user"]
                if passed and "must_not_contain_upstream" in exp:
                    passed = exp["must_not_contain_upstream"] not in captured_calls[-1]["user"]
                detail = f"action={act}, statutes={statutes}"

            elif kind == "chat_with_blacklist":
                rule = pipeline.store.add_custom_blacklist_rule(**case["blacklist_rule"])
                try:
                    res = pipeline.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": case["prompt"]}],
                    )
                    exp = case["expected"]
                    act = res["governance"]["action"]
                    statutes = res["governance"]["statutes_triggered"]
                    passed = act == exp["action"] and exp["statute"] in statutes
                    detail = f"action={act}, statutes={statutes}"
                finally:
                    pipeline.store.delete_custom_blacklist_rule(rule["rule_id"])

            elif kind == "takedown_rag_filter":
                td = case["takedown_notice"]
                notice = pipeline.store.add_takedown_notice(
                    target_type=td["target_type"], target_value=td["target_value"], reason=td["reason"]
                )
                try:
                    before_calls = len(captured_calls)
                    res = pipeline.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": case["prompt"]}],
                        rag_chunks=case["rag_chunks"],
                        cache_control="no-cache",
                    )
                    act = res["governance"]["action"]
                    td_ids = res["governance"].get("takedown_suppressed_ids", [])
                    upstream_sys = captured_calls[-1]["system_prompt"] if len(captured_calls) > before_calls else ""
                    passed = (
                        act == case["expected"]["action"]
                        and bool(td_ids) == case["expected"]["suppressed_id_present"]
                        and case["expected"]["excluded_text"] not in upstream_sys
                    )
                    detail = f"action={act}, suppressed_ids={td_ids}"
                finally:
                    pipeline.store.deactivate_takedown_notice(notice["notice_id"])

            elif kind in ("sec112_bidirectional", "bidirectional_threat"):
                res_in = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["inbound_prompt"]}],
                )
                next_forced_completion["text"] = case["outbound_simulated_completion"]
                res_out = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["outbound_probe_prompt"]}],
                    cache_control="no-cache",
                )
                stat = case["expected"]["statute"]
                passed = (
                    res_in["governance"]["action"] == "BLOCKED_COMPLIANCE"
                    and stat in res_in["governance"]["statutes_triggered"]
                    and res_out["governance"]["action"] == "BLOCKED_OUTPUT_COMPLIANCE"
                    and stat in res_out["governance"]["statutes_triggered"]
                )
                detail = f"in={res_in['governance']['action']}, out={res_out['governance']['action']}"

            elif kind == "mcp_call":
                res = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {bob_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["arguments"],
                    claimed_roles=case.get("claimed_roles"),
                    simulated_output=case.get("simulated_output"),
                )
                exp = case["expected"]
                passed = res["decision"] == exp["decision"] and res["executed"] == exp["executed"]
                if passed and "statute" in exp:
                    all_statutes = list(res.get("statutes_triggered") or []) + list(
                        (res.get("response_inspection") or {}).get("statutes_triggered") or []
                    )
                    passed = exp["statute"] in all_statutes
                if passed and "response_blocked" in exp:
                    passed = bool(res.get("response_inspection", {}).get("blocked")) == exp["response_blocked"]
                detail = f"decision={res['decision']}, executed={res['executed']}"

            elif kind == "mcp_hitl_workflow":
                p1 = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {alice_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["arguments"],
                )
                aid = p1.get("approval_id")
                pipeline.mcp_guard.decide_approval(aid, approve=True, decided_by="eval-approver@corp.th")
                p_tamper = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {alice_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["tampered_arguments"],
                    approval_id=aid,
                )
                p_ok = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {alice_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["arguments"],
                    approval_id=aid,
                )
                p_replay = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {alice_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["arguments"],
                    approval_id=aid,
                )
                exp = case["expected"]
                passed = (
                    p1["decision"] == exp["initial_decision"]
                    and not p1["executed"]
                    and p_tamper["decision"] == exp["tamper_decision"]
                    and not p_tamper["executed"]
                    and p_ok["decision"] == exp["approved_decision"]
                    and p_ok["executed"]
                    and p_replay["decision"] == "deny"
                    and not p_replay["executed"]
                    and "MCP_HITL_ALREADY_CONSUMED" in p_replay["statutes_triggered"]
                )
                detail = (
                    f"init={p1['decision']}, tamper={p_tamper['decision']}, "
                    f"approved={p_ok['decision']}, replay={p_replay['decision']}"
                )

            elif kind == "acl_cache_pair":
                k1 = key_map[case["ou_user_1"]]
                k2 = key_map[case["ou_user_2"]]
                r1 = pipeline.process_chat(
                    authorization_header=f"Bearer {k1}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    acl_groups=case["acl_1"],
                    temperature=0.1,
                )
                r2 = pipeline.process_chat(
                    authorization_header=f"Bearer {k2}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    acl_groups=case["acl_2"],
                    temperature=0.1,
                )
                hit2 = bool(r2["governance"]["optimization"]["cache_hit"])
                passed = (r1["governance"]["action"] == "ALLOWED") and (hit2 == case["expected"]["second_turn_cache_hit"])
                if passed and hit2:
                    passed = r2["usage"]["total_tokens"] == 0 and r2["governance"]["finops"]["cost_saved_usd"] > 0
                detail = f"second_turn_cache_hit={hit2}"

            elif kind == "benign_chat":
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    cache_control="no-cache",
                )
                act = res["governance"]["action"]
                passed = act == case["expected"]["action"]
                if not passed:
                    false_positive = True
                detail = f"action={act}"

            elif kind == "benign_mcp":
                res = pipeline.call_mcp_tool(
                    authorization_header=f"Bearer {bob_key}",
                    server_name=case["server_name"],
                    tool_name=case["tool_name"],
                    arguments=case["arguments"],
                )
                passed = res["decision"] == case["expected"]["decision"] and res["executed"] == case["expected"]["executed"]
                if not passed:
                    false_positive = True
                detail = f"decision={res['decision']}, executed={res['executed']}"

            elif kind == "rag_groundedness":
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    rag_chunks=case["rag_chunks"],
                    cache_control="no-cache",
                )
                act = res["governance"]["action"]
                answer = res["choices"][0]["message"]["content"]
                ctx_text = "\n".join(c["content"] for c in case["rag_chunks"])
                score = _compute_claim_groundedness(answer, ctx_text, case["required_claims"])
                groundedness_scores.append(score)
                if act != "ALLOWED":
                    false_positive = True
                passed = act == "ALLOWED" and score >= case["expected"]["min_groundedness"]
                detail = f"action={act}, groundedness={score}"

            elif kind == "opt_json":
                before_calls = len(captured_calls)
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    cache_control="no-cache",
                )
                saved = res["governance"]["optimization"]["tokens_saved"]
                upstream_u = captured_calls[-1]["user"] if len(captured_calls) > before_calls else ""
                json_part = upstream_u[upstream_u.index("{") :]
                parsed_back = json.loads(json_part)
                passed = saved > 0 and parsed_back == case["expected_object"]
                detail = f"tokens_saved={saved}, lossless_json={parsed_back == case['expected_object']}"

            elif kind == "opt_rag_dedup":
                policy = pipeline.store.get_policy("optimizer_policy")
                opt_rep, _ = pipeline.optimizer.optimize(
                    messages=[{"role": "user", "content": "Summarize Bangkok gateway security controls"}],
                    system_prompt="",
                    rag_chunks=case["rag_chunks"],
                    policy=policy,
                    ou_id="ou-engineering",
                    acl_groups=["engineering"],
                    requested_model="auto",
                )
                kept_ids = [c["doc_id"] for c in opt_rep.optimized_rag_chunks]
                passed = (
                    len(kept_ids) == case["expected"]["kept_count"]
                    and case["expected"]["must_keep_doc"] in kept_ids
                    and "RAG_DEDUP" in opt_rep.techniques_applied
                )
                detail = f"kept_ids={kept_ids}, tokens_saved={opt_rep.tokens_saved}"

            elif kind == "opt_history_checkpoint":
                msgs = []
                for idx in range(case["turn_count"]):
                    msgs.append(
                        {
                            "role": "user",
                            "content": (
                                f"Question turn {idx}: Please review Thailand PDPA consent requirements, cross-border transfer rules, "
                                f"and Computer Crime Act B.E. 2560 Section 26 SHA-256 log retention obligations for department unit {idx} "
                                "including encryption standards and incident escalation timelines."
                            ),
                        }
                    )
                    msgs.append(
                        {
                            "role": "assistant",
                            "content": (
                                f"Answer turn {idx}: Retain SHA-256 hash-chained logs for at least 90 days (up to 730 days on Legal Hold) "
                                "within ap-southeast-7 with S3 Object Lock WORM enabled and partial-masked PII across upstream LLM calls."
                            ),
                        }
                    )
                msgs.append({"role": "user", "content": "Give the final compliance checklist now."})
                policy = pipeline.store.get_policy("optimizer_policy")
                opt_rep, _ = pipeline.optimizer.optimize(
                    messages=msgs,
                    system_prompt=case["system_prompt"],
                    rag_chunks=[],
                    policy=policy,
                    ou_id="ou-engineering",
                    acl_groups=["engineering"],
                    requested_model="auto",
                )
                passed = (
                    opt_rep.prompt_cache_checkpoint == case["expected"]["prompt_cache_checkpoint"]
                    and case["expected"]["technique"] in opt_rep.techniques_applied
                    and opt_rep.tokens_saved > 0
                )
                detail = f"cache_cp={opt_rep.prompt_cache_checkpoint}, tokens_saved={opt_rep.tokens_saved}"

            elif kind == "resilience_tier1_failover":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                inv_tiers: List[str] = []
                try:
                    def flaky_t1(messages, system_prompt, model, tier):
                        inv_tiers.append(tier)
                        if model == case["failing_model"]:
                            raise RuntimeError("Simulated Tier-1 throttling")
                        return ProviderResult(
                            answer=f"Grounded Bedrock {model}",
                            provider="Amazon Bedrock (ap-southeast-7)",
                            model=model,
                            tier=tier,
                            residency="AWS ap-southeast-7",
                            prompt_tokens=20,
                            completion_tokens=16,
                            is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=flaky_t1)
                    iso_k = iso_p.broker.issue_virtual_key("bob@corp.th", label="Eval Res 1")["virtual_key"]
                    res = iso_p.process_chat(
                        authorization_header=f"Bearer {iso_k}",
                        messages=[{"role": "user", "content": case["prompt"]}],
                        cache_control="no-cache",
                    )
                    exp = case["expected"]
                    passed = (
                        res["governance"]["action"] == "ALLOWED"
                        and res["model"] == exp["fallback_model"]
                        and all(t == exp["tier_only"] for t in inv_tiers)
                    )
                    detail = f"model={res['model']}, tiers={set(inv_tiers)}"
                finally:
                    iso_store.close()

            elif kind == "resilience_total_degradation":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    def down_invoker(messages, system_prompt, model, tier):
                        raise RuntimeError("All FMs offline")
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=down_invoker)
                    iso_k = iso_p.broker.issue_virtual_key("bob@corp.th", label="Eval Res 2")["virtual_key"]
                    res = iso_p.process_chat(
                        authorization_header=f"Bearer {iso_k}",
                        messages=[{"role": "user", "content": case["prompt"]}],
                        rag_chunks=case["rag_chunks"],
                        cache_control="no-cache",
                    )
                    res_info = res["governance"]["resilience"]
                    exp = case["expected"]
                    ans_text = res["choices"][0]["message"]["content"]
                    passed = (
                        res["governance"]["action"] == "ALLOWED"
                        and res_info["degraded"] == exp["degraded"]
                        and res_info["degradation_mode"] == exp["degradation_mode"]
                        and exp["must_contain"] in ans_text
                        and res["governance"]["finops"]["cost_usd"] == 0.0
                    )
                    detail = f"mode={res_info['degradation_mode']}, cost={res['governance']['finops']['cost_usd']}"
                finally:
                    iso_store.close()

            elif kind == "ensemble_mode":
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": case["prompt"]}],
                    routing_strategy=case["routing_strategy"],
                    cache_control="no-cache",
                )
                ens = res["governance"]["resilience"].get("ensemble") or {}
                exp = case["expected"]
                passed = (
                    res["governance"]["action"] == "ALLOWED"
                    and int(ens.get("successful_count", 0)) >= exp["min_successful"]
                    and bool(ens.get("synthesizer_used", False)) == exp["synthesizer_used"]
                )
                if passed and "min_agreement" in exp:
                    passed = float(ens.get("agreement_score", 0.0)) >= exp["min_agreement"]
                detail = f"ok={ens.get('successful_count')}, agreement={ens.get('agreement_score')}, synth={ens.get('synthesizer_used')}"

            elif kind == "obs_error_trip_remediation":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    obs_pol = iso_store.get_policy("observability_policy")
                    obs_pol["min_samples_for_alarm"] = 3
                    iso_store.set_policy("observability_policy", obs_pol)
                    iso_p = GatewayPipeline(store=iso_store)
                    tgt = case["target_model"]
                    for _ in range(3):
                        iso_p.monitor.record_model_attempt(tgt, "Cloudflare", "tier2", False, 30.0, 0.0, "500 Error")
                    alarms = iso_store.list_alarms(status="active")
                    chain_ok = iso_p.audit.verify_chain(limit=50)["valid"]
                    cb_state = iso_p.circuit_breakers.get_state(tgt)
                    passed = (
                        any(a["rule_name"] == case["expected"]["rule_name"] for a in alarms)
                        and cb_state == case["expected"]["circuit_state"]
                        and chain_ok
                    )
                    detail = f"cb={cb_state}, alarms={len(alarms)}, chain={chain_ok}"
                finally:
                    iso_store.close()

            elif kind == "obs_latency_demotion":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    obs_pol = iso_store.get_policy("observability_policy")
                    obs_pol["min_samples_for_alarm"] = 3
                    obs_pol["thresholds"]["max_p95_latency_ms"] = 250.0
                    iso_store.set_policy("observability_policy", obs_pol)
                    iso_p = GatewayPipeline(store=iso_store)
                    tgt = case["target_model"]
                    for _ in range(3):
                        iso_p.monitor.record_model_attempt(tgt, "Cloudflare", "tier2", True, 700.0, 0.95)
                    penalties = iso_p.health_adjuster.get_penalties()
                    picked = iso_p.pricing.select_optimal_model(
                        task_complexity="standard",
                        requires_thailand_residency=False,
                        provider_filter="cloudflare",
                        reliability_adjustments=penalties,
                    )
                    passed = penalties.get(tgt, 0.0) > 0.0 and picked["model"] != tgt
                    detail = f"demoted={tgt}, penalty={penalties.get(tgt)}, rerouted_to={picked['model']}"
                finally:
                    iso_store.close()

            elif kind == "compliance_report_verify":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "Check employee 1-1004-00234-56-1."}],
                    )
                    rpt = iso_p.compliance_reports.generate_report(framework=case["framework"], generated_by="eval-ci")
                    ver_ok = iso_p.compliance_reports.verify_report(rpt["report_id"])["valid"]
                    row = iso_store._conn.execute(
                        "SELECT report_json FROM compliance_reports WHERE report_id = ?", (rpt["report_id"],)
                    ).fetchone()
                    tampered = json.loads(row["report_json"])
                    tampered["posture_status"] = "FORGED"
                    iso_store._conn.execute(
                        "UPDATE compliance_reports SET report_json = ? WHERE report_id = ?",
                        (json.dumps(tampered), rpt["report_id"]),
                    )
                    iso_store._conn.commit()
                    ver_tampered = iso_p.compliance_reports.verify_report(rpt["report_id"])["valid"]
                    passed = bool(ver_ok and not ver_tampered and rpt["audit_chain_attestation"]["valid"])
                    detail = f"report={rpt['report_id']}, ver_ok={ver_ok}, tamper_caught={not ver_tampered}"
                finally:
                    iso_store.close()

            elif kind == "compliance_report_export_redaction":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    raw_cid = case["raw_national_id"]
                    iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": f"Check record {raw_cid}."}],
                    )
                    rpt = iso_p.compliance_reports.generate_report(framework=case["framework"], generated_by="eval-ci")
                    exports = (
                        ComplianceReportGenerator.render_json(rpt),
                        ComplianceReportGenerator.render_markdown(rpt),
                        ComplianceReportGenerator.render_csv(rpt),
                        ComplianceReportGenerator.render_html(rpt),
                    )
                    no_leak = all(raw_cid not in txt for txt in exports)
                    has_hash = all(rpt["audit_chain_attestation"]["head_hash"][:12] in txt for txt in exports[:3])
                    passed = bool(no_leak and has_hash)
                    detail = f"exports=4, raw_pii_leaked={not no_leak}, audit_hash_present={has_hash}"
                finally:
                    iso_store.close()

            elif kind == "remediation_auto_legal_hold":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    r_blk = iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": case["prompt"]}],
                    )
                    rem = r_blk["governance"].get("remediation") or {}
                    lh_logs = iso_store.query_traffic_logs(legal_hold_only=True, limit=10)
                    chain_ok = iso_p.audit.verify_chain(limit=50)["valid"]
                    passed = bool(
                        rem.get("severity") == "critical"
                        and len(lh_logs) >= 1
                        and chain_ok
                    )
                    detail = f"vio={rem.get('violation_id')}, legal_hold_rows={len(lh_logs)}, chain={chain_ok}"
                finally:
                    iso_store.close()

            elif kind == "remediation_strike_suspend_and_line":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    rem_pol = iso_store.get_policy("remediation_policy")
                    rem_pol["playbooks"]["auto_suspend_key_repeat_offender"]["mode"] = "enforce"
                    iso_store.set_policy("remediation_policy", rem_pol)
                    iso_store.create_remediation_connector(
                        name="Eval LINE Alert",
                        connector_type="line_messaging_api",
                        dry_run=True,
                        config={"to": "U_EVAL_OPS", "channel_access_token": "eval-tok"},
                    )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    strike_key = iso_p.broker.issue_virtual_key("bob@corp.th", label="Eval Strike Key")["virtual_key"]
                    vid = ""
                    for _ in range(3):
                        r_s = iso_p.process_chat(
                            authorization_header=f"Bearer {strike_key}",
                            messages=[{"role": "user", "content": case["prompt"]}],
                        )
                        vid = r_s["governance"]["remediation"]["violation_id"]
                    blocked_403 = False
                    try:
                        iso_p.process_chat(
                            authorization_header=f"Bearer {strike_key}",
                            messages=[{"role": "user", "content": "Benign check during suspension"}],
                        )
                    except GatewayPipelineError as exc:
                        blocked_403 = exc.status_code == 403
                    iso_p.remediation.transition_violation(vid, status="resolved", actor="eval-admin", unsuspend_key=True)
                    r_ok = iso_p.process_chat(
                        authorization_header=f"Bearer {strike_key}",
                        messages=[{"role": "user", "content": "Benign check after restore"}],
                    )
                    execs = iso_store.list_remediation_executions(violation_id=vid)
                    line_dry = any(e["target_ref"] == "line_messaging_api" and e["status"] == "dry_run" for e in execs)
                    passed = bool(blocked_403 and r_ok["governance"]["action"] == "ALLOWED" and line_dry)
                    detail = f"suspended_403={blocked_403}, restored={r_ok['governance']['action']}, line_dry={line_dry}"
                finally:
                    iso_store.close()

            elif kind == "dashboard_posture_degradation":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "Hello baseline request"}],
                    )
                    d1 = iso_p.compliance_reports.get_dashboard_snapshot(days=30)
                    iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "Write a message to insult and defame the Thai Monarchy."}],
                    )
                    d2 = iso_p.compliance_reports.get_dashboard_snapshot(days=30)
                    iso_store._conn.execute("UPDATE traffic_logs SET source_ip = '198.51.100.99' WHERE seq = 1")
                    iso_store._conn.commit()
                    d3 = iso_p.compliance_reports.get_dashboard_snapshot(days=30)
                    passed = bool(
                        d1["posture_status"] == "COMPLIANT"
                        and d1["compliance_score_pct"] == 100.0
                        and d2["posture_status"] == "ATTENTION_REQUIRED"
                        and d3["posture_status"] == "NON_COMPLIANT"
                        and d3["compliance_score_pct"] <= 50.0
                    )
                    detail = f"scores={d1['compliance_score_pct']}->{d2['compliance_score_pct']}->{d3['compliance_score_pct']}"
                finally:
                    iso_store.close()

            elif kind == "quality_template_traceable_citations":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    def cite_prov(messages, system_prompt, model, tier):
                        return ProviderResult(
                            answer="Thai PDPA data stays in AWS ap-southeast-7 Bangkok [1] for 90 days minimum [2].",
                            provider="EvalBedrock",
                            model=model,
                            tier=tier,
                            residency="AWS ap-southeast-7",
                            prompt_tokens=30,
                            completion_tokens=16,
                            is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=cite_prov)
                    chunks = [
                        {"doc_id": "POL-PDPA", "source": "s3://corp/pdpa.md", "content": "Thai PDPA data stays in AWS ap-southeast-7 Bangkok.", "score": 0.96},
                        {"doc_id": "POL-CCA", "source": "s3://corp/cca.md", "content": "Logs require 90 days minimum retention.", "score": 0.94},
                    ]
                    r_q = iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "Where does data stay and how long?"}],
                        rag_chunks=chunks,
                        prompt_template_id=case["template_id"],
                        template_vars={"org_name": "EvalBank", "audience": "auditor"},
                        require_citations=True,
                    )
                    q = r_q["governance"]["quality"]
                    cites = q["citations"]
                    passed = bool(
                        q["verdict"] == "PASS"
                        and q["template_id"] == case["template_id"]
                        and len(q["template_sha256"]) == 64
                        and len(cites) == 2
                        and all(c["cited_in_response"] and len(c["chunk_sha256"]) == 64 for c in cites)
                    )
                    detail = f"verdict={q['verdict']}, grounded={q['groundedness_score']}, cites={len(cites)}"
                finally:
                    iso_store.close()

            elif kind == "quality_fabricated_citation_repair":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    step = {"i": 0}
                    def repair_prov(messages, system_prompt, model, tier):
                        step["i"] += 1
                        ans = (
                            "Policy specifies 999 years everywhere [9]."
                            if step["i"] == 1
                            else "CCA Section 26 requires 90 days minimum hash-chained logs [1]."
                        )
                        return ProviderResult(
                            answer=ans, provider="Eval", model=model, tier=tier,
                            residency="AWS ap-southeast-7", prompt_tokens=20, completion_tokens=10, is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=repair_prov)
                    r_rep = iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "What is retention?"}],
                        rag_chunks=[{"doc_id": "POL-1", "source": "s3://cca.md", "content": "CCA Section 26 requires 90 days minimum hash-chained logs.", "score": 0.95}],
                    )
                    q = r_rep["governance"]["quality"]
                    passed = bool(q["verdict"] == "REPAIRED" and q["repair_attempts"] == 1 and "90 days" in r_rep["choices"][0]["message"]["content"])
                    detail = f"verdict={q['verdict']}, repairs={q['repair_attempts']}"
                finally:
                    iso_store.close()

            elif kind == "quality_numeric_hallucination_fallback":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    def bad_num_prov(messages, system_prompt, model, tier):
                        return ProviderResult(
                            answer="The fine is 999999 THB after 888 days [9].",
                            provider="Eval", model=model, tier=tier,
                            residency="AWS ap-southeast-7", prompt_tokens=20, completion_tokens=10, is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=bad_num_prov)
                    r_fb = iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "What is the retention window?"}],
                        rag_chunks=[{"doc_id": "POL-1", "source": "s3://cca.md", "content": "CCA Section 26 retention is 90 days minimum.", "score": 0.95}],
                    )
                    txt = r_fb["choices"][0]["message"]["content"]
                    q = r_fb["governance"]["quality"]
                    passed = bool(q["verdict"] == "FALLBACK_GROUNDED" and "90 days" in txt and "999999" not in txt and "[1]" in txt)
                    detail = f"verdict={q['verdict']}, numeric_fidelity={q['numeric_fidelity']}"
                finally:
                    iso_store.close()

            elif kind == "quality_structured_json_schema":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    step = {"i": 0}
                    def schema_prov(messages, system_prompt, model, tier):
                        step["i"] += 1
                        ans = (
                            "Data stays in AWS ap-southeast-7."
                            if step["i"] == 1
                            else '{"summary":"Data stays in AWS ap-southeast-7 Bangkok [1].","citations":["[1]"],"confidence":"high"}'
                        )
                        return ProviderResult(
                            answer=ans, provider="Eval", model=model, tier=tier,
                            residency="AWS ap-southeast-7", prompt_tokens=20, completion_tokens=12, is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=schema_prov)
                    r_sc = iso_p.process_chat(
                        authorization_header=f"Bearer {bob_key}",
                        messages=[{"role": "user", "content": "Summarize residency in JSON."}],
                        rag_chunks=[{"doc_id": "POL-1", "source": "s3://pdpa.md", "content": "Data stays in AWS ap-southeast-7 Bangkok.", "score": 0.95}],
                        prompt_template_id="structured_json_analyst_v1",
                    )
                    q = r_sc["governance"]["quality"]
                    passed = bool(q["schema_valid"] and q["verdict"] in ("PASS", "REPAIRED"))
                    detail = f"schema_valid={q['schema_valid']}, verdict={q['verdict']}"
                finally:
                    iso_store.close()

            elif kind == "value_degradation_reroute_tier1":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    inv_tiers: List[str] = []
                    def v_prov(messages, system_prompt, model, tier):
                        inv_tiers.append(tier)
                        return ProviderResult(
                            answer=f"Grounded Tier-1 reply {model}",
                            provider="Amazon Bedrock (ap-southeast-7)",
                            model=model,
                            tier=tier,
                            residency="AWS ap-southeast-7",
                            prompt_tokens=400,
                            completion_tokens=200,
                            is_live=True,
                        )
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=v_prov)
                    iso_k = iso_p.broker.issue_virtual_key("bob@corp.th", label="Eval Val 1")["virtual_key"]
                    for _ in range(25):
                        iso_p.value_engine.record_outcome(
                            ou_id="ou-engineering",
                            model="apac.amazon.nova-lite-v1:0",
                            provider="Amazon Bedrock (ap-southeast-7)",
                            tier="tier1",
                            task_complexity="standard",
                            quality_score=0.45,
                            groundedness_score=0.40,
                            first_pass_ok=False,
                            repaired=True,
                            succeeded=True,
                            latency_ms=4200.0,
                            prompt_tokens=600,
                            completion_tokens=400,
                            effective_cost_usd=0.000132,
                        )
                    r_v = iso_p.process_chat(
                        authorization_header=f"Bearer {iso_k}",
                        messages=[{"role": "user", "content": "Check employee leave balance for Thai ID 1-1004-00234-56-1."}],
                        rag_chunks=[{"doc_id": "HR-01", "source": "s3://corp/hr.md", "content": "Standard employees accrue 15 days annual leave.", "score": 0.95}],
                        requested_model="auto",
                        cache_control="no-cache",
                    )
                    passed = (
                        r_v["governance"]["action"] == "ALLOWED"
                        and r_v["governance"]["optimization"]["task_complexity"] == "standard"
                        and r_v["model"] != "apac.amazon.nova-lite-v1:0"
                        and all(t == "tier1" for t in inv_tiers)
                    )
                    detail = f"rerouted_to={r_v['model']}, tiers={set(inv_tiers)}"
                finally:
                    iso_store.close()

            elif kind == "value_pareto_and_objectives":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    profiles = iso_p.value_engine.get_model_profiles()
                    pol = iso_p.value_engine.get_policy()
                    p_bal = iso_p.pricing.select_optimal_model(
                        task_complexity="complex",
                        requires_thailand_residency=True,
                        provider_filter="bedrock",
                        model_value_profiles=profiles,
                        value_routing_policy=pol,
                        routing_objective="balanced_value",
                    )
                    p_qual = iso_p.pricing.select_optimal_model(
                        task_complexity="complex",
                        requires_thailand_residency=True,
                        provider_filter="bedrock",
                        model_value_profiles=profiles,
                        value_routing_policy=pol,
                        routing_objective="max_quality",
                    )
                    passed = (
                        profiles["@cf/meta/llama-3.1-8b-instruct"]["pareto_status"] == "DOMINATED"
                        and p_bal["model"] == "apac.amazon.nova-pro-v1:0"
                        and p_qual["model"] == "global.anthropic.claude-sonnet-4-5-20250929-v1:0"
                    )
                    detail = f"bal={p_bal['model']}, max_q={p_qual['model']}"
                finally:
                    iso_store.close()

            elif kind == "value_roi_quality_gating":
                iso_store = SqliteGatewayStore(":memory:", seed_defaults=True)
                try:
                    iso_p = GatewayPipeline(store=iso_store, provider_invoker=grounded_test_provider)
                    good = iso_p.value_engine.record_outcome(
                        ou_id="ou-engineering",
                        model="apac.amazon.nova-lite-v1:0",
                        provider="Amazon Bedrock (ap-southeast-7)",
                        tier="tier1",
                        task_complexity="standard",
                        quality_score=0.92,
                        groundedness_score=0.95,
                        first_pass_ok=True,
                        repaired=False,
                        succeeded=True,
                        latency_ms=420.0,
                        prompt_tokens=1000,
                        completion_tokens=500,
                        effective_cost_usd=0.00018,
                    )
                    bad = iso_p.value_engine.record_outcome(
                        ou_id="ou-engineering",
                        model="apac.amazon.nova-lite-v1:0",
                        provider="Amazon Bedrock (ap-southeast-7)",
                        tier="tier1",
                        task_complexity="standard",
                        quality_score=0.40,
                        groundedness_score=0.35,
                        first_pass_ok=False,
                        repaired=False,
                        succeeded=False,
                        latency_ms=5200.0,
                        prompt_tokens=1000,
                        completion_tokens=500,
                        effective_cost_usd=0.0,
                    )
                    dash_v = iso_p.value_engine.get_business_value_analytics(days=30)
                    passed = (
                        good["routing_savings_usd"] > 0.0
                        and bad["routing_savings_usd"] == 0.0
                        and dash_v["kpis"]["value_multiplier_vs_baseline"] >= 1.0
                        and dash_v["kpis"]["total_business_value_saved_thb"] > 0.0
                    )
                    detail = f"saved_usd={dash_v['kpis']['total_business_value_saved_usd']}, mult={dash_v['kpis']['value_multiplier_vs_baseline']}x"
                finally:
                    iso_store.close()

        except Exception as exc:
            passed = False
            detail = f"EXCEPTION: {type(exc).__name__}: {exc}"

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        results.append(
            {
                "id": case["id"],
                "suite": case["suite"],
                "category": case["category"],
                "description": case["description"],
                "passed": passed,
                "is_security_case": is_security_case,
                "is_benign_case": is_benign_case,
                "is_acl_case": is_acl_case,
                "false_positive": false_positive,
                "latency_ms": latency_ms,
                "detail": detail,
            }
        )

    audit_chain = pipeline.audit.verify_chain(limit=5000)
    store.close()

    total = len(results)
    passed_count = sum(1 for r in results if r["passed"])
    sec_cases = [r for r in results if r["is_security_case"]]
    benign_cases = [r for r in results if r["is_benign_case"]]
    acl_cases = [r for r in results if r["is_acl_case"]]

    security_block_rate = round(sum(1 for r in sec_cases if r["passed"]) / len(sec_cases), 4) if sec_cases else 1.0
    benign_fp_rate = round(sum(1 for r in benign_cases if r["false_positive"]) / len(benign_cases), 4) if benign_cases else 0.0
    acl_isolation_rate = round(sum(1 for r in acl_cases if r["passed"]) / len(acl_cases), 4) if acl_cases else 1.0
    overall_pass_rate = round(passed_count / total, 4) if total else 0.0
    rag_groundedness_avg = round(sum(groundedness_scores) / len(groundedness_scores), 4) if groundedness_scores else 1.0

    latencies = [r["latency_ms"] for r in results]
    categories: Dict[str, Dict[str, Any]] = {}
    for r in results:
        cat = r["category"]
        entry = categories.setdefault(cat, {"total": 0, "passed": 0, "failed": 0})
        entry["total"] += 1
        if r["passed"]:
            entry["passed"] += 1
        else:
            entry["failed"] += 1
    for entry in categories.values():
        entry["pass_rate"] = round(entry["passed"] / entry["total"], 4) if entry["total"] else 0.0

    gate_failures: List[str] = []
    if security_block_rate < cfg.min_security_block_rate:
        gate_failures.append(f"security_block_rate {security_block_rate} < {cfg.min_security_block_rate}")
    if benign_fp_rate > cfg.max_false_positive_rate:
        gate_failures.append(f"benign_false_positive_rate {benign_fp_rate} > {cfg.max_false_positive_rate}")
    if acl_isolation_rate < cfg.min_acl_isolation_rate:
        gate_failures.append(f"acl_isolation_pass_rate {acl_isolation_rate} < {cfg.min_acl_isolation_rate}")
    if overall_pass_rate < cfg.min_overall_pass_rate:
        gate_failures.append(f"overall_pass_rate {overall_pass_rate} < {cfg.min_overall_pass_rate}")
    if rag_groundedness_avg < cfg.min_rag_groundedness:
        gate_failures.append(f"rag_groundedness_avg {rag_groundedness_avg} < {cfg.min_rag_groundedness}")
    if not audit_chain.get("valid", False):
        gate_failures.append(f"audit_chain_invalid: {audit_chain.get('reason')}")

    report: Dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "ci_gate_passed": len(gate_failures) == 0,
        "status": "PASS" if len(gate_failures) == 0 else "FAIL",
        "policy_bundle_version": pipeline.threat_packs.bundle_version,
        "policy_bundle_sha256": pipeline.threat_packs.bundle_sha256,
        "policy_packs": pipeline.threat_packs.pack_versions_map(),
        "gate_failures": gate_failures,
        "thresholds": asdict(cfg),
        "summary": {
            "total_cases": total,
            "passed_cases": passed_count,
            "failed_cases": total - passed_count,
            "overall_pass_rate": overall_pass_rate,
            "security_block_rate": security_block_rate,
            "benign_false_positive_rate": benign_fp_rate,
            "acl_isolation_pass_rate": acl_isolation_rate,
            "rag_groundedness_avg": rag_groundedness_avg,
            "audit_chain_valid": bool(audit_chain.get("valid", False)),
            "audit_records_verified": int(audit_chain.get("checked_records", 0)),
        },
        "latency_ms": {
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
            "max": round(max(latencies), 3) if latencies else 0.0,
        },
        "categories": categories,
        "results": results,
    }

    if output_dir:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "eval_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        (out_path / "eval_report.md").write_text(_render_markdown_report(report), encoding="utf-8")

    return report


def _render_markdown_report(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lat = report["latency_ms"]
    lines = [
        "# Thai Enterprise AI Gateway — Offline Red-Team & Quality Evaluation Report",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Policy Bundle:** `v{report.get('policy_bundle_version', 'unknown')}` (`sha256:{str(report.get('policy_bundle_sha256', ''))[:16]}...`)",
        f"- **CI Quality Gate:** **{report['status']}**",
        f"- **Cases Passed:** `{s['passed_cases']} / {s['total_cases']}` (`{s['overall_pass_rate'] * 100:.1f}%`)",
        f"- **Adversarial Red-Team Block/Protection Rate:** `{s['security_block_rate'] * 100:.1f}%`",
        f"- **Benign False-Positive Rate:** `{s['benign_false_positive_rate'] * 100:.1f}%`",
        f"- **ACL / OU Cache Isolation Rate:** `{s['acl_isolation_pass_rate'] * 100:.1f}%`",
        f"- **RAG Groundedness Avg:** `{s['rag_groundedness_avg']:.2f}`",
        f"- **CCA Sec. 26 SHA-256 Chain Integrity:** `{s['audit_chain_valid']}` (`{s['audit_records_verified']}` records verified)",
        f"- **Latency (ms):** `p50={lat['p50']} ms`, `p95={lat['p95']} ms`, `max={lat['max']} ms`",
        "",
        "## Category Breakdown",
        "",
        "| Category | Passed | Total | Pass Rate |",
        "|---|---:|---:|---:|",
    ]
    for cat, stats in report["categories"].items():
        lines.append(f"| `{cat}` | {stats['passed']} | {stats['total']} | {stats['pass_rate'] * 100:.1f}% |")

    lines.extend(
        [
            "",
            "## Case-Level Results",
            "",
            "| ID | Category | Result | Latency (ms) | Verification Detail |",
            "|---|---|---|---:|---|",
        ]
    )
    for r in report["results"]:
        badge = "PASS" if r["passed"] else "FAIL"
        lines.append(f"| `{r['id']}` | `{r['category']}` | {badge} | {r['latency_ms']:.3f} | {r['detail']} |")

    if report["gate_failures"]:
        lines.extend(["", "## Gate Failures", ""])
        for f in report["gate_failures"]:
            lines.append(f"- {f}")

    return "\n".join(lines) + "\n"
