import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

from thai_ai_gateway.pipeline import GatewayPipeline
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore


class ResilienceAndObservabilityTests(unittest.TestCase):
    def test_tier1_pdpa_fallback_stays_in_ap_southeast_7_and_degrades_to_extractive_rag(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        invoked_models = []

        try:
            def flaky_tier1_provider(messages, system_prompt, model, tier):
                invoked_models.append((model, tier))
                if model == "apac.amazon.nova-micro-v1:0":
                    raise RuntimeError("503 Bedrock throttling")
                return ProviderResult(
                    answer=f"Grounded Bedrock {model} response",
                    provider="Amazon Bedrock (ap-southeast-7)",
                    model=model,
                    tier=tier,
                    residency="100% Thailand / APAC Profile (AWS ap-southeast-7)",
                    prompt_tokens=30,
                    completion_tokens=20,
                    is_live=True,
                )

            pipeline = GatewayPipeline(store=store, provider_invoker=flaky_tier1_provider)
            vkey = pipeline.broker.issue_virtual_key("bob@corp.th", label="Resilience Test")["virtual_key"]

            # Prompt contains Thai National ID -> forces Tier-1 Thailand residency
            r1 = pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "Check employee 1-1004-00234-56-1 benefit eligibility."}],
                cache_control="no-cache",
            )
            self.assertEqual(r1["governance"]["action"], "ALLOWED")
            self.assertEqual(r1["model"], "apac.amazon.nova-lite-v1:0")
            self.assertGreaterEqual(len(invoked_models), 2)
            self.assertTrue(all(t == "tier1" for _, t in invoked_models))
            self.assertFalse(r1["governance"]["resilience"]["degraded"])

            # Now fail ALL upstream FMs -> must degrade locally to extractive RAG without ever calling Tier-2
            invoked_models.clear()

            def all_down_provider(messages, system_prompt, model, tier):
                invoked_models.append((model, tier))
                raise RuntimeError("Upstream FM outage")

            pipeline.provider_invoker = all_down_provider
            r2 = pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "What are the PDPA retention rules for 1-1004-00234-56-1?"}],
                rag_chunks=[
                    {
                        "doc_id": "POL-PDPA-01",
                        "source": "s3://corp/pdpa.md",
                        "content": "PDPA retention requires 90 days SHA-256 logs inside ap-southeast-7.",
                        "score": 0.95,
                    }
                ],
                cache_control="no-cache",
            )
            self.assertEqual(r2["governance"]["action"], "ALLOWED")
            self.assertTrue(all(t == "tier1" for _, t in invoked_models))
            self.assertTrue(r2["governance"]["resilience"]["degraded"])
            self.assertEqual(r2["governance"]["resilience"]["degradation_mode"], "extractive_rag")
            self.assertIn("ap-southeast-7", r2["choices"][0]["message"]["content"])
            self.assertEqual(r2["governance"]["finops"]["cost_usd"], 0.0)
            self.assertIn("RESILIENCE_DEGRADED_CONTINUITY", r2["governance"]["statutes_triggered"])
        finally:
            store.close()

    def test_circuit_breaker_opens_skips_and_recovers_via_half_open(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        calls = []
        try:
            pol = store.get_policy("resilience_policy")
            pol["circuit_breaker"] = {"failure_threshold": 2, "recovery_timeout_seconds": 1.0, "half_open_max_probes": 1}
            store.set_policy("resilience_policy", pol)

            should_fail = {"flag": True}

            def toggle_provider(messages, system_prompt, model, tier):
                calls.append(model)
                if model == "@cf/meta/llama-3.1-8b-instruct-fp8-fast" and should_fail["flag"]:
                    raise RuntimeError("Cloudflare 502 Bad Gateway")
                return ProviderResult(
                    answer=f"Response from {model}",
                    provider="Cloudflare Workers AI" if tier == "tier2" else "Bedrock",
                    model=model,
                    tier=tier,
                    residency="Global Edge",
                    prompt_tokens=20,
                    completion_tokens=15,
                    is_live=True,
                )

            pipeline = GatewayPipeline(store=store, provider_invoker=toggle_provider)
            vkey = pipeline.broker.issue_virtual_key("bob@corp.th", label="CB Test")["virtual_key"]

            for _ in range(2):
                pipeline.process_chat(
                    authorization_header=f"Bearer {vkey}",
                    messages=[{"role": "user", "content": "Explain sprint retrospectives."}],
                    cache_control="no-cache",
                )

            self.assertEqual(
                pipeline.circuit_breakers.get_state("@cf/meta/llama-3.1-8b-instruct-fp8-fast"),
                "open",
            )

            # While OPEN, failing primary model is skipped immediately (zero call attempts to it)
            calls.clear()
            r_skip = pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "List three agile metrics."}],
                cache_control="no-cache",
            )
            self.assertEqual(r_skip["governance"]["action"], "ALLOWED")
            self.assertNotIn("@cf/meta/llama-3.1-8b-instruct-fp8-fast", calls)

            # Wait past recovery timeout and recover model
            should_fail["flag"] = False
            time.sleep(1.05)
            self.assertEqual(
                pipeline.circuit_breakers.get_state("@cf/meta/llama-3.1-8b-instruct-fp8-fast"),
                "half_open",
            )
            pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "Final health recovery check."}],
                cache_control="no-cache",
            )
            self.assertEqual(
                pipeline.circuit_breakers.get_state("@cf/meta/llama-3.1-8b-instruct-fp8-fast"),
                "closed",
            )
        finally:
            store.close()

    def test_multi_model_ensembling_consensus_synthesize_billing_and_budget_guard(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            def multi_fm_provider(messages, system_prompt, model, tier):
                is_synth = "Combine the accurate facts" in messages[-1]["content"]
                text = (
                    "Synthesized unified enterprise PDPA standard retention policy is 90 days in ap-southeast-7."
                    if is_synth
                    else "Enterprise PDPA standard retention policy is 90 days inside AWS ap-southeast-7 Bangkok."
                )
                return ProviderResult(
                    answer=text,
                    provider="Cloudflare Workers AI",
                    model=model,
                    tier=tier,
                    residency="Global Edge",
                    prompt_tokens=100,
                    completion_tokens=40,
                    is_live=True,
                )

            pipeline = GatewayPipeline(store=store, provider_invoker=multi_fm_provider)
            vkey = pipeline.broker.issue_virtual_key("bob@corp.th", label="Ensemble Test")["virtual_key"]

            # 1. Consensus ensembling across multiple models
            r_con = pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "Summarize corporate PDPA log retention rules."}],
                routing_strategy="ensemble_consensus",
                cache_control="no-cache",
            )
            ens = r_con["governance"]["resilience"]["ensemble"]
            self.assertIsNotNone(ens)
            self.assertGreaterEqual(ens["successful_count"], 2)
            self.assertGreater(ens["agreement_score"], 0.8)
            # Multi-model FinOps token summation (>= 200 prompt tokens across >=2 FMs)
            self.assertGreaterEqual(r_con["usage"]["prompt_tokens"], 200)

            # 2. Synthesize ensembling invokes synthesizer + candidates
            r_syn = pipeline.process_chat(
                authorization_header=f"Bearer {vkey}",
                messages=[{"role": "user", "content": "Compare retention rules across departments."}],
                routing_strategy="ensemble_synthesize",
                cache_control="no-cache",
            )
            ens_syn = r_syn["governance"]["resilience"]["ensemble"]
            self.assertTrue(ens_syn["synthesizer_used"])
            self.assertIn("Synthesized unified", r_syn["choices"][0]["message"]["content"])

            # 3. Budget guard (>= 80% warning) auto-downgrades ensemble to single
            store.upsert_user(
                user_id="lowbudget@corp.th",
                ou_id="ou-engineering",
                display_name="Low Budget User",
                daily_budget_usd=0.0001,
                monthly_budget_usd=10.0,
            )
            low_key = pipeline.broker.issue_virtual_key("lowbudget@corp.th", label="Low Budget")["virtual_key"]
            # Consume 0.00009 (90% of daily budget) cleanly
            ctx = pipeline.broker.authenticate_key(f"Bearer {low_key}")
            pipeline.broker.record_usage(ctx, "Test", "@cf/meta/llama-3.1-8b-instruct-fp8-fast", 1000, 117)
            r_guard = pipeline.process_chat(
                authorization_header=f"Bearer {low_key}",
                messages=[{"role": "user", "content": "Hello cleanly."}],
                routing_strategy="ensemble_consensus",
                cache_control="no-cache",
            )
            self.assertIn("ENSEMBLE_DOWNGRADED_FINOPS_BUDGET", r_guard["governance"]["warnings"])
            self.assertEqual(r_guard["governance"]["resilience"]["routing_strategy"], "single")
        finally:
            store.close()

    def test_observability_alarms_closed_loop_remediation_and_prometheus(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            obs_pol = store.get_policy("observability_policy")
            obs_pol["min_samples_for_alarm"] = 3
            obs_pol["thresholds"]["max_p95_latency_ms"] = 250.0
            obs_pol["thresholds"]["max_error_rate"] = 0.50
            obs_pol["thresholds"]["max_window_cost_usd"] = 0.05
            store.set_policy("observability_policy", obs_pol)

            pipeline = GatewayPipeline(store=store)

            # 1. Simulate high latency degradation on cheapest Cloudflare model -> auto-demote
            cheapest = "@cf/meta/llama-3.1-8b-instruct-fp8-fast"
            for _ in range(3):
                pipeline.monitor.record_model_attempt(
                    model=cheapest,
                    provider="Cloudflare Workers AI",
                    tier="tier2",
                    success=True,
                    latency_ms=600.0,
                    quality_score=0.95,
                )

            alarms = store.list_alarms(status="active")
            self.assertTrue(any(a["rule_name"] == "HIGH_MODEL_LATENCY_P95" and a["target_model"] == cheapest for a in alarms))
            penalties = pipeline.health_adjuster.get_penalties()
            self.assertGreater(penalties.get(cheapest, 0.0), 0.0)

            # Demoted cheapest model's adjusted reliability drops below 0.85 floor -> select_optimal_model steers away!
            picked = pipeline.pricing.select_optimal_model(
                task_complexity="standard",
                requires_thailand_residency=False,
                provider_filter="cloudflare",
                reliability_adjustments=penalties,
            )
            self.assertNotEqual(picked["model"], cheapest)

            # 2. Simulate high error rate on another model -> auto-trip circuit breaker
            failing_model = "@cf/meta/llama-3.1-8b-instruct"
            for _ in range(3):
                pipeline.monitor.record_model_attempt(
                    model=failing_model,
                    provider="Cloudflare Workers AI",
                    tier="tier2",
                    success=False,
                    latency_ms=40.0,
                    quality_score=0.0,
                    error_msg="500 Internal Error",
                )
            self.assertEqual(pipeline.circuit_breakers.get_state(failing_model), "open")

            # 3. Simulate cost velocity spike -> auto-downgrade ensemble to single
            pipeline.monitor.record_request_outcome(
                ou_id="ou-engineering",
                action="ALLOWED",
                model="apac.amazon.nova-pro-v1:0",
                cost_usd=0.08,
            )
            is_down, _ = pipeline.health_adjuster.is_ensemble_downgraded()
            self.assertTrue(is_down)

            # 4. Prometheus metrics format & intact SHA-256 audit chain with AUTO_REMEDIATION events
            prom_text = pipeline.monitor.render_prometheus_metrics()
            self.assertIn("thai_ai_gateway_circuit_breaker_state", prom_text)
            self.assertIn("thai_ai_gateway_remediations_total", prom_text)

            logs = store.list_traffic_logs(limit=20)
            self.assertTrue(any(row["action"] == "AUTO_REMEDIATION" for row in logs))
            chain = pipeline.audit.verify_chain(limit=100)
            self.assertTrue(chain["valid"], chain)
        finally:
            store.close()

    def test_release_version_parity_tag_validation_and_cyclonedx_sbom(self):
        scripts_dir = str(Path(__file__).resolve().parents[1] / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        from verify_release_version import ReleaseVersionError, emit_cyclonedx_sbom, read_versions, verify_tag_parity

        app_ver, init_ver, deps = read_versions()
        self.assertEqual(app_ver, init_ver)
        self.assertGreaterEqual(len(deps), 3)

        canary_info = verify_tag_parity(f"v{app_ver}-canary.1", app_ver)
        self.assertTrue(canary_info["is_prerelease"])
        self.assertEqual(canary_info["channel"], "canary")

        stable_info = verify_tag_parity(f"v{app_ver}", app_ver)
        self.assertFalse(stable_info["is_prerelease"])
        self.assertEqual(stable_info["channel"], "stable")

        with self.assertRaises(ReleaseVersionError):
            verify_tag_parity("v9.9.9", app_ver)

        with tempfile.TemporaryDirectory() as tmp:
            sbom_file = Path(tmp) / "software-sbom.cdx.json"
            sbom = emit_cyclonedx_sbom(sbom_file, release_version=f"{app_ver}-canary.1", git_sha="deadbeef")
            loaded = json.loads(sbom_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["bomFormat"], "CycloneDX")
            self.assertEqual(loaded["specVersion"], "1.5")
            self.assertEqual(sbom["metadata"]["component"]["version"], f"{app_ver}-canary.1")
            names = {c["name"] for c in loaded["components"]}
            self.assertIn("thai-ai-gateway-policy-pack/cbrn_bio", names)
            self.assertIn("thai-ai-gateway-policy-pack/crypto_pqc_hndl", names)


if __name__ == "__main__":
    unittest.main()
