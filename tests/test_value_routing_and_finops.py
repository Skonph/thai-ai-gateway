"""Tests for AWS AIP-C01 Domain 4: Price-to-Performance Measurement, Value-Driven Auto-Routing & Business Value Dashboards."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from thai_ai_gateway.finops.value_engine import ModelValueEngine
from thai_ai_gateway.pipeline import GatewayPipeline
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

try:
    from fastapi.testclient import TestClient
    from thai_ai_gateway.main import create_app

    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False


class TestValueRoutingAndFinOps(unittest.TestCase):
    def setUp(self):
        self.store = SqliteGatewayStore(":memory:", seed_defaults=True)

        def ok_provider(messages, system_prompt, model, tier):
            return ProviderResult(
                answer=f"Verified concise response from {model} [1].",
                provider="Amazon Bedrock (ap-southeast-7)" if tier == "tier1" else "Cloudflare Workers AI",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7" if tier == "tier1" else "Global Edge",
                prompt_tokens=600,
                completion_tokens=400,
                is_live=True,
            )

        self.pipeline = GatewayPipeline(store=self.store, provider_invoker=ok_provider)
        self.bob_key = self.pipeline.broker.issue_virtual_key("bob@corp.th", label="Value Test Bob")["virtual_key"]
        self.alice_key = self.pipeline.broker.issue_virtual_key("alice@corp.th", label="Value Test Alice")["virtual_key"]

    def tearDown(self):
        self.store.close()

    def test_pareto_frontier_classification_and_cold_start_priors(self):
        profiles = self.pipeline.value_engine.get_model_profiles()
        self.assertEqual(len(profiles), len(self.pipeline.pricing.models))

        # Tier-2: unquantized llama-3.1-8b-instruct is strictly dominated by fp8-fast
        self.assertEqual(profiles["@cf/meta/llama-3.1-8b-instruct-fp8-fast"]["pareto_status"], "PARETO_OPTIMAL")
        self.assertEqual(profiles["@cf/meta/llama-3.1-8b-instruct"]["pareto_status"], "DOMINATED")
        self.assertEqual(
            profiles["@cf/meta/llama-3.1-8b-instruct"]["dominated_by"],
            "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
        )

        # Tier-1 models are evaluated strictly within Tier-1
        self.assertEqual(profiles["apac.amazon.nova-lite-v1:0"]["pareto_status"], "PARETO_OPTIMAL")
        self.assertGreater(
            profiles["apac.amazon.nova-lite-v1:0"]["value_per_dollar"],
            profiles["global.anthropic.claude-sonnet-4-5-20250929-v1:0"]["value_per_dollar"],
        )

    def test_live_quality_degradation_reroutes_auto_while_keeping_tier1_pdpa_lock(self):
        ve: ModelValueEngine = self.pipeline.value_engine
        target = "apac.amazon.nova-lite-v1:0"

        # Inject 25 poor-quality, repaired, slow outcomes so Empirical-Bayes smoothed quality drops < 0.70 floor
        for _ in range(25):
            ve.record_outcome(
                ou_id="ou-engineering",
                model=target,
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

        profiles = ve.get_model_profiles()
        self.assertLess(profiles[target]["quality_score"], 0.70)

        invoked_tiers = []

        def track_provider(messages, system_prompt, model, tier):
            invoked_tiers.append((model, tier))
            return ProviderResult(
                answer=f"Healthy Tier-1 reply from {model}.",
                provider="Amazon Bedrock (ap-southeast-7)",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=400,
                completion_tokens=200,
                is_live=True,
            )

        self.pipeline.provider_invoker = track_provider
        res = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.bob_key}",
            messages=[{"role": "user", "content": "Check employee leave balance for Thai ID 1-1004-00234-56-1."}],
            rag_chunks=[{"doc_id": "HR-01", "source": "s3://corp/hr.md", "content": "Standard employees accrue 15 days annual leave.", "score": 0.95}],
            requested_model="auto",
            cache_control="no-cache",
        )
        self.assertEqual(res["governance"]["action"], "ALLOWED")
        self.assertEqual(res["governance"]["optimization"]["task_complexity"], "standard")
        # Must shift away from degraded nova-lite while NEVER crossing into Tier-2
        self.assertNotEqual(res["model"], target)
        self.assertTrue(all(t == "tier1" for _, t in invoked_tiers))
        self.assertIn(res["model"], ("apac.amazon.nova-pro-v1:0", "global.anthropic.claude-haiku-4-5-20251001-v1:0", "global.anthropic.claude-sonnet-4-5-20250929-v1:0"))
        self.assertEqual(res["governance"]["value_routing"]["objective"], "balanced_value")

    def test_all_four_routing_objectives_and_business_value_roi_gating(self):
        ve = self.pipeline.value_engine
        profiles = ve.get_model_profiles()
        pol = ve.get_policy()

        # max_quality on Tier-1 complex selects highest-quality model (Claude Sonnet 4.5)
        best_q = self.pipeline.pricing.select_optimal_model(
            task_complexity="complex",
            requires_thailand_residency=True,
            provider_filter="bedrock",
            model_value_profiles=profiles,
            value_routing_policy=pol,
            routing_objective="max_quality",
        )
        self.assertEqual(best_q["model"], "global.anthropic.claude-sonnet-4-5-20250929-v1:0")

        # min_cost & balanced_value on Tier-1 complex select Nova Pro
        for obj in ("min_cost", "balanced_value", "max_value_per_dollar"):
            picked = self.pipeline.pricing.select_optimal_model(
                task_complexity="complex",
                requires_thailand_residency=True,
                provider_filter="bedrock",
                model_value_profiles=profiles,
                value_routing_policy=pol,
                routing_objective=obj,
            )
            self.assertEqual(picked["model"], "apac.amazon.nova-pro-v1:0")

        # Record 1 good request (earns smart-routing savings) + 1 failed/degraded request (MUST record $0 savings)
        good = ve.record_outcome(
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
            optimizer_savings_usd=0.00002,
        )
        self.assertGreater(good["routing_savings_usd"], 0.0)
        self.assertGreater(good["value_multiplier_vs_baseline"], 1.0)

        bad = ve.record_outcome(
            ou_id="ou-hr-legal",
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
        self.assertEqual(bad["routing_savings_usd"], 0.0)

        analytics = ve.get_business_value_analytics(days=30)
        self.assertEqual(analytics["kpis"]["requests_measured"], 2)
        self.assertAlmostEqual(analytics["kpis"]["smart_routing_savings_usd"], good["routing_savings_usd"], places=6)
        self.assertGreater(analytics["kpis"]["total_business_value_saved_thb"], analytics["kpis"]["total_business_value_saved_usd"])
        self.assertEqual(len(analytics["ou_showback"]), 2)
        self.assertGreaterEqual(len(analytics["daily_trend"]), 1)

        # What-if simulator returns ranked candidates & baseline savings
        sim = ve.simulate_routing(task_complexity="standard", requires_thailand_residency=True, routing_objective="balanced_value")
        self.assertEqual(sim["selected"]["tier"], "tier1")
        self.assertGreater(sim["estimated_savings_usd"], 0.0)
        self.assertGreaterEqual(len(sim["candidates"]), 2)

    @unittest.skipUnless(HAS_FASTAPI, "FastAPI/TestClient not installed in zero-dep CI environment")
    def test_admin_value_apis_chat_objective_and_prometheus_metrics(self):
        admin_key = os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")
        vkey = "tgw_live_demo0001_localdevonly"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "test_value_api.db"
            app = create_app(db_path=str(tmp_db))
            client = TestClient(app)
            try:
                # Chat with explicit routing_objective
                chat_res = client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {vkey}"},
                    json={
                        "model": "auto",
                        "routing_objective": "max_value_per_dollar",
                        "messages": [{"role": "user", "content": "Outline Thailand hybrid work policy."}],
                        "cache_control": "no-cache",
                    },
                )
                self.assertEqual(chat_res.status_code, 200)
                body = chat_res.json()
                self.assertEqual(body["governance"]["value_routing"]["objective"], "max_value_per_dollar")

                # Invalid objective returns 400
                bad_res = client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {vkey}"},
                    json={
                        "model": "auto",
                        "routing_objective": "invalid_mode",
                        "messages": [{"role": "user", "content": "Hi"}],
                    },
                )
                self.assertEqual(bad_res.status_code, 400)

                # Admin GET/PUT value routing policy
                pol_res = client.get("/v1/admin/policy/value-routing", headers={"X-Admin-Key": admin_key})
                self.assertEqual(pol_res.status_code, 200)
                pol = pol_res.json()
                pol["optimization_objective"] = "max_value_per_dollar"
                put_res = client.put("/v1/admin/policy/value-routing", headers={"X-Admin-Key": admin_key}, json=pol)
                self.assertEqual(put_res.status_code, 200)
                self.assertEqual(put_res.json()["optimization_objective"], "max_value_per_dollar")

                # Analytics & simulate endpoints
                va_res = client.get("/v1/admin/finops/value-analytics?days=30", headers={"X-Admin-Key": admin_key})
                self.assertEqual(va_res.status_code, 200)
                self.assertGreaterEqual(va_res.json()["kpis"]["requests_measured"], 1)

                sim_res = client.post(
                    "/v1/admin/finops/value-simulate",
                    headers={"X-Admin-Key": admin_key},
                    json={"task_complexity": "complex", "requires_thailand_residency": True, "routing_objective": "max_quality"},
                )
                self.assertEqual(sim_res.status_code, 200)
                self.assertEqual(sim_res.json()["selected"]["model"], "global.anthropic.claude-sonnet-4-5-20250929-v1:0")

                # Prometheus metrics export Business Value gauges
                m_res = client.get("/metrics", headers={"X-Admin-Key": admin_key})
                self.assertEqual(m_res.status_code, 200)
                metrics_txt = m_res.text
                self.assertIn("thai_ai_gateway_model_performance_score", metrics_txt)
                self.assertIn("thai_ai_gateway_model_value_per_dollar", metrics_txt)
                self.assertIn("thai_ai_gateway_business_value_savings_usd_total", metrics_txt)
                self.assertIn("thai_ai_gateway_business_value_savings_thb_total", metrics_txt)
                self.assertIn("thai_ai_gateway_value_multiplier_vs_baseline", metrics_txt)
            finally:
                app.state.pipeline.store.close()


if __name__ == "__main__":
    unittest.main()
