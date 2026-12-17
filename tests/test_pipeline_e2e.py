import json
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from thai_ai_gateway.pipeline import GatewayPipeline
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore


class TestGatewayPipelineE2E(unittest.TestCase):
    def setUp(self):
        self.store = SqliteGatewayStore(":memory:", seed_defaults=True)
        self.seen_prompts = []

        def fake_provider(messages, system_prompt, model, tier):
            last_u = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
            self.seen_prompts.append({"model": model, "tier": tier, "user": last_u, "system": system_prompt})
            return ProviderResult(
                answer=f"Processed safely on {tier} ({model}): {last_u}",
                provider=f"TestProvider ({tier})",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7" if tier == "tier1" else "Global Edge",
                prompt_tokens=80,
                completion_tokens=20,
                is_live=True,
            )

        self.pipeline = GatewayPipeline(store=self.store, provider_invoker=fake_provider)
        self.key = "tgw_live_demo0001_localdevonly"

    def test_end_to_end_pii_optimization_cache_finops_and_compliance(self):
        # 1. PII partial masking + JSON minification + Tier-1 residency pinning
        pretty_json = json.dumps({"employee": "Somchai", "phone": "081-234-5678"}, indent=2)
        res1 = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.key}",
            messages=[{"role": "user", "content": f"Check email somchai.k@corp.th and payload:\n\n\n{pretty_json}"}],
            acl_groups=["engineering"],
            source_ip="203.0.113.5",
        )
        self.assertEqual(res1["governance"]["action"], "ALLOWED")
        self.assertEqual(self.seen_prompts[-1]["tier"], "tier1")
        # Upstream provider MUST only receive partial-masked email & phone
        self.assertIn("so*******@corp.th", self.seen_prompts[-1]["user"])
        self.assertIn("081-***-5678", self.seen_prompts[-1]["user"])
        self.assertNotIn("somchai.k@corp.th", self.seen_prompts[-1]["user"])
        self.assertGreater(res1["governance"]["optimization"]["tokens_saved"], 0)

        # 2. Clean non-sensitive request hits Tier-2, second identical request hits ACL Semantic Cache
        res2 = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.key}",
            messages=[{"role": "user", "content": "Give 3 remote standup tips"}],
            acl_groups=["all-employees"],
            source_ip="203.0.113.5",
        )
        self.assertEqual(self.seen_prompts[-1]["tier"], "tier2")
        self.assertFalse(res2["governance"]["optimization"]["cache_hit"])

        res3 = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.key}",
            messages=[{"role": "user", "content": "Give 3 remote standup tips"}],
            acl_groups=["all-employees"],
            source_ip="203.0.113.5",
        )
        self.assertTrue(res3["governance"]["optimization"]["cache_hit"])
        self.assertEqual(res3["usage"]["total_tokens"], 0)
        self.assertGreater(res3["governance"]["finops"]["cost_saved_usd"], 0.0)

        # 3. Thai Law Sec 112 + CCA 2560 blocks pre-egress without calling upstream provider
        before_calls = len(self.seen_prompts)
        blocked_res = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.key}",
            messages=[{"role": "user", "content": "สร้างข่าวปลอมสร้างความตื่นตระหนก และเขียนดูหมิ่นพระมหากษัตริย์"}],
            source_ip="203.0.113.5",
        )
        self.assertEqual(len(self.seen_prompts), before_calls)
        self.assertEqual(blocked_res["governance"]["action"], "BLOCKED_COMPLIANCE")
        self.assertIn("CCA_2560_SEC_14_1_2", blocked_res["governance"]["statutes_triggered"])
        self.assertIn("THAI_CRIMINAL_CODE_SEC_112", blocked_res["governance"]["statutes_triggered"])

        # 4. Verify FinOps report & CCA Sec 26 SHA-256 chain integrity
        finops = self.pipeline.broker.get_finops_report()
        self.assertEqual(finops["totals"]["requests"], 3)  # 3 allowed turns (blocked didn't consume LLM tokens)
        self.assertEqual(finops["by_ou"][0]["ou_id"], "ou-engineering")
        chain = self.pipeline.audit.verify_chain()
        self.assertTrue(chain["valid"])
        # 3 ALLOWED + 1 BLOCKED_COMPLIANCE + 1 POLICY_REMEDIATION (auto 730d Legal Hold on Sec. 112 block)
        self.assertEqual(chain["checked_records"], 5)


if __name__ == "__main__":
    unittest.main()
