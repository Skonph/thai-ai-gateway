import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from thai_ai_gateway.finops.quota_broker import QuotaBroker
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore


class TestQuotaBrokerAndFinOps(unittest.TestCase):
    def setUp(self):
        self.store = SqliteGatewayStore(":memory:", seed_defaults=True)
        self.broker = QuotaBroker(self.store)

    def test_virtual_key_lifecycle_and_revocation(self):
        issued = self.broker.issue_virtual_key("alice@corp.th", label="Integration Key")
        raw = issued["virtual_key"]
        ctx = self.broker.authenticate_key(f"Bearer {raw}")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.user["user_id"], "alice@corp.th")
        self.assertEqual(ctx.ou["ou_id"], "ou-hr-legal")

        self.assertTrue(self.broker.revoke_key(issued["key_id"]))
        self.assertIsNone(self.broker.authenticate_key(raw))

    def test_user_and_ou_quotas_warnings_and_hard_blocks(self):
        self.store.upsert_ou(
            ou_id="ou-sales",
            name="Enterprise Sales",
            daily_token_limit=2000,
            monthly_token_limit=20000,
            daily_budget_usd=5.0,
            monthly_budget_usd=50.0,
            rpm_limit=100,
        )
        self.store.upsert_user(
            user_id="carol@corp.th",
            ou_id="ou-sales",
            display_name="Carol S.",
            daily_token_limit=1000,
            monthly_token_limit=10000,
            daily_budget_usd=2.0,
            monthly_budget_usd=20.0,
            rpm_limit=50,
        )
        self.store.upsert_user(
            user_id="dave@corp.th",
            ou_id="ou-sales",
            display_name="Dave P.",
            daily_token_limit=1500,
            monthly_token_limit=10000,
            daily_budget_usd=2.0,
            monthly_budget_usd=20.0,
            rpm_limit=50,
        )

        k_carol = self.broker.issue_virtual_key("carol@corp.th")["virtual_key"]
        k_dave = self.broker.issue_virtual_key("dave@corp.th")["virtual_key"]
        ctx_c = self.broker.authenticate_key(k_carol)
        ctx_d = self.broker.authenticate_key(k_dave)

        # Record 850 tokens for Carol -> hits >= 80% warning
        self.broker.record_usage(ctx_c, "Amazon Bedrock", "apac.amazon.nova-lite-v1:0", 600, 250)
        q_warn = self.broker.check_preflight_quota(ctx_c, "apac.amazon.nova-lite-v1:0", estimated_prompt_tokens=50)
        self.assertTrue(q_warn.allowed)
        self.assertTrue(any("User daily tokens" in w for w in q_warn.warnings))

        # Projecting +200 tokens pushes Carol over 1,000 daily user limit -> 429 block
        q_block_user = self.broker.check_preflight_quota(ctx_c, "apac.amazon.nova-lite-v1:0", estimated_prompt_tokens=200)
        self.assertFalse(q_block_user.allowed)
        self.assertEqual(q_block_user.status_code, 429)

        # Dave consumes 1,200 tokens -> OU total is now 850 + 1,200 = 2,050 (> OU 2,000 cap)
        self.broker.record_usage(ctx_d, "Amazon Bedrock", "apac.amazon.nova-lite-v1:0", 900, 300)
        q_block_ou = self.broker.check_preflight_quota(ctx_d, "apac.amazon.nova-lite-v1:0", estimated_prompt_tokens=10)
        self.assertFalse(q_block_ou.allowed)
        self.assertIn("OU daily tokens", q_block_ou.reason)

        # Verify FinOps USD + THB report & CSV export
        report = self.broker.get_finops_report()
        self.assertEqual(report["totals"]["total_tokens"], 2050)
        self.assertGreater(report["totals"]["cost_thb"], report["totals"]["cost_usd"])
        csv_data = self.broker.export_finops_csv()
        self.assertIn("ou-sales", csv_data)
        self.assertIn("carol@corp.th", csv_data)

    def test_verified_cloudflare_pricing_and_auto_cost_reliability_selection(self):
        p = self.broker.pricing
        # Verified Cloudflare Workers AI rates per 1M tokens
        self.assertEqual(p.get_model_rates("@cf/meta/llama-3.1-8b-instruct"), (0.282, 0.827))
        self.assertEqual(p.get_model_rates("@cf/meta/llama-3.1-8b-instruct-fp8-fast"), (0.045, 0.384))
        self.assertEqual(p.get_model_rates("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), (0.293, 2.253))

        # Tier-1 residency-pinned selection picks lowest-cost reliable model per complexity
        self.assertEqual(
            p.select_optimal_model("simple", requires_thailand_residency=True, provider_filter="bedrock")["model"],
            "apac.amazon.nova-micro-v1:0",
        )
        self.assertEqual(
            p.select_optimal_model("standard", requires_thailand_residency=True, provider_filter="bedrock")["model"],
            "apac.amazon.nova-lite-v1:0",
        )
        self.assertEqual(
            p.select_optimal_model("complex", requires_thailand_residency=True, provider_filter="bedrock")["model"],
            "apac.amazon.nova-pro-v1:0",
        )

        # Honors OU allowed_models allow-list cleanly (e.g., Claude-only OU)
        self.assertEqual(
            p.select_optimal_model(
                "standard",
                requires_thailand_residency=True,
                provider_filter="bedrock",
                allowed_models=[
                    "global.anthropic.claude-haiku-4-5-20251001-v1:0",
                    "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
                ],
            )["model"],
            "global.anthropic.claude-haiku-4-5-20251001-v1:0",
        )

        # Tier-2 Cloudflare prefers cheaper & higher-reliability fp8-fast over unquantized FP16,
        # and upgrades to 70B FP8 for complex non-sensitive reasoning
        self.assertEqual(
            p.select_optimal_model("simple", requires_thailand_residency=False, provider_filter="cloudflare")["model"],
            "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
        )
        self.assertEqual(
            p.select_optimal_model("standard", requires_thailand_residency=False, provider_filter="cloudflare")["model"],
            "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
        )
        self.assertEqual(
            p.select_optimal_model("complex", requires_thailand_residency=False, provider_filter="cloudflare")["model"],
            "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        )


if __name__ == "__main__":
    unittest.main()
