import json
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from thai_ai_gateway.config import get_default_policy
from thai_ai_gateway.optimizer.token_optimizer import TokenOptimizer


class TestTokenOptimizer(unittest.TestCase):
    def setUp(self):
        self.policy = get_default_policy()["optimizer_policy"]
        self.opt = TokenOptimizer()

    def test_lossless_json_minification_whitespace_and_rag_dedup(self):
        pretty = json.dumps({"employee": "Alice", "department": "HR", "band": "L7", "bonus_pct": [22, 28]}, indent=4)
        user_msg = f"Analyze this JSON payload:\n\n\n\n{pretty}   \n\n\nPlease summarize."
        rag_chunks = [
            {"doc_id": "d1", "source": "hr.md", "score": 0.95, "content": "Annual performance bonus pool for Senior Directors in Bangkok is 22% to 28% paid in February."},
            {"doc_id": "d1-dup", "source": "hr_copy.md", "score": 0.80, "content": "Annual performance bonus pool for Senior Directors in Bangkok is 22% to 28% paid in February!"},
        ]

        report, hit = self.opt.optimize(
            messages=[{"role": "user", "content": user_msg}],
            system_prompt="You are an AI assistant.   \n\n\nAnswer concisely.",
            rag_chunks=rag_chunks,
            policy=self.policy,
            ou_id="ou-hr",
            acl_groups=["hr-confidential"],
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        self.assertIsNone(hit)
        self.assertIn("JSON_MINIFICATION", report.techniques_applied)
        self.assertIn("WHITESPACE_COMPACTION", report.techniques_applied)
        self.assertIn("RAG_DEDUP", report.techniques_applied)
        self.assertEqual(len(report.optimized_rag_chunks), 1)
        self.assertGreater(report.tokens_saved, 0)
        # Ensure lossless semantic payload survived minification
        self.assertIn('"bonus_pct":[22,28]', report.optimized_messages[0]["content"])

    def test_sliding_window_history_compression_and_prompt_cache_checkpoint(self):
        msgs = [{"role": "user" if i % 2 == 0 else "assistant", "content": f"Turn {i}: standard status message."} for i in range(10)]
        long_sys = ("Enterprise Thailand Compliance & Architecture Knowledge Base Guidelines. " * 140).strip()
        report, _ = self.opt.optimize(
            messages=msgs,
            system_prompt=long_sys,
            rag_chunks=[],
            policy=self.policy,
            ou_id="ou-eng",
            acl_groups=["engineering"],
            requested_model="auto",
        )
        self.assertIn("HISTORY_COMPRESSION", report.techniques_applied)
        self.assertIn("PROMPT_CACHE_CHECKPOINT", report.techniques_applied)
        self.assertTrue(report.prompt_cache_checkpoint)
        # 1 digest message + 6 verbatim recent turns = 7 messages
        self.assertEqual(len(report.optimized_messages), 7)

    def test_acl_isolated_semantic_cache_prevents_cross_acl_leakage(self):
        self.opt.cache.put(
            ou_id="ou-hr",
            acl_groups=["hr-confidential"],
            model_key="apac.amazon.nova-lite-v1:0",
            prompt_text="What is the Bangkok L7 bonus pool?",
            response_text="Confidential L7 bonus pool is 22-28%.",
            prompt_tokens_saved=120,
            completion_tokens_saved=25,
        )
        # Same OU + exact same ACL -> HIT
        _, hit_same = self.opt.optimize(
            messages=[{"role": "user", "content": "What is the Bangkok L7 bonus pool?"}],
            system_prompt="",
            rag_chunks=[],
            policy=self.policy,
            ou_id="ou-hr",
            acl_groups=["hr-confidential"],
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        self.assertIsNotNone(hit_same)

        # Same prompt from user WITHOUT hr-confidential ACL -> MUST MISS
        _, hit_diff_acl = self.opt.optimize(
            messages=[{"role": "user", "content": "What is the Bangkok L7 bonus pool?"}],
            system_prompt="",
            rag_chunks=[],
            policy=self.policy,
            ou_id="ou-hr",
            acl_groups=["all-employees"],
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        self.assertIsNone(hit_diff_acl)


if __name__ == "__main__":
    unittest.main()
