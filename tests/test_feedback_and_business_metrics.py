from pathlib import Path
import sys
import unittest

try:
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
except ImportError:
    TestClient = None  # type: ignore
    HAS_FASTAPI = False

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
for p in (str(REPO_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from thai_ai_gateway.finops.value_engine import compute_composite_performance
from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

if HAS_FASTAPI:
    from thai_ai_gateway.main import create_app


def _echo_provider(messages, system_prompt, model, tier):
    return ProviderResult(
        answer="คำตอบสำหรับทดสอบระบบ",
        provider=f"TestProvider ({tier})",
        model=model,
        tier=tier,
        residency="AWS ap-southeast-7" if tier == "tier1" else "Global Edge",
        prompt_tokens=100,
        completion_tokens=50,
        is_live=True,
    )


class FeedbackAndBusinessMetricsTests(unittest.TestCase):
    def test_function_attribution_feedback_upsert_pii_mask_and_analytics(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=_echo_provider)
            bob_key = "tgw_live_demo0001_localdevonly"

            r1 = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Verify bank slip #1"}],
                function_name="Slip Verification!",
                requested_model="apac.amazon.nova-lite-v1:0",
            )
            r2 = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Verify bank slip #2"}],
                function_name="slip_verification",
                requested_model="apac.amazon.nova-lite-v1:0",
            )
            r3 = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Draft HR policy memo"}],
                function_name="hr_memo",
                requested_model="apac.amazon.nova-lite-v1:0",
            )
            ev1 = r1["governance"]["event_id"]
            ev2 = r2["governance"]["event_id"]
            ev3 = r3["governance"]["event_id"]
            self.assertEqual(r1["governance"]["function_name"], "slip_verification")
            self.assertEqual(r3["governance"]["function_name"], "hr_memo")

            # Unknown event -> 404
            with self.assertRaises(GatewayPipelineError) as ctx404:
                pipeline.record_user_feedback(
                    authorization_header=f"Bearer {bob_key}",
                    event_id="evt-doesnotexist0000",
                    task_completed=True,
                )
            self.assertEqual(ctx404.exception.status_code, 404)

            # Submit feedback with Thai mobile PII in correction_note -> redacted
            fb1 = pipeline.record_user_feedback(
                authorization_header=f"Bearer {bob_key}",
                event_id=ev1,
                task_completed=True,
                rating=5,
                outcome_category="resolved",
                correction_note="ลูกค้าโทรมาที่ 081-234-5678 ยืนยันถูกต้อง",
            )
            self.assertTrue(fb1["task_completed"])
            self.assertNotIn("081-234-5678", fb1["correction_note"])

            # Upsert updates same event_id idempotently
            fb1_upd = pipeline.record_user_feedback(
                authorization_header=f"Bearer {bob_key}",
                event_id=ev1,
                task_completed=True,
                rating=4,
            )
            self.assertEqual(fb1_upd["feedback_id"], fb1["feedback_id"])
            self.assertEqual(fb1_upd["rating"], 4)

            pipeline.record_user_feedback(
                authorization_header=f"Bearer {bob_key}",
                event_id=ev2,
                task_completed=False,
                rating=2,
                outcome_category="escalated",
            )

            analytics = pipeline.value_engine.get_business_value_analytics(days=30)
            kpis = analytics["kpis"]
            self.assertEqual(kpis["feedback_count"], 2)
            self.assertAlmostEqual(kpis["verified_task_completion_rate"], 0.5, places=4)
            # ev1 completed (verified), ev2 not completed (verified), ev3 first-pass proxy completed
            self.assertAlmostEqual(kpis["overall_task_completion_rate"], 2 / 3, places=4)
            self.assertIsNotNone(kpis["avg_cost_per_completed_task_usd"])
            self.assertAlmostEqual(kpis["user_satisfaction_rate"], 0.5, places=4)

            by_fn = {f["function_name"]: f for f in analytics["by_function"]}
            self.assertIn("slip_verification", by_fn)
            self.assertIn("hr_memo", by_fn)
            sv = by_fn["slip_verification"]
            self.assertEqual(sv["requests"], 2)
            self.assertEqual(sv["feedback_count"], 2)
            self.assertAlmostEqual(sv["verified_task_completion_rate"], 0.5, places=4)
            self.assertAlmostEqual(sv["task_completion_rate"], 0.5, places=4)
            self.assertGreater(sv["cost_per_function_usd"], 0.0)
            self.assertGreater(sv["cost_per_completed_task_usd"], sv["cost_per_function_usd"])

            prom = pipeline.monitor.render_prometheus_metrics()
            self.assertIn("thai_ai_gateway_overall_task_completion_rate", prom)
            self.assertIn('thai_ai_gateway_function_task_completion_rate{function="slip_verification"}', prom)
            self.assertIn('thai_ai_gateway_function_cost_usd_total{function="hr_memo"}', prom)
            self.assertIn('thai_ai_gateway_function_cost_per_completed_task_usd{function="slip_verification"}', prom)
        finally:
            store.close()

    def test_empirical_bayes_feedback_blending_adjusts_model_score(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=_echo_provider)
            model_id = "apac.amazon.nova-lite-v1:0"
            before = pipeline.value_engine.get_model_profiles()[model_id]
            self.assertEqual(before["feedback_count"], 0)
            self.assertIsNone(before["verified_task_completion_rate"])

            # Feed 10 negative verified task outcomes
            for i in range(10):
                store.upsert_user_feedback(
                    event_id=f"evt-neg-{i}",
                    user_id="bob@corp.th",
                    ou_id="ou-engineering",
                    model=model_id,
                    function_name="support_triage",
                    task_completed=False,
                    rating=1,
                )

            after = pipeline.value_engine.get_model_profiles()[model_id]
            self.assertEqual(after["feedback_count"], 10)
            self.assertEqual(after["verified_task_completion_rate"], 0.0)
            self.assertLess(after["smoothed_task_completion_rate"], before["smoothed_task_completion_rate"])
            self.assertLess(after["composite_performance"], before["composite_performance"])
            self.assertEqual(after["avg_user_rating"], 1.0)
        finally:
            store.close()

    def test_composite_performance_4_arg_backward_compat(self):
        c4 = compute_composite_performance(0.9, 0.95, 0.9, 800.0)
        c5 = compute_composite_performance(0.9, 0.95, 0.9, 800.0, task_completion_rate=0.9)
        self.assertGreater(c4["composite_performance"], 0.8)
        self.assertGreater(c5["composite_performance"], 0.8)

    @unittest.skipUnless(HAS_FASTAPI, "FastAPI TestClient not installed")
    def test_http_header_function_attribution_and_feedback_endpoint(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            app = create_app(store=store, provider_invoker=_echo_provider)
            client = TestClient(app)
            bob_key = "tgw_live_demo0001_localdevonly"

            chat = client.post(
                "/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {bob_key}",
                    "X-Gateway-Function": "order_tracking",
                },
                json={"messages": [{"role": "user", "content": "Where is my parcel?"}]},
            )
            self.assertEqual(chat.status_code, 200, chat.text)
            ev_id = chat.json()["governance"]["event_id"]
            self.assertEqual(chat.json()["governance"]["function_name"], "order_tracking")

            # Unauthenticated feedback -> 401
            self.assertEqual(
                client.post("/v1/feedback", json={"event_id": ev_id, "task_completed": True}).status_code,
                401,
            )

            fb = client.post(
                "/v1/feedback",
                headers={"Authorization": f"Bearer {bob_key}"},
                json={"event_id": ev_id, "task_completed": True, "rating": 5},
            )
            self.assertEqual(fb.status_code, 200, fb.text)
            self.assertEqual(fb.json()["function_name"], "order_tracking")
        finally:
            store.close()

    def test_tgw_f02_feedback_rpm_quota_enforced(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=_echo_provider)
            bob_key = "tgw_live_demo0001_localdevonly"
            chat = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Hello"}],
            )
            ev_id = chat["governance"]["event_id"]
            # Consume RPM budget (chat already counted 1)
            store.upsert_user("bob@corp.th", "ou-engineering", "Bob Engineer", rpm_limit=1)
            with self.assertRaises(GatewayPipelineError) as ctx_429:
                pipeline.record_user_feedback(
                    authorization_header=f"Bearer {bob_key}",
                    event_id=ev_id,
                    task_completed=True,
                )
            self.assertEqual(ctx_429.exception.status_code, 429)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
