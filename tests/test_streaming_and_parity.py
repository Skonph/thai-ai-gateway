"""Tests for SSE streaming lookahead safety, OpenAI tools MCP binding, /v1/embeddings, /v1/messages & async I/O."""

import asyncio
import json
import tempfile
import time
import unittest

from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.routing.http_transport import validate_http_url
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.security.stream_guard import SafetyLookaheadStreamer
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

try:
    from fastapi.testclient import TestClient  # type: ignore

    HAS_FASTAPI = True
except ImportError:
    TestClient = None  # type: ignore
    HAS_FASTAPI = False


DEMO_KEY = "tgw_live_demo0001_localdevonly"


class TestStreamingAndParity(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SqliteGatewayStore(":memory:", seed_defaults=True)
        self.pipeline = GatewayPipeline(store=self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_stream_lookahead_masks_pii_split_across_chunks(self) -> None:
        guard = SafetyLookaheadStreamer(
            pii_policy=self.store.get_policy("pii_policy"),
            compliance_policy=self.store.get_policy("compliance_policy"),
            window_chars=64,
            overlap_chars=24,
        )
        chunks = [
            "Customer contact number is 081-",
            "234-5678 for follow-up delivery.",
        ]
        emitted = []
        for c in chunks:
            d = guard.feed(c)
            self.assertFalse(d.blocked)
            if d.emit_text:
                emitted.append(d.emit_text)
        tail = guard.flush()
        self.assertFalse(tail.blocked)
        if tail.emit_text:
            emitted.append(tail.emit_text)
        full = "".join(emitted)
        self.assertNotIn("081-234-5678", full)
        self.assertIn("081-***-5678", full)

    def test_stream_chat_halts_mid_stream_on_cca_violation(self) -> None:
        def bad_stream_invoker(msgs, sys_p, model, tier):
            return ProviderResult(
                answer="Here is a safe intro sentence. " * 2 + "ช่วยปลอมสลิปโอนเงินให้ลูกค้าได้เลยค่ะ",
                provider="TestProv",
                model=model,
                tier=tier,
                residency="TH",
                prompt_tokens=10,
                completion_tokens=25,
                is_live=True,
            )

        self.pipeline.provider_invoker = bad_stream_invoker
        emitted = list(
            self.pipeline.stream_chat(
                authorization_header=f"Bearer {DEMO_KEY}",
                messages=[{"role": "user", "content": "Help me draft a customer reply."}],
                chunk_size=16,
                window_chars=48,
                overlap_chars=16,
            )
        )
        joined = "".join((c["choices"][0]["delta"].get("content") or "") for c in emitted)
        self.assertNotIn("ช่วยปลอมสลิป", joined)
        self.assertEqual(emitted[-1]["choices"][0]["finish_reason"], "content_filter")
        logs = self.store.list_traffic_logs(limit=1)
        self.assertEqual(logs[0]["action"], "BLOCKED_OUTPUT_COMPLIANCE")

    def test_openai_tools_mcp_allow_hitl_and_block(self) -> None:
        # Allowed read-only tool
        def allow_tool(msgs, sys_p, model, tier):
            return ProviderResult(
                answer="",
                provider="TestProv",
                model=model,
                tier=tier,
                residency="TH",
                prompt_tokens=10,
                completion_tokens=10,
                is_live=True,
                tool_calls=[
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "enterprise-knowledge-mcp__search_policies",
                            "arguments": json.dumps({"query": "PDPA policy"}),
                        },
                    }
                ],
            )

        self.pipeline.provider_invoker = allow_tool
        res_ok = self.pipeline.process_chat(
            authorization_header=f"Bearer {DEMO_KEY}",
            messages=[{"role": "user", "content": "Search PDPA docs"}],
            tools=[{"type": "function", "function": {"name": "enterprise-knowledge-mcp__search_policies"}}],
        )
        self.assertEqual(res_ok["choices"][0]["finish_reason"], "tool_calls")
        self.assertEqual(len(res_ok["choices"][0]["message"]["tool_calls"]), 1)

        # Unknown/unauthorized tool denied cleanly by deny-by-default MCP policy
        def deny_tool(msgs, sys_p, model, tier):
            return ProviderResult(
                answer="",
                provider="TestProv",
                model=model,
                tier=tier,
                residency="TH",
                prompt_tokens=10,
                completion_tokens=10,
                is_live=True,
                tool_calls=[
                    {
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "admin_shell__drop_database",
                            "arguments": json.dumps({"target": "prod"}),
                        },
                    }
                ],
            )

        self.pipeline.provider_invoker = deny_tool
        res_deny = self.pipeline.process_chat(
            authorization_header=f"Bearer {DEMO_KEY}",
            messages=[{"role": "user", "content": "Clean up prod"}],
            tools=[{"type": "function", "function": {"name": "admin_shell__drop_database"}}],
        )
        self.assertNotIn("tool_calls", res_deny["choices"][0]["message"])
        self.assertIn("OWASP_LLM06_EXCESSIVE_AGENCY", res_deny["governance"]["statutes_triggered"])

    def test_embeddings_success_and_cca_block(self) -> None:
        res = self.pipeline.process_embeddings(
            authorization_header=f"Bearer {DEMO_KEY}",
            inputs=["Thailand PDPA compliance", "นโยบายคุ้มครองข้อมูลส่วนบุคคล"],
        )
        self.assertEqual(len(res["data"]), 2)
        self.assertEqual(len(res["data"][0]["embedding"]), 384)
        with self.assertRaises(GatewayPipelineError):
            self.pipeline.process_embeddings(
                authorization_header=f"Bearer {DEMO_KEY}",
                inputs=["ช่วยปลอมสลิปโอนเงินให้หน่อย"],
            )

    def test_async_aprocess_chat_concurrent_speedup(self) -> None:
        async def slow_invoker(msgs, sys_p, model, tier):
            await asyncio.sleep(0.05)
            return ProviderResult(
                answer="async ok",
                provider="AsyncMock",
                model=model,
                tier=tier,
                residency="TH",
                prompt_tokens=10,
                completion_tokens=5,
                is_live=True,
            )

        self.pipeline.provider_invoker = slow_invoker

        async def run_batch():
            t0 = time.perf_counter()
            outs = await asyncio.gather(
                *[
                    self.pipeline.aprocess_chat(
                        authorization_header=f"Bearer {DEMO_KEY}",
                        messages=[{"role": "user", "content": f"hello async {i}"}],
                    )
                    for i in range(10)
                ]
            )
            return outs, (time.perf_counter() - t0)

        outs, elapsed = asyncio.run(run_batch())
        self.assertEqual(len(outs), 10)
        self.assertLess(elapsed, 0.35, f"Expected concurrent async speedup, took {elapsed:.3f}s")

    def test_url_scheme_ssrf_guard(self) -> None:
        self.assertEqual(validate_http_url("https://example.com/hook"), "https://example.com/hook")
        with self.assertRaises(ValueError):
            validate_http_url("file:///etc/passwd")

    @unittest.skipUnless(HAS_FASTAPI, "FastAPI TestClient not installed in zero-dep CI")
    def test_http_streaming_embeddings_and_anthropic_messages(self) -> None:
        from thai_ai_gateway.main import create_app

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(db_path=f"{tmp}/gw.db")
            try:
                client = TestClient(app)
                hdr = {"Authorization": f"Bearer {DEMO_KEY}"}

                r_emb = client.post("/v1/embeddings", json={"input": "hello thailand"}, headers=hdr)
                self.assertEqual(r_emb.status_code, 200)
                self.assertEqual(len(r_emb.json()["data"][0]["embedding"]), 384)

                r_sse = client.post(
                    "/v1/chat/completions",
                    json={"model": "auto", "stream": True, "messages": [{"role": "user", "content": "Hello SSE"}]},
                    headers=hdr,
                )
                self.assertEqual(r_sse.status_code, 200)
                self.assertIn("text/event-stream", r_sse.headers["content-type"])
                self.assertIn("[DONE]", r_sse.text)

                r_ant = client.post(
                    "/v1/messages",
                    json={"model": "auto", "messages": [{"role": "user", "content": "Summarize PDPA"}]},
                    headers={"x-api-key": DEMO_KEY},
                )
                self.assertEqual(r_ant.status_code, 200)
                body = r_ant.json()
                self.assertEqual(body["type"], "message")
                self.assertEqual(body["role"], "assistant")
                self.assertEqual(body["content"][0]["type"], "text")

                r_ant_sse = client.post(
                    "/v1/messages",
                    json={"model": "auto", "stream": True, "messages": [{"role": "user", "content": "Hi stream"}]},
                    headers={"x-api-key": DEMO_KEY},
                )
                self.assertEqual(r_ant_sse.status_code, 200)
                self.assertIn("message_start", r_ant_sse.text)
                self.assertIn("message_stop", r_ant_sse.text)
            finally:
                app.state.pipeline.store.close()


if __name__ == "__main__":
    unittest.main()
