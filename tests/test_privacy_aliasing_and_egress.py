"""
Comprehensive unit & HTTP tests for v1.6.0 Privacy & Tenant Isolation:
  1. Reversible Runtime Entity / Client-Name Aliasing (runtime storage only)
  2. `privacy_egress` Stateless Egress Policy & GATEWAY_STRICT_STATELESS_EGRESS override
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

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

from thai_ai_gateway.compliance.reporting import ComplianceReportGenerator
from thai_ai_gateway.pipeline import GatewayPipeline
from thai_ai_gateway.routing.providers import (
    ProviderResult,
    _invoke_bedrock,
    build_openai_outbound_payload,
)
from thai_ai_gateway.security.entity_aliasing import (
    apply_entity_aliases,
    rehydrate_entity_aliases,
    validate_alias_token,
    validate_canonical_name,
)
from thai_ai_gateway.security.privacy_egress import (
    ou_bypasses_local_cache,
    resolve_effective_privacy_egress,
    sanitize_outbound_payload,
    strip_anthropic_cache_control,
)
from thai_ai_gateway.security.stream_guard import SafetyLookaheadStreamer
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

if HAS_FASTAPI:
    from thai_ai_gateway.main import create_app


class TestEntityAliasingUnit(unittest.TestCase):
    def test_token_and_name_validation(self):
        self.assertEqual(validate_alias_token("[CLIENT_01]"), "[CLIENT_01]")
        self.assertEqual(validate_alias_token("[PROJ-ALPHA-9]"), "[PROJ-ALPHA-9]")
        for bad in ("CLIENT_01", "[ab]", "[lower_01]", "[BAD TOKEN]", "[" + "A" * 33 + "]"):
            with self.assertRaises(ValueError):
                validate_alias_token(bad)
        with self.assertRaises(ValueError):
            validate_canonical_name("   ")
        with self.assertRaises(ValueError):
            validate_canonical_name("X" * 161)

    def test_redos_safe_literal_escaping_longest_first_and_thai_text(self):
        aliases = [
            {"canonical_name": "Acme", "alias_token": "[SHORT_01]", "rehydrate_on_response": True, "enabled": True},
            {
                "canonical_name": "Acme (Thailand) + Co.",
                "alias_token": "[CLIENT_01]",
                "rehydrate_on_response": True,
                "enabled": True,
            },
            {
                "canonical_name": "โครงการตัวอย่างทดสอบ",
                "alias_token": "[PROJ_TH_01]",
                "rehydrate_on_response": False,
                "enabled": True,
            },
            {
                "canonical_name": "DisabledVendor",
                "alias_token": "[DIS_01]",
                "rehydrate_on_response": True,
                "enabled": False,
            },
        ]
        raw = "Review contract for acme (thailand) + co. and โครงการตัวอย่างทดสอบ vs Acme and DisabledVendor."
        res = apply_entity_aliases(raw, aliases)
        self.assertIn("[CLIENT_01]", res.transformed_text)
        self.assertIn("[PROJ_TH_01]", res.transformed_text)
        self.assertIn("[SHORT_01]", res.transformed_text)
        self.assertIn("DisabledVendor", res.transformed_text)
        self.assertNotIn("acme (thailand) + co.", res.transformed_text.lower())
        self.assertEqual(res.applied_count, 3)
        # rehydrate_on_response=False must NOT enter rehydrate_map
        self.assertIn("[CLIENT_01]", res.rehydrate_map)
        self.assertIn("[SHORT_01]", res.rehydrate_map)
        self.assertNotIn("[PROJ_TH_01]", res.rehydrate_map)

        restored = rehydrate_entity_aliases(res.transformed_text, res.rehydrate_map)
        self.assertIn("Acme (Thailand) + Co.", restored)
        self.assertIn("[PROJ_TH_01]", restored)

    def test_streaming_lookahead_rehydrates_split_token_and_keeps_audit_aliased(self):
        guard = SafetyLookaheadStreamer(
            pii_policy={},
            compliance_policy={},
            rehydrate_map={"[CLIENT_01]": "SyntheticClientAlpha"},
            window_chars=48,
            overlap_chars=8,
        )
        # Split token across chunk boundaries
        pieces = ["Summary for ", "[CLI", "ENT_", "01] ", "completed cleanly with zero issues. " * 2]
        emitted = []
        for p in pieces:
            dec = guard.feed(p)
            self.assertFalse(dec.blocked)
            if dec.emit_text:
                emitted.append(dec.emit_text)
        tail = guard.flush()
        self.assertFalse(tail.blocked)
        if tail.emit_text:
            emitted.append(tail.emit_text)

        caller_out = "".join(emitted)
        self.assertIn("SyntheticClientAlpha", caller_out)
        self.assertNotIn("[CLIENT_01]", caller_out)
        # Audit text stored inside streamer MUST remain aliased
        self.assertIn("[CLIENT_01]", guard.accumulated_text)
        self.assertNotIn("SyntheticClientAlpha", guard.accumulated_text)


class TestPrivacyAliasingPipelineAndIsolation(unittest.TestCase):
    def setUp(self):
        self.store = SqliteGatewayStore(":memory:", seed_defaults=True)
        self.captured = []

        def _invoker(messages, system_prompt, model, tier):
            self.captured.append(
                {
                    "messages": list(messages),
                    "system_prompt": system_prompt,
                    "model": model,
                    "tier": tier,
                }
            )
            last_u = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
            return ProviderResult(
                answer=f"Processed: {last_u}",
                provider="MockProvider",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=30,
                completion_tokens=20,
                is_live=True,
            )

        self.invoker = _invoker
        self.pipeline = GatewayPipeline(store=self.store, provider_invoker=self.invoker)
        self.bob_key = "tgw_live_demo0001_localdevonly"  # ou-engineering
        self.alice_key = self.pipeline.broker.issue_virtual_key("alice@corp.th", label="Alice HR")["virtual_key"]  # ou-hr-legal

    def tearDown(self):
        self.store.close()

    def test_sync_aliasing_rehydration_ou_isolation_and_audit_cleanliness(self):
        # Engineering-only alias + global alias overridden in Engineering
        self.store.upsert_entity_alias(
            ou_id="ou-engineering",
            canonical_name="SyntheticClientAlpha",
            alias_token="[CLIENT_01]",
            rehydrate_on_response=True,
        )
        self.store.upsert_entity_alias(
            ou_id="ou-engineering",
            canonical_name="SecretProjectZeta",
            alias_token="[PROJ_NO_REHYD]",
            rehydrate_on_response=False,
        )
        self.store.upsert_entity_alias(
            ou_id="*",
            canonical_name="SharedGlobalOrg",
            alias_token="[GLOBAL_01]",
            rehydrate_on_response=True,
        )
        self.store.upsert_entity_alias(
            ou_id="ou-engineering",
            canonical_name="SharedGlobalOrg",
            alias_token="[ENG_GLOBAL_99]",
            rehydrate_on_response=True,
        )

        # 1. Bob (ou-engineering): messages, system prompt, and RAG chunks all aliased pre-egress
        resp_rag = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.bob_key}",
            messages=[{"role": "user", "content": "Check SLA for SyntheticClientAlpha?"}],
            system_prompt="Focus on SyntheticClientAlpha risks.",
            rag_chunks=[{"doc_id": "d1", "content": "Note: SyntheticClientAlpha renewed SLA."}],
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        rag_blob = json.dumps(self.captured[-1], ensure_ascii=False)
        self.assertNotIn("SyntheticClientAlpha", rag_blob)
        self.assertIn("[CLIENT_01]", rag_blob)
        self.assertIn("SyntheticClientAlpha", resp_rag["choices"][0]["message"]["content"])

        # Non-RAG call tests multi-alias rehydration (True vs False) & OU override of '*'
        resp_bob = self.pipeline.process_chat(
            authorization_header=f"Bearer {self.bob_key}",
            messages=[{"role": "user", "content": "Status of SyntheticClientAlpha, SecretProjectZeta, and SharedGlobalOrg?"}],
            system_prompt="Focus on SyntheticClientAlpha risks.",
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        sent = self.captured[-1]
        blob = json.dumps(sent, ensure_ascii=False)
        self.assertNotIn("SyntheticClientAlpha", blob)
        self.assertNotIn("SecretProjectZeta", blob)
        self.assertNotIn("SharedGlobalOrg", blob)
        self.assertIn("[CLIENT_01]", blob)
        self.assertIn("[PROJ_NO_REHYD]", blob)
        self.assertIn("[ENG_GLOBAL_99]", blob)  # OU-specific overrides '*'

        # Caller receives rehydrated name for rehydrate_on_response=True, keeps token for False
        ans = resp_bob["choices"][0]["message"]["content"]
        self.assertIn("SyntheticClientAlpha", ans)
        self.assertIn("SharedGlobalOrg", ans)
        self.assertIn("[PROJ_NO_REHYD]", ans)
        self.assertNotIn("SecretProjectZeta", ans)
        self.assertGreaterEqual(resp_bob["governance"]["aliases_applied_count"], 4)
        self.assertNotIn("SyntheticClientAlpha", resp_bob["governance"]["sanitized_prompt"])

        # Semantic cache must be bypassed whenever aliases were applied
        before_repeat = len(self.captured)
        self.pipeline.process_chat(
            authorization_header=f"Bearer {self.bob_key}",
            messages=[{"role": "user", "content": "Status of SyntheticClientAlpha, SecretProjectZeta, and SharedGlobalOrg?"}],
            system_prompt="Focus on SyntheticClientAlpha risks.",
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        self.assertEqual(len(self.captured), before_repeat + 1)

        # 2. Alice (ou-hr-legal): Engineering's alias must NOT apply; global '*' MUST apply
        self.pipeline.process_chat(
            authorization_header=f"Bearer {self.alice_key}",
            messages=[{"role": "user", "content": "Mention SyntheticClientAlpha and SharedGlobalOrg."}],
            requested_model="apac.amazon.nova-lite-v1:0",
        )
        alice_blob = json.dumps(self.captured[-1], ensure_ascii=False)
        self.assertIn("SyntheticClientAlpha", alice_blob)  # OU isolated!
        self.assertNotIn("SharedGlobalOrg", alice_blob)
        self.assertIn("[GLOBAL_01]", alice_blob)

        # 3. Audit log must never contain raw canonical name
        events = self.store.query_traffic_logs(limit=100)
        self.assertNotIn("SyntheticClientAlpha", json.dumps(events, ensure_ascii=False))
        self.assertTrue(self.pipeline.audit.verify_chain()["valid"])

    def test_async_and_stream_aliasing_with_rehydration(self):
        self.store.upsert_entity_alias(
            ou_id="ou-engineering",
            canonical_name="AsyncDemoVendor",
            alias_token="[CLIENT_ASYNC]",
            rehydrate_on_response=True,
        )
        async_captured = []

        async def _async_invoker(messages, system_prompt, model, tier):
            async_captured.append(json.dumps({"messages": messages, "system_prompt": system_prompt}))
            return ProviderResult(
                answer="Async ok for [CLIENT_ASYNC].",
                provider="AsyncMock",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=20,
                completion_tokens=15,
                is_live=True,
            )

        async_pipeline = GatewayPipeline(store=self.store, provider_invoker=_async_invoker)
        res = asyncio.run(
            async_pipeline.aprocess_chat(
                authorization_header=f"Bearer {self.bob_key}",
                messages=[{"role": "user", "content": "Summarize AsyncDemoVendor milestones."}],
                requested_model="apac.amazon.nova-lite-v1:0",
            )
        )
        self.assertNotIn("AsyncDemoVendor", async_captured[0])
        self.assertIn("[CLIENT_ASYNC]", async_captured[0])
        self.assertIn("AsyncDemoVendor", res["choices"][0]["message"]["content"])
        self.assertGreaterEqual(res["governance"]["aliases_applied_count"], 1)

        # SSE streaming
        chunks = list(
            self.pipeline.stream_chat(
                authorization_header=f"Bearer {self.bob_key}",
                messages=[{"role": "user", "content": "Stream update for AsyncDemoVendor."}],
                requested_model="apac.amazon.nova-lite-v1:0",
                chunk_size=7,
            )
        )
        self.assertNotIn("AsyncDemoVendor", json.dumps(self.captured[-1]))
        self.assertIn("[CLIENT_ASYNC]", json.dumps(self.captured[-1]))
        text = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks if c.get("choices"))
        self.assertIn("AsyncDemoVendor", text)
        self.assertGreaterEqual(chunks[-1]["governance"]["aliases_applied_count"], 1)


class TestPrivacyEgressPolicy(unittest.TestCase):
    def test_sanitize_outbound_payload_and_env_override(self):
        raw = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]}],
            "system": [{"type": "text", "text": "sys", "cache_control": {"type": "ephemeral"}}],
            "thread_id": "thr_123",
            "previous_response_id": "resp_456",
            "assistant_id": "asst_789",
            "conversation_id": "conv_000",
            "prompt_cache_key": "pk_1",
            "prompt_cache_retention": "24h",
            "user": "alice@corp.th",
            "user_id": "alice@corp.th",
        }
        clean = build_openai_outbound_payload(
            model="gpt-4o-mini",
            messages=raw["messages"],
            extra={k: v for k, v in raw.items() if k not in ("model", "messages")},
            privacy_egress={
                "disable_provider_prompt_caching": True,
                "force_stateless_egress": True,
                "strip_upstream_user_id": True,
            },
            provider_kind="openai",
        )
        self.assertIs(clean["store"], False)
        for forbidden in (
            "thread_id",
            "previous_response_id",
            "assistant_id",
            "conversation_id",
            "prompt_cache_key",
            "prompt_cache_retention",
            "user",
            "user_id",
        ):
            self.assertNotIn(forbidden, clean)
        self.assertNotIn("cache_control", json.dumps(clean))

        # GATEWAY_STRICT_STATELESS_EGRESS=true overrides stored False values
        with mock.patch.dict(os.environ, {"GATEWAY_STRICT_STATELESS_EGRESS": "true"}):
            eff = resolve_effective_privacy_egress(
                {
                    "disable_provider_prompt_caching": False,
                    "force_stateless_egress": False,
                    "strip_upstream_user_id": False,
                }
            )
            self.assertTrue(eff["disable_provider_prompt_caching"])
            self.assertTrue(eff["force_stateless_egress"])
            self.assertTrue(eff["strip_upstream_user_id"])
            self.assertTrue(eff["env_strict_override"])

            forced = sanitize_outbound_payload(raw, provider_kind="openrouter", privacy_egress={})
            self.assertIs(forced["store"], False)
            self.assertNotIn("user", forced)
            self.assertNotIn("thread_id", forced)

    def test_anthropic_strip_and_bedrock_cachepoint_suppression(self):
        nested = [
            {"type": "text", "text": "rules", "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": "context"},
        ]
        stripped = strip_anthropic_cache_control(nested)
        self.assertNotIn("cache_control", stripped[0])
        self.assertEqual(stripped[0]["text"], "rules")

        captured_bedrock = []

        class _FakeClient:
            def converse(self, **kwargs):
                captured_bedrock.append(kwargs)
                return {
                    "output": {"message": {"content": [{"text": "ok"}]}},
                    "usage": {"inputTokens": 5, "outputTokens": 3},
                }

        fake_boto3 = types.SimpleNamespace(client=lambda *a, **kw: _FakeClient())
        with mock.patch.dict(sys.modules, {"boto3": fake_boto3}):
            _invoke_bedrock(
                messages=[{"role": "user", "content": "hi"}],
                system_prompt="large system prompt",
                model="apac.amazon.nova-lite-v1:0",
                temperature=0.1,
                max_tokens=100,
                prompt_cache_checkpoint=True,
                privacy_egress={"disable_provider_prompt_caching": False},
            )
            _invoke_bedrock(
                messages=[{"role": "user", "content": "hi"}],
                system_prompt="large system prompt",
                model="apac.amazon.nova-lite-v1:0",
                temperature=0.1,
                max_tokens=100,
                prompt_cache_checkpoint=True,
                privacy_egress={"disable_provider_prompt_caching": True},
            )
        self.assertIn({"cachePoint": {"type": "default"}}, captured_bedrock[0]["system"])
        self.assertNotIn({"cachePoint": {"type": "default"}}, captured_bedrock[1]["system"])

    def test_sensitive_ou_bypasses_local_semantic_cache_and_dossier_posture(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        calls = []
        try:
            def _invoker(messages, system_prompt, model, tier):
                calls.append(1)
                return ProviderResult(
                    answer="Deterministic answer.",
                    provider="Mock",
                    model=model,
                    tier=tier,
                    residency="AWS ap-southeast-7",
                    prompt_tokens=10,
                    completion_tokens=10,
                    is_live=True,
                )

            store.set_policy(
                "privacy_egress",
                {
                    "disable_provider_prompt_caching": True,
                    "force_stateless_egress": True,
                    "strip_upstream_user_id": True,
                    "disable_local_semantic_cache_ous": ["ou-engineering"],
                },
            )
            self.assertTrue(ou_bypasses_local_cache("ou-engineering", store.get_policy("privacy_egress")))
            self.assertFalse(ou_bypasses_local_cache("ou-hr-legal", store.get_policy("privacy_egress")))

            pipeline = GatewayPipeline(store=store, provider_invoker=_invoker)
            bob_key = "tgw_live_demo0001_localdevonly"
            alice_key = pipeline.broker.issue_virtual_key("alice@corp.th", label="Alice")["virtual_key"]

            # Bob (sensitive OU) never hits local semantic cache
            r1 = pipeline.process_chat(f"Bearer {bob_key}", [{"role": "user", "content": "What is PDPA?"}], temperature=0.0, requested_model="apac.amazon.nova-lite-v1:0")
            r2 = pipeline.process_chat(f"Bearer {bob_key}", [{"role": "user", "content": "What is PDPA?"}], temperature=0.0, requested_model="apac.amazon.nova-lite-v1:0")
            self.assertFalse(r2["governance"]["optimization"]["cache_hit"])
            self.assertEqual(len(calls), 2)
            self.assertTrue(r1["governance"]["privacy_egress"]["force_stateless_egress"])

            # Alice (non-sensitive OU) hits local semantic cache normally
            pipeline.process_chat(f"Bearer {alice_key}", [{"role": "user", "content": "What is PDPA?"}], temperature=0.0, requested_model="apac.amazon.nova-lite-v1:0")
            a2 = pipeline.process_chat(f"Bearer {alice_key}", [{"role": "user", "content": "What is PDPA?"}], temperature=0.0, requested_model="apac.amazon.nova-lite-v1:0")
            self.assertTrue(a2["governance"]["optimization"]["cache_hit"])
            self.assertEqual(len(calls), 3)

            # Compliance dossier exposes privacy_egress_posture across JSON/MD/HTML
            gen = ComplianceReportGenerator(store=store, audit=pipeline.audit, threat_packs=pipeline.threat_packs)
            report = gen.generate_report(framework="THAI_PDPA", ou_id="ou-engineering")
            self.assertTrue(report["privacy_egress_posture"]["disable_provider_prompt_caching"])
            self.assertTrue(report["privacy_egress_posture"]["force_stateless_egress"])
            md = ComplianceReportGenerator.render_markdown(report)
            html = ComplianceReportGenerator.render_html(report)
            self.assertIn("Privacy Egress Posture", md)
            self.assertIn("Privacy Egress Posture", html)
        finally:
            store.close()


@unittest.skipUnless(HAS_FASTAPI, "FastAPI TestClient not installed")
class TestPrivacyAdminRoutesAndAnthropicHTTP(unittest.TestCase):
    def test_admin_aliases_crud_privacy_egress_and_anthropic_cache_strip(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            def _invoker(messages, system_prompt, model, tier):
                return ProviderResult(
                    answer="HTTP ok",
                    provider="Mock",
                    model=model,
                    tier=tier,
                    residency="AWS ap-southeast-7",
                    prompt_tokens=10,
                    completion_tokens=10,
                    is_live=True,
                )

            admin_key = os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")
            app = create_app(store=store, provider_invoker=_invoker)
            client = TestClient(app)
            hdr = {"X-Admin-Key": admin_key}

            # Invalid token rejected (400)
            bad = client.post(
                "/v1/admin/policy/aliases",
                headers=hdr,
                json={"ou_id": "ou-engineering", "canonical_name": "AcmeTest", "alias_token": "not_bracketed"},
            )
            self.assertEqual(bad.status_code, 400)

            # Create / list / delete alias
            created = client.post(
                "/v1/admin/policy/aliases",
                headers=hdr,
                json={
                    "ou_id": "ou-engineering",
                    "canonical_name": "PrivateClientSynthetic",
                    "alias_token": "[CLIENT_99]",
                    "rehydrate_on_response": True,
                },
            )
            self.assertEqual(created.status_code, 200, created.text)
            alias_id = created.json()["alias_id"]

            listed = client.get("/v1/admin/policy/aliases?ou_id=ou-engineering", headers=hdr)
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(listed.json()["count"], 1)

            self.assertEqual(client.delete(f"/v1/admin/policy/aliases/{alias_id}", headers=hdr).status_code, 200)
            self.assertEqual(client.delete("/v1/admin/policy/aliases/does-not-exist", headers=hdr).status_code, 404)

            # Audit chain contains metadata only (NEVER raw canonical_name)
            audit_rows = store.query_traffic_logs(limit=50)
            self.assertNotIn("PrivateClientSynthetic", json.dumps(audit_rows))
            actions = [r["action"] for r in audit_rows]
            self.assertIn("ADMIN_ALIAS_UPSERT", actions)
            self.assertIn("ADMIN_ALIAS_DELETE", actions)
            self.assertTrue(app.state.pipeline.audit.verify_chain()["valid"])

            # privacy-egress GET/PUT + strict schema
            bad_pol = client.put(
                "/v1/admin/policy/privacy-egress",
                headers=hdr,
                json={"unknown_key": True},
            )
            self.assertEqual(bad_pol.status_code, 422)

            put_pol = client.put(
                "/v1/admin/policy/privacy-egress",
                headers=hdr,
                json={
                    "disable_provider_prompt_caching": True,
                    "force_stateless_egress": True,
                    "strip_upstream_user_id": True,
                    "disable_local_semantic_cache_ous": ["*"],
                },
            )
            self.assertEqual(put_pol.status_code, 200, put_pol.text)
            got_pol = client.get("/v1/admin/policy/privacy-egress", headers=hdr)
            self.assertEqual(got_pol.status_code, 200)
            self.assertTrue(got_pol.json()["effective"]["disable_provider_prompt_caching"])

            # Anthropic /v1/messages accepts cache_control blocks cleanly without error
            msg = client.post(
                "/v1/messages",
                headers={"x-api-key": "tgw_live_demo0001_localdevonly"},
                json={
                    "model": "apac.amazon.nova-lite-v1:0",
                    "system": [{"type": "text", "text": "You are helpful.", "cache_control": {"type": "ephemeral"}}],
                    "messages": [
                        {
                            "role": "user",
                            "content": [{"type": "text", "text": "Say hello.", "cache_control": {"type": "ephemeral"}}],
                        }
                    ],
                },
            )
            self.assertEqual(msg.status_code, 200, msg.text)
        finally:
            store.close()


class TestDeltaSecurityAuditFixes(unittest.TestCase):
    """Regression tests for SAR-TGW-2026-1230-001 (TGW-160-01 .. TGW-160-05)."""

    def test_tgw_160_01_thai_adjacent_ascii_entity_masked(self):
        aliases = [{"canonical_name": "Acme", "alias_token": "[CLIENT_01]", "enabled": True}]
        text = "ลูกค้ารายใหญ่ชื่อAcmeแจ้งปัญหาสัญญา และ บริษัทAcmeจำกัด ขอแก้ไข แต่ AcmeCorp ไม่เกี่ยว"
        res = apply_entity_aliases(text, aliases)
        self.assertEqual(res.applied_count, 2)
        self.assertEqual(
            res.transformed_text,
            "ลูกค้ารายใหญ่ชื่อ[CLIENT_01]แจ้งปัญหาสัญญา และ บริษัท[CLIENT_01]จำกัด ขอแก้ไข แต่ AcmeCorp ไม่เกี่ยว",
        )

    def test_tgw_160_02_caller_governance_omits_sensitive_ou_list(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            def _invoker(messages, system_prompt, model, tier):
                return ProviderResult(
                    answer="ok",
                    provider="Mock",
                    model=model,
                    tier=tier,
                    residency="AWS ap-southeast-7",
                    prompt_tokens=10,
                    completion_tokens=10,
                    is_live=True,
                )

            secret_ous = ["ou-m-and-a-secret-deal", "ou-board-executive"]
            store.set_policy(
                "privacy_egress",
                {
                    "disable_provider_prompt_caching": True,
                    "force_stateless_egress": True,
                    "strip_upstream_user_id": True,
                    "disable_local_semantic_cache_ous": secret_ous,
                },
            )
            pipeline = GatewayPipeline(store=store, provider_invoker=_invoker)
            bob_key = "tgw_live_demo0001_localdevonly"

            sync_resp = pipeline.process_chat(
                f"Bearer {bob_key}",
                [{"role": "user", "content": "Hello"}],
                requested_model="apac.amazon.nova-lite-v1:0",
            )
            gov_sync = sync_resp["governance"]["privacy_egress"]
            self.assertNotIn("disable_local_semantic_cache_ous", gov_sync)
            self.assertNotIn("ou-m-and-a-secret-deal", json.dumps(sync_resp))
            self.assertIn("local_semantic_cache_bypassed", gov_sync)
            self.assertFalse(gov_sync["local_semantic_cache_bypassed"])

            stream_chunks = list(
                pipeline.stream_chat(
                    f"Bearer {bob_key}",
                    [{"role": "user", "content": "Hello"}],
                    requested_model="apac.amazon.nova-lite-v1:0",
                )
            )
            gov_stream = stream_chunks[-1]["governance"]["privacy_egress"]
            self.assertNotIn("disable_local_semantic_cache_ous", gov_stream)
            self.assertNotIn("ou-board-executive", json.dumps(stream_chunks[-1]))
            self.assertFalse(gov_stream["local_semantic_cache_bypassed"])
        finally:
            store.close()

    def test_tgw_160_03_ou_immutable_alias_id_unique_token_and_no_chaining(self):
        # (c) Single-pass alternation prevents chaining emitted tokens
        aliases = [
            {"canonical_name": "Alpha", "alias_token": "[CLIENT_01]", "enabled": True},
            {"canonical_name": "CLIENT_01", "alias_token": "[OTHER_02]", "enabled": True},
        ]
        chained = apply_entity_aliases("Contract with Alpha.", aliases)
        self.assertEqual(chained.transformed_text, "Contract with [CLIENT_01].")
        self.assertNotIn("[[OTHER_02]]", chained.transformed_text)

        # (a) Cross-OU alias_id hijack rejected + (b) duplicate (ou_id, alias_token) rejected
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            hr = store.upsert_entity_alias(
                ou_id="ou-hr-legal",
                canonical_name="HRClientOne",
                alias_token="[HR_01]",
            )
            with self.assertRaises(ValueError):
                store.upsert_entity_alias(
                    alias_id=hr["alias_id"],
                    ou_id="ou-engineering",
                    canonical_name="HRClientOne",
                    alias_token="[HR_01]",
                )
            still_hr = store.list_entity_aliases(ou_id="ou-hr-legal")
            self.assertEqual(len(still_hr), 1)

            # Duplicate token in same OU
            with self.assertRaises(ValueError):
                store.upsert_entity_alias(
                    ou_id="ou-hr-legal",
                    canonical_name="DifferentClient",
                    alias_token="[HR_01]",
                )

            # Duplicate token against wildcard '*'
            with self.assertRaises(ValueError):
                store.upsert_entity_alias(
                    ou_id="*",
                    canonical_name="WildcardClient",
                    alias_token="[HR_01]",
                )

            # Disjoint OU may reuse token string safely
            eng = store.upsert_entity_alias(
                ou_id="ou-engineering",
                canonical_name="EngOnlyClient",
                alias_token="[HR_01]",
            )
            self.assertEqual(eng["ou_id"], "ou-engineering")

            # Admin HTTP route returns 400 on cross-OU reassign & duplicate token
            if HAS_FASTAPI:
                app = create_app(store=store)
                client = TestClient(app)
                hdr = {"X-Admin-Key": os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")}
                r_hijack = client.post(
                    "/v1/admin/policy/aliases",
                    headers=hdr,
                    json={
                        "alias_id": hr["alias_id"],
                        "ou_id": "ou-engineering",
                        "canonical_name": "HRClientOne",
                        "alias_token": "[HR_01]",
                    },
                )
                self.assertEqual(r_hijack.status_code, 400)
                r_dup = client.post(
                    "/v1/admin/policy/aliases",
                    headers=hdr,
                    json={
                        "ou_id": "ou-hr-legal",
                        "canonical_name": "AnotherHRClient",
                        "alias_token": "[HR_01]",
                    },
                )
                self.assertEqual(r_dup.status_code, 400)
        finally:
            store.close()

    def test_tgw_160_04_stream_guard_snaps_flush_upto_before_split_token(self):
        guard = SafetyLookaheadStreamer(
            pii_policy={},
            compliance_policy={},
            rehydrate_map={"[CLIENT_01]": "SyntheticClientAlpha"},
            window_chars=48,
            overlap_chars=16,
        )
        # Exact PoC from SAR-TGW-2026-1230-001 (flush_upto=37 straddles [CLIENT_01])
        d1 = guard.feed(("A" * 30) + "[CLIENT_01]" + ("B" * 12))
        d2 = guard.flush()
        self.assertFalse(d1.blocked)
        self.assertFalse(d2.blocked)
        combined = d1.emit_text + d2.emit_text
        self.assertIn("SyntheticClientAlpha", combined)
        self.assertNotIn("[CLIENT_01]", combined)
        self.assertIn("[CLIENT_01]", guard.accumulated_text)
        self.assertNotIn("SyntheticClientAlpha", guard.accumulated_text)

    def test_tgw_160_05_case_and_whitespace_normalized_ou_cache_bypass(self):
        raw_pol = {"disable_local_semantic_cache_ous": [" OU-Engineering "]}
        self.assertTrue(ou_bypasses_local_cache("ou-engineering", raw_pol))
        self.assertTrue(ou_bypasses_local_cache("OU-ENGINEERING", raw_pol))
        eff_pol = resolve_effective_privacy_egress(raw_pol)
        self.assertTrue(ou_bypasses_local_cache("ou-engineering", eff_pol))
        self.assertFalse(ou_bypasses_local_cache("ou-hr-legal", eff_pol))


if __name__ == "__main__":
    unittest.main()
