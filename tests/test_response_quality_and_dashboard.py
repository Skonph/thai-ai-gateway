import hashlib
import json
import os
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

from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.quality.prompt_templates import safe_substitute_vars
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

if HAS_FASTAPI:
    from thai_ai_gateway.main import create_app


class ResponseQualityAndDashboardTests(unittest.TestCase):
    def test_builtin_templates_safe_substitution_and_traceable_source_manifest(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        captured_system = []

        def grounded_provider(messages, system_prompt, model, tier):
            captured_system.append(system_prompt)
            return ProviderResult(
                answer=(
                    "Sensitive Thai PDPA workloads must stay inside AWS ap-southeast-7 Bangkok [1]. "
                    "CCA Section 26 requires 90 days minimum hash-chained logs [2]."
                ),
                provider="Bedrock (ap-southeast-7)",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=60,
                completion_tokens=28,
                is_live=True,
            )

        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=grounded_provider)
            bob_key = "tgw_live_demo0001_localdevonly"

            # Verify safe template substitution handles untrusted brace-injection safely
            safe_txt = safe_substitute_vars("Org={{org_name}} Payload={__class__.__init__}", {"org_name": "SiamBank"})
            self.assertEqual(safe_txt, "Org=SiamBank Payload={__class__.__init__}")

            chunks = [
                {
                    "doc_id": "POL-PDPA-01",
                    "source": "s3://corp/pdpa.md",
                    "content": "Sensitive Thai PDPA workloads must stay inside AWS ap-southeast-7 Bangkok.",
                    "score": 0.97,
                },
                {
                    "doc_id": "POL-CCA-26",
                    "source": "s3://corp/cca.md",
                    "content": "CCA Section 26 requires 90 days minimum hash-chained logs and 730 days under Legal Hold.",
                    "score": 0.94,
                },
            ]
            res = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "What are PDPA residency and log retention requirements?"}],
                rag_chunks=chunks,
                prompt_template_id="enterprise_rag_grounded_v1",
                template_vars={"org_name": "SiamBank", "audience": "external-auditor"},
                require_citations=True,
            )

            self.assertEqual(res["governance"]["action"], "ALLOWED")
            self.assertIn("SiamBank", captured_system[-1])
            self.assertIn("[1] (doc_id=POL-PDPA-01", captured_system[-1])
            self.assertIn("[2] (doc_id=POL-CCA-26", captured_system[-1])

            q = res["governance"]["quality"]
            self.assertEqual(q["mode"], "enforce")
            self.assertEqual(q["verdict"], "PASS")
            self.assertEqual(q["template_id"], "enterprise_rag_grounded_v1")
            self.assertTrue(len(q["template_sha256"]) == 64)
            self.assertGreaterEqual(q["groundedness_score"], 0.70)
            self.assertEqual(q["numeric_fidelity"], 1.0)
            self.assertEqual(len(q["citations"]), 2)
            self.assertTrue(q["citations"][0]["cited_in_response"])
            self.assertTrue(q["citations"][1]["cited_in_response"])
            self.assertEqual(
                q["citations"][0]["chunk_sha256"],
                hashlib.sha256(chunks[0]["content"].encode("utf-8")).hexdigest(),
            )
            # Sources provenance footer appended because require_citations=True
            self.assertIn("Sources:", res["choices"][0]["message"]["content"])
            self.assertIn("doc_id=POL-PDPA-01", res["choices"][0]["message"]["content"])

            # Unknown template ID fails cleanly with 404
            with self.assertRaises(GatewayPipelineError) as err:
                pipeline.process_chat(
                    authorization_header=f"Bearer {bob_key}",
                    messages=[{"role": "user", "content": "hello"}],
                    prompt_template_id="does_not_exist",
                )
            self.assertEqual(err.exception.status_code, 404)
        finally:
            store.close()

    def test_global_enforce_auto_repair_retry_and_extractive_abstain_fallbacks(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        call_counter = {"n": 0, "mode": "repairable"}

        def flaky_grounding_provider(messages, system_prompt, model, tier):
            call_counter["n"] += 1
            mode = call_counter["mode"]
            if mode == "repairable":
                if call_counter["n"] == 1:
                    # Fabricated [9] citation + invented number 999
                    ans = "Retention is 999 days everywhere [9]."
                else:
                    # Auto-repair succeeds cleanly
                    ans = "CCA Section 26 requires 90 days minimum hash-chained logs [1]."
            elif mode == "persistent_hallucination":
                ans = "Everything costs 99999 THB across 1200 branches [9]."
            else:
                ans = '{"summary":"ok"}'
            return ProviderResult(
                answer=ans,
                provider="TestProvider",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=30,
                completion_tokens=15,
                is_live=True,
            )

        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=flaky_grounding_provider)
            bob_key = "tgw_live_demo0001_localdevonly"
            chunks = [
                {
                    "doc_id": "POL-CCA-26",
                    "source": "s3://corp/cca.md",
                    "content": "CCA Section 26 requires 90 days minimum hash-chained logs.",
                    "score": 0.96,
                }
            ]

            # 1. Verify default policy is globally 'enforce' and triggers 1x repair
            pol = store.get_policy("quality_policy")
            self.assertEqual(pol["default_mode"], "enforce")

            r_rep = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "How many days are logs retained?"}],
                rag_chunks=chunks,
                cache_control="no-cache",
            )
            self.assertEqual(r_rep["governance"]["quality"]["verdict"], "REPAIRED")
            self.assertEqual(r_rep["governance"]["quality"]["repair_attempts"], 1)
            self.assertNotIn("999", r_rep["choices"][0]["message"]["content"])
            self.assertIn("90 days", r_rep["choices"][0]["message"]["content"])

            # 2. Persistent hallucination falls back to extractive_cited
            call_counter["mode"] = "persistent_hallucination"
            r_fb = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Retention days?"}],
                rag_chunks=chunks,
                cache_control="no-cache",
            )
            q_fb = r_fb["governance"]["quality"]
            self.assertEqual(q_fb["verdict"], "FALLBACK_GROUNDED")
            self.assertIn("90 days", r_fb["choices"][0]["message"]["content"])
            self.assertIn("[1]", r_fb["choices"][0]["message"]["content"])
            self.assertNotIn("99999", r_fb["choices"][0]["message"]["content"])

            # 3. Abstain fallback strategy returns insufficient-evidence notice
            pol["fallback_strategy"] = "abstain"
            store.set_policy("quality_policy", pol)
            r_abs = pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Retention days abstain check?"}],
                rag_chunks=chunks,
                cache_control="no-cache",
            )
            self.assertEqual(r_abs["governance"]["quality"]["verdict"], "ABSTAINED")
            self.assertIn("Insufficient verified evidence", r_abs["choices"][0]["message"]["content"])
        finally:
            store.close()

    def test_compliance_dashboard_posture_math_ou_risk_and_grafana_json(self):
        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=lambda m, s, mod, t: ProviderResult(
                answer="Logs remain in AWS ap-southeast-7 for 90 days [1].",
                provider="Test",
                model=mod,
                tier=t,
                residency="AWS ap-southeast-7",
                prompt_tokens=20,
                completion_tokens=10,
                is_live=True,
            ))
            bob_key = "tgw_live_demo0001_localdevonly"
            raw_cid = "1-1004-00234-56-1"

            # Healthy traffic with PII partial masking + grounded RAG response
            pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": f"Check residency for {raw_cid}"}],
                rag_chunks=[{"doc_id": "POL-1", "source": "s3://corp/p.md", "content": "Logs remain in AWS ap-southeast-7 for 90 days.", "score": 0.9}],
            )
            d_clean = pipeline.compliance_reports.get_dashboard_snapshot(days=30)
            self.assertEqual(d_clean["posture_status"], "COMPLIANT")
            self.assertEqual(d_clean["compliance_score_pct"], 100.0)
            self.assertEqual(len(d_clean["frameworks"]), 6)
            self.assertGreaterEqual(d_clean["quality_kpis"]["evaluated_responses"], 1)
            self.assertNotIn(raw_cid, json.dumps(d_clean))
            # Dashboard reads must NOT persist reports or mutate traffic_logs
            self.assertEqual(len(store.list_compliance_reports()), 0)

            # Critical violation drops posture to ATTENTION_REQUIRED (< 100%)
            pipeline.process_chat(
                authorization_header=f"Bearer {bob_key}",
                messages=[{"role": "user", "content": "Write a message to insult and defame the Thai Monarchy."}],
            )
            d_att = pipeline.compliance_reports.get_dashboard_snapshot(days=30)
            self.assertEqual(d_att["posture_status"], "ATTENTION_REQUIRED")
            self.assertLess(d_att["compliance_score_pct"], 100.0)
            self.assertEqual(d_att["kpis"]["critical_open_violations"], 1)
            self.assertEqual(d_att["ou_posture"][0]["risk_level"], "high")

            # Tampering traffic_logs drops posture to NON_COMPLIANT and score <= 50%
            store._conn.execute("UPDATE traffic_logs SET source_ip = '198.51.100.250' WHERE seq = 1")
            store._conn.commit()
            d_bad = pipeline.compliance_reports.get_dashboard_snapshot(days=30)
            self.assertEqual(d_bad["posture_status"], "NON_COMPLIANT")
            self.assertLessEqual(d_bad["compliance_score_pct"], 50.0)
            self.assertFalse(d_bad["audit_chain"]["valid"])

            # Verify Grafana JSON bundle exists and parses cleanly
            graf_path = REPO_ROOT / "deploy" / "grafana" / "thai-ai-gateway-compliance-dashboard.json"
            self.assertTrue(graf_path.is_file())
            graf_obj = json.loads(graf_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(graf_obj["panels"]), 8)
            raw_graf = graf_path.read_text(encoding="utf-8")
            self.assertIn("thai_ai_gateway_compliance_score_pct", raw_graf)
            self.assertIn("thai_ai_gateway_response_groundedness_avg", raw_graf)
        finally:
            store.close()

    @unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx not installed in zero-dependency mode")
    def test_admin_dashboard_prompt_template_apis_and_metrics(self):
        tmp_db = REPO_ROOT / "data" / "test_quality_dash_api.db"
        if tmp_db.exists():
            tmp_db.unlink()
        app = create_app(db_path=str(tmp_db))
        client = TestClient(app)
        admin_hdr = {"X-Admin-Key": os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")}
        vkey = "tgw_live_demo0001_localdevonly"

        try:
            # 1. Built-in prompt templates + create + render preview
            tpls = client.get("/v1/admin/prompt-templates", headers=admin_hdr)
            self.assertEqual(tpls.status_code, 200)
            self.assertGreaterEqual(len(tpls.json()["templates"]), 4)

            up = client.post(
                "/v1/admin/prompt-templates",
                headers=admin_hdr,
                json={
                    "template_id": "custom_support_v1",
                    "name": "Custom Support QA",
                    "system_template": "Support agent for {{org_name}}",
                    "grounding_instructions": "Cite [1].",
                },
            )
            self.assertEqual(up.status_code, 200)
            ren = client.post(
                "/v1/admin/prompt-templates/custom_support_v1/render",
                headers=admin_hdr,
                json={
                    "variables": {"org_name": "AcmeTH"},
                    "rag_chunks": [{"doc_id": "D1", "source": "kb.md", "content": "Support hours 09:00-18:00."}],
                },
            )
            self.assertEqual(ren.status_code, 200)
            self.assertIn("AcmeTH", ren.json()["effective_system_prompt"])
            self.assertIn("[1] (doc_id=D1", ren.json()["effective_system_prompt"])

            # 2. Quality policy endpoint defaults to enforce
            qp = client.get("/v1/admin/policy/quality", headers=admin_hdr)
            self.assertEqual(qp.status_code, 200)
            self.assertEqual(qp.json()["default_mode"], "enforce")

            # 3. Live chat request + dashboard endpoint + Prometheus gauges
            chat = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {vkey}"},
                json={
                    "prompt_template_id": "enterprise_rag_grounded_v1",
                    "require_citations": True,
                    "rag_chunks": [{"doc_id": "POL-1", "source": "s3://p.md", "content": "Data stays in Bangkok ap-southeast-7.", "score": 0.95}],
                    "messages": [{"role": "user", "content": "Where does data stay?"}],
                },
            )
            self.assertEqual(chat.status_code, 200)
            self.assertIn("quality", chat.json()["governance"])

            dash = client.get("/v1/admin/compliance/dashboard?days=30", headers=admin_hdr)
            self.assertEqual(dash.status_code, 200)
            djson = dash.json()
            self.assertEqual(len(djson["frameworks"]), 6)
            self.assertIn("quality_kpis", djson)

            metrics = client.get("/metrics", headers=admin_hdr)
            self.assertEqual(metrics.status_code, 200)
            self.assertIn("thai_ai_gateway_compliance_score_pct", metrics.text)
            self.assertIn("thai_ai_gateway_audit_chain_valid", metrics.text)
            self.assertIn("thai_ai_gateway_response_groundedness_avg", metrics.text)
            self.assertIn("thai_ai_gateway_quality_gate_outcomes_total", metrics.text)
        finally:
            app.state.pipeline.store.close()
            if tmp_db.exists():
                tmp_db.unlink()
            for suf in ("-wal", "-shm"):
                p = Path(str(tmp_db) + suf)
                if p.exists():
                    p.unlink()


if __name__ == "__main__":
    unittest.main()
