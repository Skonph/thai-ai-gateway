"""
Tests for v1.7.0:
  - PDPA Section 37(4) Forensic Interaction Logging (zero raw PII, hash chain tamper detection)
  - AES-256-GCM Encrypted Forensic Vault (fail-closed startup, binary DB canary check, Legal Hold purge)
  - SQLite DB 0o600 file permissions
  - S3 WORM ServerSideEncryption (aws:kms vs AES256)
  - GET /v1/admin/forensics/export (auth, filtering, bundle_sha256, CSV formula neutralization)
  - SME No-VPN Inbound HMAC-SHA256 Anti-Replay & mTLS header guards
  - Outbound strict TLS 1.2+ SSLContext & GATEWAY_ENFORCE_HTTPS_OUTBOUND
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import ssl
import stat
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient  # type: ignore

    HAS_FASTAPI = True
except ImportError:
    TestClient = None  # type: ignore
    HAS_FASTAPI = False

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
for p in (str(REPO_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from thai_ai_gateway.audit.forensic_vault import (
    ForensicVault,
    ForensicVaultConfigError,
    HAS_CRYPTOGRAPHY,
)
from thai_ai_gateway.audit.traffic_logger import TrafficAuditLogger
from thai_ai_gateway.compliance.reporting import _canonical_sha256, _csv_safe
if HAS_FASTAPI:
    from thai_ai_gateway.main import create_app
else:
    create_app = None  # type: ignore
from thai_ai_gateway.pipeline import GatewayPipeline
from thai_ai_gateway.routing.http_transport import create_strict_ssl_context, validate_http_url
from thai_ai_gateway.routing.providers import ProviderResult
from thai_ai_gateway.security.transport_guard import TransportGuardMiddleware, compute_request_hmac_signature
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore


ADMIN_KEY = "test-admin-key-v170"
DEMO_USER_KEY = "tgw_live_demo0001_localdevonly"
TEST_MASTER_KEY_B64 = base64.b64encode(b"K" * 32).decode("ascii")

# Synthetic PII canaries (never real personal data; Thai ID is mod-11 valid synthetic)
CANARY_THAI_ID = "1-1017-00203-45-0"
CANARY_MOBILE = "081-234-5678"
CANARY_EMAIL = "secret-client@example.com"
CANARY_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def _fake_invoker(messages, system_prompt, model, tier):
    return ProviderResult(
        answer=f"Synthetic answer referencing {CANARY_EMAIL} and {CANARY_MOBILE}.",
        provider="Cloudflare Workers AI",
        model=model,
        tier="tier2",
        residency="Global Edge",
        prompt_tokens=20,
        completion_tokens=10,
        is_live=True,
        resolved_model_version="cf-llama-3.1-8b-20261201",
        system_fingerprint="fp_synth_001",
        provider_region="cloudflare-global",
        cross_border_transfer=True,
    )


class TestForensicsAndVault(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "gw_test.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_forensic_vault_fail_closed_missing_or_invalid_key(self):
        with patch.dict(os.environ, {"FORENSIC_VAULT_ENABLED": "true", "FORENSIC_MASTER_KEY": "", "FORENSIC_KMS_KEY_ID": ""}):
            with self.assertRaises(ForensicVaultConfigError):
                ForensicVault()
        with patch.dict(os.environ, {"FORENSIC_VAULT_ENABLED": "true", "FORENSIC_MASTER_KEY": "not-valid-key"}):
            with self.assertRaises(ForensicVaultConfigError):
                ForensicVault()
        with patch.dict(
            os.environ,
            {"FORENSIC_VAULT_ENABLED": "true", "FORENSIC_MASTER_KEY": base64.b64encode(b"short").decode("ascii")},
        ):
            with self.assertRaises(ForensicVaultConfigError):
                ForensicVault()

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed in zero-dep mode")
    def test_sqlite_permissions_and_zero_raw_pii_canary_in_logs_and_vault(self):
        with patch.dict(
            os.environ,
            {
                "FORENSIC_VAULT_ENABLED": "true",
                "FORENSIC_MASTER_KEY": TEST_MASTER_KEY_B64,
            },
        ):
            store = SqliteGatewayStore(db_path=self.db_path)
            mode = stat.S_IMODE(os.stat(self.db_path).st_mode)
            self.assertEqual(mode, 0o600)

            pipe = GatewayPipeline(store=store, provider_invoker=_fake_invoker)
            # 1) ALLOWED/MASKED turn with PII + RAG docs
            res_ok = pipe.process_chat(
                authorization_header=f"Bearer {DEMO_USER_KEY}",
                messages=[{"role": "user", "content": f"ID {CANARY_THAI_ID} phone {CANARY_MOBILE} email {CANARY_EMAIL}"}],
                rag_chunks=[{"doc_id": "doc-pdpa-01", "source": "pdpa.md", "content": "PDPA rule summary"}],
            )
            self.assertEqual(res_ok["governance"]["action"], "ALLOWED")
            ev_ok_id = res_ok["governance"]["event_id"]

            # 2) BLOCKED_PII turn containing AWS key canary + PII
            res_blk = pipe.process_chat(
                authorization_header=f"Bearer {DEMO_USER_KEY}",
                messages=[{"role": "user", "content": f"Leak {CANARY_AWS_KEY} and {CANARY_EMAIL}"}],
            )
            self.assertEqual(res_blk["governance"]["action"], "BLOCKED_PII")
            ev_blk_id = res_blk["governance"]["event_id"]

            # Verify metadata fields populated on ALLOWED turn
            logs = {r["event_id"]: r for r in store.list_traffic_logs(limit=20)}
            ok_meta = logs[ev_ok_id]["metadata"]
            self.assertEqual(ok_meta["resolved_model_version"], "cf-llama-3.1-8b-20261201")
            self.assertEqual(ok_meta["system_fingerprint"], "fp_synth_001")
            self.assertEqual(ok_meta["provider_region"], "cloudflare-global")
            self.assertTrue(ok_meta["cross_border_transfer"])
            self.assertIn("doc-pdpa-01", ok_meta["retrieved_doc_ids"])
            self.assertTrue(ok_meta["prompt_sha256"])
            self.assertTrue(ok_meta["output_sha256"])

            # Verify raw PII never appears in traffic_logs excerpts OR raw SQLite binary bytes
            store.close()
            raw_bytes = Path(self.db_path).read_bytes()
            for canary in (CANARY_THAI_ID, CANARY_MOBILE, CANARY_EMAIL, CANARY_AWS_KEY):
                self.assertNotIn(canary.encode("utf-8"), raw_bytes, f"Canary leaked in raw DB bytes: {canary}")

            # Re-open and confirm vault decrypts redacted payload properly
            store2 = SqliteGatewayStore(db_path=self.db_path)
            vault = ForensicVault(enabled=True, master_key=TEST_MASTER_KEY_B64)
            v_entry = store2.get_forensic_vault_entry(ev_ok_id)
            self.assertIsNotNone(v_entry)
            dec = vault.decrypt_payload(v_entry)
            self.assertNotIn(CANARY_EMAIL, dec["masked_prompt"])
            self.assertNotIn(CANARY_THAI_ID, dec["masked_prompt"])
            self.assertNotIn(CANARY_MOBILE, dec["masked_prompt"])
            self.assertIn("[REDACTED_THAI_ID]", dec["masked_prompt"])
            self.assertIn("[REDACTED_TH_PHONE]", dec["masked_prompt"])
            self.assertIn("[REDACTED_EMAIL]", dec["masked_prompt"])
            self.assertNotIn(CANARY_MOBILE, dec["masked_output"])
            self.assertNotIn(CANARY_EMAIL, dec["masked_output"])
            self.assertIsNotNone(store2.get_forensic_vault_entry(ev_blk_id))
            store2.close()

    def test_verify_chain_detects_forensic_metadata_tampering(self):
        store = SqliteGatewayStore(db_path=self.db_path)
        pipe = GatewayPipeline(store=store, provider_invoker=_fake_invoker)
        res = pipe.process_chat(
            authorization_header=f"Bearer {DEMO_USER_KEY}",
            messages=[{"role": "user", "content": "Hello forensic chain test"}],
            rag_chunks=[{"doc_id": "doc-chain-1", "content": "evidence"}],
        )
        ev_id = res["governance"]["event_id"]
        self.assertTrue(pipe.audit.verify_chain()["valid"])

        for field_name, tampered_val in (
            ("prompt_sha256", "0" * 64),
            ("output_sha256", "f" * 64),
            ("resolved_model_version", "tampered-model-v999"),
            ("retrieved_doc_ids", ["injected-doc"]),
        ):
            row = store._conn.execute("SELECT metadata_json FROM traffic_logs WHERE event_id = ?", (ev_id,)).fetchone()
            orig_json = row["metadata_json"]
            meta = json.loads(orig_json)
            meta[field_name] = tampered_val
            store._conn.execute(
                "UPDATE traffic_logs SET metadata_json = ? WHERE event_id = ?",
                (json.dumps(meta), ev_id),
            )
            store._conn.commit()
            check = pipe.audit.verify_chain()
            self.assertFalse(check["valid"], f"Tamper on {field_name} was NOT detected!")
            # Restore before next field check
            store._conn.execute("UPDATE traffic_logs SET metadata_json = ? WHERE event_id = ?", (orig_json, ev_id))
            store._conn.commit()
        self.assertTrue(pipe.audit.verify_chain()["valid"])
        store.close()

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed in zero-dep mode")
    def test_legal_hold_prevents_forensic_vault_purge(self):
        store = SqliteGatewayStore(db_path=self.db_path)
        audit = TrafficAuditLogger(store=store)
        vault = ForensicVault(enabled=True, master_key=TEST_MASTER_KEY_B64)
        for ev_id in ("evt-hold", "evt-expire"):
            audit.log_event(
                user_id="u1",
                ou_id="ou-engineering",
                key_prefix="tgw",
                source_ip="127.0.0.1",
                endpoint="/v1/chat/completions",
                action="ALLOWED",
                statutes=[],
                pii_summary=[],
                provider="test",
                model="m1",
                prompt_tokens=1,
                completion_tokens=1,
                cost_usd=0.0,
                latency_ms=1.0,
                event_id=ev_id,
            )
            vault.store_turn(
                store,
                event_id=ev_id,
                ou_id="ou-engineering",
                user_id="u1",
                masked_prompt="hi",
                masked_output="hello",
                forensic_meta={"prompt_sha256": hashlib.sha256(b"hi").hexdigest()},
                retention_days=90,
            )
        # Apply legal hold to evt-hold
        hold_res = audit.apply_legal_hold("evt-hold", hold_days=730)
        self.assertTrue(hold_res["vault_updated"])
        # Backdate evt-expire retention to past
        store._conn.execute(
            "UPDATE forensic_vault SET retention_until = '2020-01-01T00:00:00+00:00' WHERE event_id = 'evt-expire'"
        )
        store._conn.execute(
            "UPDATE forensic_vault SET retention_until = '2020-01-01T00:00:00+00:00' WHERE event_id = 'evt-hold'"
        )
        store._conn.commit()
        purged = store.purge_expired_forensic_vault("2027-01-02T00:00:00+00:00")
        self.assertEqual(purged, 1)
        self.assertIsNotNone(store.get_forensic_vault_entry("evt-hold"))
        self.assertIsNone(store.get_forensic_vault_entry("evt-expire"))
        store.close()

    def test_s3_worm_server_side_encryption_modes(self):
        captured = []

        class _FakeS3:
            def put_object(self, **kwargs):
                captured.append(kwargs)

        fake_boto3 = types.SimpleNamespace(client=lambda svc, region_name=None: _FakeS3())
        store = SqliteGatewayStore(db_path=":memory:")
        with patch.dict(sys.modules, {"boto3": fake_boto3}):
            with patch.dict(os.environ, {"AUDIT_S3_BUCKET": "tgw-worm-test", "AUDIT_S3_KMS_KEY_ID": ""}):
                audit = TrafficAuditLogger(store=store)
                audit.log_event("u1", "ou1", "k1", "127.0.0.1", "/v1/chat/completions", "ALLOWED", [], [], "p", "m", 1, 1, 0.0, 1.0)
            with patch.dict(os.environ, {"AUDIT_S3_BUCKET": "tgw-worm-test", "AUDIT_S3_KMS_KEY_ID": "arn:aws:kms:ap-southeast-7:123:key/abc"}):
                audit2 = TrafficAuditLogger(store=store)
                audit2.log_event("u1", "ou1", "k1", "127.0.0.1", "/v1/chat/completions", "ALLOWED", [], [], "p", "m", 1, 1, 0.0, 1.0)
        self.assertEqual(len(captured), 2)
        self.assertEqual(captured[0]["ServerSideEncryption"], "AES256")
        self.assertNotIn("SSEKMSKeyId", captured[0])
        self.assertEqual(captured[1]["ServerSideEncryption"], "aws:kms")
        self.assertEqual(captured[1]["SSEKMSKeyId"], "arn:aws:kms:ap-southeast-7:123:key/abc")
        store.close()


class TestForensicsExportAndTransportGuard(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "gw_http.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    @unittest.skipUnless(HAS_FASTAPI, "fastapi/httpx not installed in zero-dep mode")
    def test_forensics_export_auth_filtering_bundle_and_csv_safe(self):
        with patch.dict(os.environ, {"ADMIN_API_KEY": ADMIN_KEY, "REPORT_SIGNING_SECRET": "sig-secret-123"}):
            app = create_app(db_path=self.db_path, provider_invoker=_fake_invoker)
            client = TestClient(app)

            # Auth enforced
            r_unauth = client.get("/v1/admin/forensics/export")
            self.assertEqual(r_unauth.status_code, 401)

            # Seed one chat event + one formula-injection excerpt event
            r_chat = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {DEMO_USER_KEY}"},
                json={
                    "messages": [{"role": "user", "content": "=HYPERLINK(\"http://evil.example\",\"click\")"}],
                    "rag_chunks": [{"doc_id": "doc-export-1", "content": "ok"}],
                },
            )
            self.assertEqual(r_chat.status_code, 200)

            # Bundle export + SHA-256 verification
            r_bundle = client.get(
                "/v1/admin/forensics/export?format=bundle&action=ALLOWED",
                headers={"X-Admin-Key": ADMIN_KEY},
            )
            self.assertEqual(r_bundle.status_code, 200)
            bundle = r_bundle.json()
            self.assertTrue(bundle["chain_verification"]["valid"])
            self.assertEqual(bundle["breach_scope_summary"]["total_events"], 1)
            self.assertEqual(bundle["breach_scope_summary"]["cross_border_transfer_events"], 1)
            self.assertIn("doc-export-1", bundle["breach_scope_summary"]["retrieved_doc_ids"])
            self.assertTrue(bundle["hmac_sha256"])

            stored_sha = bundle.pop("bundle_sha256")
            bundle.pop("hmac_sha256")
            self.assertEqual(_canonical_sha256(bundle), stored_sha)

            # CSV formula neutralization
            r_csv = client.get(
                "/v1/admin/forensics/export?format=csv",
                headers={"X-Admin-Key": ADMIN_KEY},
            )
            self.assertEqual(r_csv.status_code, 200)
            self.assertIn("'=HYPERLINK(", r_csv.text)

    @unittest.skipUnless(HAS_FASTAPI, "fastapi/httpx not installed in zero-dep mode")
    def test_hmac_anti_replay_and_mtls_and_outbound_tls(self):
        secret = "sme-novpn-hmac-secret-xyz"
        with patch.dict(
            os.environ,
            {
                "ADMIN_API_KEY": ADMIN_KEY,
                "GATEWAY_REQUIRE_HMAC_SIGNATURE": "true",
                "GATEWAY_HMAC_SECRET": secret,
                "GATEWAY_HMAC_MAX_SKEW_SECONDS": "300",
                "GATEWAY_REQUIRE_MTLS_HEADER": "true",
                "GATEWAY_MTLS_ALLOWED_SUBJECTS": "CN=sme-app.local",
            },
        ):
            app = create_app(db_path=self.db_path, provider_invoker=_fake_invoker)
            client = TestClient(app)

            # /health exempt
            self.assertEqual(client.get("/health").status_code, 200)

            body = json.dumps({"messages": [{"role": "user", "content": "Hello No-VPN"}]}).encode("utf-8")
            now_ts = str(int(time.time()))
            sig = compute_request_hmac_signature(
                secret=secret, timestamp=now_ts, method="POST", path="/v1/chat/completions", body=body
            )
            base_headers = {
                "Authorization": f"Bearer {DEMO_USER_KEY}",
                "Content-Type": "application/json",
            }

            # Missing mTLS header -> 403
            r_no_mtls = client.post(
                "/v1/chat/completions",
                content=body,
                headers={**base_headers, "X-TrustFlow-Timestamp": now_ts, "X-TrustFlow-Signature": sig},
            )
            self.assertEqual(r_no_mtls.status_code, 403)

            mtls_headers = {
                "X-Client-Cert-Verified": "SUCCESS",
                "X-Client-Cert-Subject": "CN=sme-app.local",
            }

            # Valid signed + mTLS -> 200
            r_ok = client.post(
                "/v1/chat/completions",
                content=body,
                headers={
                    **base_headers,
                    **mtls_headers,
                    "X-TrustFlow-Timestamp": now_ts,
                    "X-TrustFlow-Signature": sig,
                },
            )
            self.assertEqual(r_ok.status_code, 200)

            # Replayed identical request -> 401
            r_replay = client.post(
                "/v1/chat/completions",
                content=body,
                headers={
                    **base_headers,
                    **mtls_headers,
                    "X-TrustFlow-Timestamp": now_ts,
                    "X-TrustFlow-Signature": sig,
                },
            )
            self.assertEqual(r_replay.status_code, 401)
            self.assertIn("Replayed", r_replay.json()["detail"])

            # Stale timestamp (>300s) -> 401
            old_ts = str(int(time.time()) - 600)
            old_sig = compute_request_hmac_signature(
                secret=secret, timestamp=old_ts, method="POST", path="/v1/chat/completions", body=body
            )
            r_stale = client.post(
                "/v1/chat/completions",
                content=body,
                headers={
                    **base_headers,
                    **mtls_headers,
                    "X-TrustFlow-Timestamp": old_ts,
                    "X-TrustFlow-Signature": old_sig,
                },
            )
            self.assertEqual(r_stale.status_code, 401)

            # Tampered body -> 401
            new_ts = str(int(time.time()) + 1)
            r_tamper = client.post(
                "/v1/chat/completions",
                content=b'{"messages":[{"role":"user","content":"TAMPERED"}]}',
                headers={
                    **base_headers,
                    **mtls_headers,
                    "X-TrustFlow-Timestamp": new_ts,
                    "X-TrustFlow-Signature": compute_request_hmac_signature(
                        secret=secret, timestamp=new_ts, method="POST", path="/v1/chat/completions", body=body
                    ),
                },
            )
            self.assertEqual(r_tamper.status_code, 401)

    def test_strict_outbound_tls_and_https_enforcement(self):
        # Strict outbound TLS context & HTTPS enforcement (zero-dep stdlib)
        ctx = create_strict_ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        with patch.dict(os.environ, {"GATEWAY_ENFORCE_HTTPS_OUTBOUND": "true"}):
            with self.assertRaises(ValueError):
                validate_http_url("http://api.external.example/v1/chat")
            self.assertEqual(
                validate_http_url("http://127.0.0.1:11434/v1/chat"),
                "http://127.0.0.1:11434/v1/chat",
            )

    def test_tgw_170_01_bounded_hmac_body_returns_413(self):
        import asyncio

        secret = "hmac-body-cap-secret"
        reached = []

        async def _dummy_app(scope, receive, send):
            reached.append(scope["path"])

        mw = TransportGuardMiddleware(
            _dummy_app,
            require_hmac=True,
            hmac_secret=secret,
            max_body_bytes=1024,
        )
        now_ts = str(int(time.time()))

        def _run_case(headers, chunks):
            sent = []
            idx = 0

            async def _recv():
                nonlocal idx
                data, more = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": data, "more_body": more}

            async def _send(msg):
                sent.append(msg)

            scope = {
                "type": "http",
                "method": "POST",
                "path": "/v1/chat/completions",
                "query_string": b"",
                "headers": headers,
            }
            asyncio.run(mw(scope, _recv, _send))
            return sent[0]["status"]

        # 1) Oversized Content-Length header rejected immediately with 413
        cl_status = _run_case(
            [
                (b"x-trustflow-timestamp", now_ts.encode("ascii")),
                (b"x-trustflow-signature", b"sha256=" + b"0" * 64),
                (b"content-length", b"2048"),
            ],
            [(b"x" * 16, False)],
        )
        self.assertEqual(cl_status, 413)

        # 2) Streaming chunked body without Content-Length exceeding cap rejected with 413
        stream_status = _run_case(
            [
                (b"x-trustflow-timestamp", now_ts.encode("ascii")),
                (b"x-trustflow-signature", b"sha256=" + b"0" * 64),
            ],
            [(b"a" * 600, True), (b"b" * 600, False)],
        )
        self.assertEqual(stream_status, 413)
        self.assertEqual(reached, [])

    @unittest.skipUnless(HAS_FASTAPI, "fastapi/httpx not installed in zero-dep mode")
    def test_tgw_170_02_hmac_signs_query_string(self):
        secret = "hmac-qs-secret"
        with patch.dict(
            os.environ,
            {
                "ADMIN_API_KEY": ADMIN_KEY,
                "GATEWAY_REQUIRE_HMAC_SIGNATURE": "true",
                "GATEWAY_HMAC_SECRET": secret,
                "GATEWAY_HMAC_MAX_SKEW_SECONDS": "300",
                "GATEWAY_REQUIRE_MTLS_HEADER": "false",
            },
        ):
            app = create_app(db_path=self.db_path, provider_invoker=_fake_invoker)
            client = TestClient(app)
            ts = str(int(time.time()))
            valid_qs = "ou_id=ou-a"
            sig = compute_request_hmac_signature(
                secret=secret,
                timestamp=ts,
                method="GET",
                path="/v1/admin/forensics/export",
                query_string=valid_qs,
                body=b"",
            )
            r_ok = client.get(
                f"/v1/admin/forensics/export?{valid_qs}",
                headers={
                    "X-Admin-Key": ADMIN_KEY,
                    "X-TrustFlow-Timestamp": ts,
                    "X-TrustFlow-Signature": sig,
                },
            )
            self.assertEqual(r_ok.status_code, 200)

            # Tampering query string with same signature must be rejected 401
            r_tampered = client.get(
                "/v1/admin/forensics/export?ou_id=ou-b&format=csv",
                headers={
                    "X-Admin-Key": ADMIN_KEY,
                    "X-TrustFlow-Timestamp": ts,
                    "X-TrustFlow-Signature": sig,
                },
            )
            self.assertEqual(r_tampered.status_code, 401)

    def test_tgw_170_03_csv_safe_unicode_whitespace_and_lf(self):
        for payload in ("=1+1", " +CMD()", "\t=1+1", "\r=1+1", "\n=1+1", "\u00a0=1+1", "\u00a0@SUM(A1)"):
            out = _csv_safe(payload)
            self.assertTrue(out.startswith("'"), f"Failed to neutralize {payload!r}: got {out!r}")
        self.assertEqual(_csv_safe("normal text"), "normal text")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed in zero-dep mode")
    def test_tgw_170_04_vault_aad_tenant_binding_and_kms_key_id_pin(self):
        from cryptography.exceptions import InvalidTag

        store = SqliteGatewayStore(db_path=":memory:")
        vault = ForensicVault(enabled=True, master_key=TEST_MASTER_KEY_B64)
        vault.store_turn(
            store,
            event_id="evt-aad-1",
            ou_id="ou-a",
            user_id="user-1",
            masked_prompt="clean prompt",
            masked_output="clean output",
            forensic_meta={"prompt_sha256": "abc"},
        )
        entry = store.get_forensic_vault_entry("evt-aad-1")
        self.assertIsNotNone(entry)
        self.assertEqual(vault.decrypt_payload(entry)["masked_prompt"], "clean prompt")

        # Swapping ou_id or user_id must break AES-GCM authentication
        with self.assertRaises(InvalidTag):
            vault.decrypt_payload({**entry, "ou_id": "ou-b"})
        with self.assertRaises(InvalidTag):
            vault.decrypt_payload({**entry, "user_id": "user-2"})
        store.close()

        # KMS decrypt must pin KeyId=self.kms_key_id
        decrypt_calls = []
        raw_dek = b"D" * 32

        class _FakeKms:
            def generate_data_key(self, **kwargs):
                return {"Plaintext": raw_dek, "CiphertextBlob": b"enc-dek"}

            def decrypt(self, **kwargs):
                decrypt_calls.append(kwargs)
                return {"Plaintext": raw_dek}

        kms_arn = "arn:aws:kms:ap-southeast-7:111122223333:key/test-pin"
        fake_boto3 = types.SimpleNamespace(client=lambda svc, region_name=None: _FakeKms())
        with patch.dict(sys.modules, {"boto3": fake_boto3}):
            kms_vault = ForensicVault(enabled=True, kms_key_id=kms_arn)
            sealed = kms_vault.encrypt_payload({"ok": True}, associated_data="e|o|u")
            dec = kms_vault.decrypt_payload({**sealed, "event_id": "e", "ou_id": "o", "user_id": "u"})
            self.assertEqual(dec, {"ok": True})
        self.assertEqual(len(decrypt_calls), 1)
        self.assertEqual(decrypt_calls[0].get("KeyId"), kms_arn)


if __name__ == "__main__":
    unittest.main()
