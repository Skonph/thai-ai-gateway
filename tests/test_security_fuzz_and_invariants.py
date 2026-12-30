"""
Property-Based Fuzzing & Executable Architectural Invariants
(Zero-dependency deterministic fuzzing + optional Hypothesis strategies in CI).

Enforces core "12 Laws of AI Coding" principles as code:
  - Law 7: Property-based fuzzing on security/boundary/streaming engines
  - Law 8: Executable invariants (SQLite/Postgres parity with GatewayStoreProtocol)
  - Law 9: Lean AGENTS.md enforcement (<= 120 lines)
"""

from __future__ import annotations

import inspect
import json
import random
import string
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
for p in (str(REPO_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from thai_ai_gateway.security.canonicalizer import (
    DEFAULT_MAX_INPUT_CHARS,
    extract_canonical_variants,
)
from thai_ai_gateway.security.entity_aliasing import (
    apply_entity_aliases,
    rehydrate_entity_aliases,
)
from thai_ai_gateway.security.privacy_egress import (
    caller_privacy_egress_summary,
    ou_bypasses_local_cache,
    resolve_effective_privacy_egress,
    sanitize_outbound_payload,
)
from thai_ai_gateway.security.stream_guard import SafetyLookaheadStreamer
from thai_ai_gateway.storage.postgres_store import PostgresGatewayStore
from thai_ai_gateway.storage.protocol import GatewayStoreProtocol
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

try:
    from hypothesis import given, settings, strategies as st

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


_THAI_CHARS = "กขคงจฉชซญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮะาิีึูเแโใไๆฯ"
_INVISIBLES = "\u200b\u200c\u200d\ufeff\u2060"


class TestSecurityFuzzStdlib(unittest.TestCase):
    """Deterministic zero-dependency fuzzing (always runs in local & CI suites)."""

    def test_entity_aliasing_thai_ascii_boundary_and_no_chaining_fuzz(self):
        rng = random.Random(20261230)
        for i in range(180):
            name_len = rng.randint(4, 12)
            entity = "".join(rng.choices(string.ascii_letters, k=name_len))
            left_pad = "".join(rng.choices(_THAI_CHARS + " ", k=rng.randint(0, 6)))
            right_pad = "".join(rng.choices(_THAI_CHARS + " ", k=rng.randint(0, 6)))
            token = f"[ENT_{i % 1000:03d}]"
            # Add a tempting chaining rule matching the token inner label
            aliases = [
                {"canonical_name": entity, "alias_token": token, "rehydrate_on_response": True, "enabled": True},
                {"canonical_name": token[1:-1], "alias_token": "[CHAIN_BAD]", "rehydrate_on_response": True, "enabled": True},
            ]
            # Random case variant of entity embedded between Thai chars with optional spaces
            variant = entity.lower() if (i % 3 == 0) else (entity.upper() if (i % 3 == 1) else entity)
            text = f"{left_pad}{variant}{right_pad}"
            res = apply_entity_aliases(text, aliases)
            self.assertEqual(res.applied_count, 1, f"Failed for {text!r} / {entity!r}")
            self.assertIn(token, res.transformed_text)
            self.assertNotIn("[CHAIN_BAD]", res.transformed_text)
            self.assertNotIn(entity.lower(), res.transformed_text.lower())

            restored = rehydrate_entity_aliases(res.transformed_text, res.rehydrate_map)
            self.assertEqual(restored, f"{left_pad}{entity}{right_pad}")

            # Partial ASCII word extension must NOT match
            extended = f"prefix{entity}suffix"
            ext_res = apply_entity_aliases(extended, aliases)
            self.assertEqual(ext_res.applied_count, 0)
            self.assertEqual(ext_res.transformed_text, extended)

    def test_stream_guard_random_split_offsets_never_leak_raw_token_fuzz(self):
        rng = random.Random(20261231)
        canonical = "SyntheticFuzzClient"
        token = "[CLIENT_01]"
        for _ in range(180):
            prefix = "A" * rng.randint(0, 60)
            suffix = "B" * rng.randint(0, 60)
            full_text = f"{prefix}{token}{suffix}"
            window_chars = rng.randint(32, 96)
            overlap_chars = rng.randint(16, max(16, window_chars - 16))
            chunk_size = rng.randint(1, 25)

            guard = SafetyLookaheadStreamer(
                pii_policy={},
                compliance_policy={},
                rehydrate_map={token: canonical},
                window_chars=window_chars,
                overlap_chars=overlap_chars,
            )
            emitted = []
            for idx in range(0, len(full_text), chunk_size):
                dec = guard.feed(full_text[idx : idx + chunk_size])
                self.assertFalse(dec.blocked)
                if dec.emit_text:
                    emitted.append(dec.emit_text)
            tail = guard.flush()
            self.assertFalse(tail.blocked)
            if tail.emit_text:
                emitted.append(tail.emit_text)

            caller_out = "".join(emitted)
            self.assertEqual(caller_out, f"{prefix}{canonical}{suffix}")
            self.assertNotIn(token, caller_out)
            # Audit buffer MUST remain aliased
            self.assertEqual(guard.accumulated_text, full_text)
            self.assertNotIn(canonical, guard.accumulated_text)

    def test_privacy_egress_normalization_and_caller_projection_fuzz(self):
        rng = random.Random(20261232)
        for i in range(120):
            ou = f"ou-sensitive-{i % 7}"
            mangled = (" " * rng.randint(0, 3)) + "".join(
                ch.upper() if rng.random() < 0.5 else ch.lower() for ch in ou
            ) + (" " * rng.randint(0, 3))
            raw_pol = {
                "disable_provider_prompt_caching": bool(i % 2),
                "force_stateless_egress": bool(i % 3 == 0),
                "strip_upstream_user_id": True,
                "disable_local_semantic_cache_ous": [mangled, "ou-other-secret"],
            }
            eff = resolve_effective_privacy_egress(raw_pol)
            self.assertTrue(ou_bypasses_local_cache(ou, raw_pol))
            self.assertTrue(ou_bypasses_local_cache(ou, eff))
            self.assertFalse(ou_bypasses_local_cache("ou-public", eff))

            summary = caller_privacy_egress_summary("ou-public", eff)
            self.assertNotIn("disable_local_semantic_cache_ous", summary)
            self.assertNotIn("ou-other-secret", json.dumps(summary))
            self.assertFalse(summary["local_semantic_cache_bypassed"])

            payload = sanitize_outbound_payload(
                {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "x", "cache_control": {"type": "ephemeral"}}]}],
                    "thread_id": "thr_1",
                    "previous_response_id": "prev_1",
                    "assistant_id": "asst_1",
                    "conversation_id": "conv_1",
                    "user": "user@corp.th",
                    "user_id": "user@corp.th",
                },
                provider_kind="openai",
                privacy_egress={
                    "disable_provider_prompt_caching": True,
                    "force_stateless_egress": True,
                    "strip_upstream_user_id": True,
                },
            )
            self.assertIs(payload.get("store"), False)
            for key in ("thread_id", "previous_response_id", "assistant_id", "conversation_id", "user", "user_id"):
                self.assertNotIn(key, payload)
            self.assertNotIn("cache_control", json.dumps(payload))

    def test_canonicalizer_arbitrary_unicode_bounded_and_safe(self):
        rng = random.Random(20261233)
        alphabet = string.ascii_letters + string.digits + _THAI_CHARS + _INVISIBLES + "%=+/:;[]{}()"
        for _ in range(100):
            size = rng.choice([0, 1, 20, 200, DEFAULT_MAX_INPUT_CHARS + 50])
            sample = "".join(rng.choices(alphabet, k=size))
            variants = extract_canonical_variants(sample, max_depth=2)
            self.assertIsInstance(variants, list)
            for val, _tag in variants:
                self.assertLessEqual(len(val), DEFAULT_MAX_INPUT_CHARS)


class TestArchitecturalInvariants(unittest.TestCase):
    """Law 8 & Law 9: Enforce architectural and documentation rules as executable tests."""

    def test_sqlite_and_postgres_match_gateway_store_protocol_signatures(self):
        proto_methods = [
            name
            for name, obj in inspect.getmembers(GatewayStoreProtocol)
            if not name.startswith("_") and callable(obj)
        ]
        self.assertGreater(len(proto_methods), 0)
        for impl_cls in (SqliteGatewayStore, PostgresGatewayStore):
            for method_name in proto_methods:
                self.assertTrue(
                    hasattr(impl_cls, method_name),
                    f"{impl_cls.__name__} missing protocol method {method_name}",
                )
                proto_params = list(inspect.signature(getattr(GatewayStoreProtocol, method_name)).parameters.keys())[1:]
                impl_params = list(inspect.signature(getattr(impl_cls, method_name)).parameters.keys())[1:]
                self.assertEqual(
                    impl_params,
                    proto_params,
                    f"Signature drift in {impl_cls.__name__}.{method_name}: {impl_params} != {proto_params}",
                )

    def test_agents_md_stays_lean(self):
        agents_path = REPO_ROOT / "AGENTS.md"
        self.assertTrue(agents_path.is_file(), "AGENTS.md must exist at repo root")
        line_count = len(agents_path.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(line_count, 120, f"AGENTS.md bloated ({line_count} lines > 120); move rules to tests!")


@unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis dev extra not installed")
class TestHypothesisPropertySuite(unittest.TestCase):
    """Hypothesis-powered shrinking tests (executed automatically in CI static-type-and-fuzz job)."""

    if HAS_HYPOTHESIS:

        @settings(max_examples=120, deadline=None)
        @given(
            entity=st.text(alphabet=string.ascii_letters, min_size=4, max_size=14),
            left=st.text(alphabet=_THAI_CHARS + " ", min_size=0, max_size=8),
            right=st.text(alphabet=_THAI_CHARS + " ", min_size=0, max_size=8),
        )
        def test_hyp_entity_aliasing_round_trip(self, entity: str, left: str, right: str):
            rules = [{"canonical_name": entity, "alias_token": "[HYP_01]", "rehydrate_on_response": True, "enabled": True}]
            res = apply_entity_aliases(f"{left}{entity}{right}", rules)
            self.assertIn("[HYP_01]", res.transformed_text)
            self.assertEqual(rehydrate_entity_aliases(res.transformed_text, res.rehydrate_map), f"{left}{entity}{right}")

        @settings(max_examples=100, deadline=None)
        @given(
            prefix_len=st.integers(min_value=0, max_value=50),
            suffix_len=st.integers(min_value=0, max_value=50),
            chunk_size=st.integers(min_value=1, max_value=20),
            window_chars=st.integers(min_value=32, max_value=80),
        )
        def test_hyp_stream_guard_split_safety(self, prefix_len: int, suffix_len: int, chunk_size: int, window_chars: int):
            full = ("A" * prefix_len) + "[CLIENT_01]" + ("B" * suffix_len)
            guard = SafetyLookaheadStreamer(
                pii_policy={},
                compliance_policy={},
                rehydrate_map={"[CLIENT_01]": "HypClient"},
                window_chars=window_chars,
                overlap_chars=16,
            )
            out = []
            for i in range(0, len(full), chunk_size):
                dec = guard.feed(full[i : i + chunk_size])
                if dec.emit_text:
                    out.append(dec.emit_text)
            tail = guard.flush()
            if tail.emit_text:
                out.append(tail.emit_text)
            joined = "".join(out)
            self.assertEqual(joined, ("A" * prefix_len) + "HypClient" + ("B" * suffix_len))
            self.assertNotIn("[CLIENT_01]", joined)
            self.assertNotIn("HypClient", guard.accumulated_text)


if __name__ == "__main__":
    unittest.main()
