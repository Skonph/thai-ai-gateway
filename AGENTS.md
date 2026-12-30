# AGENTS.md — `thai-ai-gateway`

Lean guide for human and AI contributors (kept <= 90 lines; rules live in tests/CI).

## Architecture Map
- `src/thai_ai_gateway/api/` — OpenAI/Anthropic proxy (`gateway_routes.py`) & Admin API (`admin_routes.py`).
- `src/thai_ai_gateway/pipeline.py` — Unified preflight, aliasing, privacy egress, quality gate, sync/async/SSE orchestration.
- `src/thai_ai_gateway/security/` — `pii_engine.py`, `injection_guard.py`, `thai_compliance.py`, `canonicalizer.py`, `entity_aliasing.py`, `privacy_egress.py`, `stream_guard.py`, `mcp_guard.py`, `threat_pack_engine.py`.
- `src/thai_ai_gateway/storage/` — Deep interface `protocol.py` (`GatewayStoreProtocol`) implemented by `sqlite_store.py` & `postgres_store.py` (+ `redis_state.py`).
- `src/thai_ai_gateway/routing/` — Provider adapters (`providers.py`), HTTP transport, ensembling, resilience.
- `src/thai_ai_gateway/compliance/` — Signed evidence dossiers (`reporting.py`) & closed-loop remediation (`remediation.py`).
- `config/rule_packs/` — Git-tracked versioned threat packs (`policy-v1.0.0`, SHA-256 verified).
- `evals/` — Deterministic offline red-team & quality CI gate (`104` cases).

## Hard Invariants (Enforced by CI & Tests)
1. **Zero tenant/client names or secrets in Git:** Keep client aliases strictly in runtime storage (`entity_aliases`); never modify `config/rule_packs/` with tenant data.
2. **Deep-interface parity:** Any method change on `GatewayStoreProtocol` must match both `SqliteGatewayStore` and `PostgresGatewayStore` (`test_security_fuzz_and_invariants.py`).
3. **Clean git tree & bounded retries:** Always start agent edits on a clean branch/worktree. Never add unbounded retry loops.
4. **Dual-check security changes:** Security/aliasing/streaming edits must include regression or fuzz tests covering Thai+ASCII boundaries and split chunks.
5. **No unapproved runtime deps:** Core gateway stays zero-dependency Python stdlib + listed `pyproject.toml` deps; dev/test tools go under `[project.optional-dependencies].dev`.
6. **Caller-safe metadata:** Never leak cross-OU lists or plaintext `canonical_name` in non-admin responses or CCA Sec. 26 audit logs.

## 2-Stage PR Workflow
See [CONTRIBUTING_AI.md](CONTRIBUTING_AI.md) — **PR 1:** Contract/Protocol + Pydantic schema + failing tests (human-reviewed). **PR 2:** Implementation behind that interface (gate-reviewed).

## Local Verification Commands
```bash
# 1. Unit, HTTP & fuzz/invariant tests
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. Offline red-team & quality eval gate (104/104 PASS)
PYTHONPATH=src python3 evals/run_evals.py --output-dir evals/reports

# 3. Rule-pack integrity & release version parity
python3 scripts/validate_rule_packs.py --check
python3 scripts/verify_release_version.py --check

# 4. Static type check (optional dev extra)
mypy src/thai_ai_gateway/security/entity_aliasing.py \
     src/thai_ai_gateway/security/privacy_egress.py \
     src/thai_ai_gateway/security/stream_guard.py \
     src/thai_ai_gateway/storage/protocol.py
```
