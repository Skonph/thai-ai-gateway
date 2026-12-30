# AI-Assisted Engineering & 2-Stage PR Guide (`CONTRIBUTING_AI.md`)

This repository uses a **contract-first, gate-verified** workflow so humans and AI coding agents can ship rapidly without drowning senior engineers in line-by-line PR reviews.

---

## 2-Stage Contract-First PR Workflow

For any non-trivial feature or multi-file change:

### Stage 1 PR — Contract & Spec *(Human-Reviewed, Small)*
1. Define or update the **deep interface** (`Protocol` in `storage/protocol.py`, Pydantic models with `ConfigDict(extra="forbid")`, API route signatures).
2. Add **failing contract / property / fuzz tests** capturing the exact security and business invariants.
3. Keep implementation minimal or stubbed. Senior reviewers focus deeply on *this* small PR—if the contract is clean, Stage 2 is safe to automate.

### Stage 2 PR — Implementation *(Gate-Reviewed)*
1. Start from a **clean git tree / branch** (never stack unrelated agent prompts on dirty state).
2. Implement strictly behind the Stage 1 interface; keep agent retry loops bounded.
3. If an AI-generated branch turns tangled or drifts across unrelated modules, **discard the branch and tighten the spec/prompt** instead of hand-patching slop line-by-line.
4. Reviewers check architectural boundaries, `git diff --stat`, and green CI gates (`unittest`, `evals`, `mypy`, `hypothesis`/fuzz, SAST/SCA).

---

## Rules Live in Code, Not Long Prose
- Keep [`AGENTS.md`](AGENTS.md) short (`<= 120` lines, enforced automatically by `tests/test_security_fuzz_and_invariants.py`).
- Whenever a review or red-team audit (`SAR-*`) catches a recurring defect class, convert it into an **executable invariant or fuzz test** in `tests/test_security_fuzz_and_invariants.py` rather than adding another paragraph of prose instructions.

---

## Security & Dev-Tooling Baseline
- **Property-based fuzzing (`hypothesis` + stdlib fallback):** Targets Thai+ASCII aliasing boundaries, streaming lookahead split offsets, `privacy_egress` normalization, and canonicalizer DoS caps.
- **Static typing (`mypy`):** Enforced on core security contracts and `GatewayStoreProtocol` in CI (`static-type-and-fuzz` job).
- **Zero-trust boundaries:** Never commit `.env`, secrets, real client names, or tenant edits to `config/rule_packs/`.
