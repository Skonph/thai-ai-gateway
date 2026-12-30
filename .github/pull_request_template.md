## PR Type (2-Stage Contract-First Workflow)
- [ ] **Stage 1 — Contract / Spec** (`Protocol`, Pydantic schema, failing tests — human-reviewed)
- [ ] **Stage 2 — Implementation** (behind approved interface on a clean branch — gate-reviewed)
- [ ] **Bugfix / Security Patch** (surgical fix + regression test)

## Summary
- 

## Verification Checklist
- [ ] Started from a clean branch/worktree (no unrelated diffs)
- [ ] Zero secrets, `.env`, or real client names in `git diff`; `config/rule_packs/` untouched unless releasing `policy-v*`
- [ ] `PYTHONPATH=src python3 -m unittest discover -s tests` passes
- [ ] `PYTHONPATH=src python3 evals/run_evals.py --output-dir evals/reports` passes (`100%` security block, `0%` FP)
- [ ] `python3 scripts/validate_rule_packs.py --check` & `python3 scripts/verify_release_version.py --check` pass
- [ ] New security/boundary/streaming rules include fuzz or regression tests in `tests/test_security_fuzz_and_invariants.py`
- [ ] `mypy` clean on modified typed contracts (run in CI `static-type-and-fuzz` job)
