# Contributing to `thai-ai-gateway`

Thank you for helping harden enterprise AI security, Thailand regulatory compliance, and FinOps routing!

## Core Engineering Principles

1. **Zero-Dependency Default Core:** Core unit tests (`unittest`) and the deterministic offline eval harness (`evals/run_evals.py`) must remain runnable using **Python 3.11+ standard library only**. Optional integrations (FastAPI `TestClient`, PostgreSQL, Redis, ONNX/ML) must degrade/skip cleanly when not installed.
2. **No Ship Without A/B Grounding:** Guardrail, routing, optimizer, or transport changes must include measurable before/after comparisons (detection lift, latency delta, FP rate, or throughput) via `benchmarks/ab_decision_grounding.py` or a dedicated unit/eval test.
3. **Fail-Closed Statutory & MCP Controls:** Security regressions on Thailand PDPA, CCA B.E. 2560, Criminal Code Sec. 112, Frontier Threat Packs, or MCP RBAC/HITL gates are release blockers.

## Local Setup & Verification Checklist

Run these checks before opening a Pull Request:

```bash
# 1. Version parity (pyproject.toml == __version__)
python3 scripts/verify_release_version.py --check

# 2. Policy-as-Code rule packs (SemVer, SHA-256, ReDoS, test vectors)
python3 scripts/validate_rule_packs.py --check

# 3. Bytecode compile check
python3 -m compileall -q src tests evals scripts benchmarks

# 4. Zero-dependency unit & integration test suite
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 5. Offline red-team, resilience, quality & value-routing eval gate
PYTHONPATH=src python3 evals/run_evals.py --output-dir evals/reports

# 6. A/B grounding benchmark snapshot
PYTHONPATH=src python3 benchmarks/ab_decision_grounding.py --skip-subprocess --output-dir /tmp/ab_reports
```

If you have FastAPI/pytest dependencies installed in a virtualenv, also run the full test suite with `TestClient` tests enabled.

## Security & Rule-Pack Changes

- **Private vulnerabilities:** Do not open public issues; see [`SECURITY.md`](SECURITY.md).
- **Frontier Threat Rule Packs (`config/rule_packs/`):** Update SHA-256 digests in `manifest.json`, add both positive attack and benign non-regression test vectors, and confirm `scripts/validate_rule_packs.py --check` exits `0`.
- **Release Tags:** Do not manually edit release notes to hardcode test counts; CI reads totals directly from `evals/reports/eval_report.json`.

## Pull Request Checklist

- [ ] Scope is focused and leaves unrelated files untouched
- [ ] All 6 verification commands above pass locally
- [ ] New security/routing behavior includes deterministic unit tests and eval vectors
- [ ] Docs (`README.md`, `ROADMAP.md`, or `docs/AI_GOVERNANCE_FRAMEWORK_MAPPING.md`) updated if public APIs or metrics changed
- [ ] No real secrets, API keys, Thai National IDs, or customer data committed
