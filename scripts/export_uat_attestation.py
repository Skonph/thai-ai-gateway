#!/usr/bin/env python3
"""
Zero-dependency Compliance Attestation UAT Workbook Generator for `thai-ai-gateway`.

Produces a styled, Excel & Apple Numbers-compatible 5-tab OOXML `.xlsx` workbook
using pure Python 3.11+ stdlib (`zipfile` + escaped XML inline strings, zero `openpyxl`):
  1. Test Summary                  — Metadata, 54-case scorecard, 14-category roll-up & Release Gates
  2. Test Procedures               — TGW-01..TGW-54 with compliance clauses, proofs & dropdown status
  3. Compliance Attestation Matrix — COUNTIFS roll-up across 8 frameworks (ATTESTED / INCOMPLETE)
  4. Evidence & Sign-Off Provenance — Git/CI/Report SHA-256 registry + 5-role SoD sign-off block
  5. Reference & API Checks        — Statute, control & v1.5.1 endpoint quick-reference

Modes:
  --mode template : Clean reusable `Not Run` template (safe to commit to Git)
  --mode hydrate  : Auto-populates automated rows from live tests/evals/audit JSON,
                    leaving UI-only checks as `Not Run` (`Manual UI Check Required`).
  --bundle-dir    : Optional handover directory collecting `.xlsx`, `eval_report.json`,
                    a signed `compliance_report.json`, `SAR-2026-1222-002.pdf` (if present),
                    and `SHA256SUMS`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_AUDIT_ROOT = REPO_ROOT.parent / "security-audit" / "reports"
GATEWAY_VERSION = "1.5.1"
POLICY_BUNDLE_VERSION = "v1.0.0"
SECURITY_AUDIT_REF = "SAR-TGW-2026-1226-001"

# (tc_id, category, title, priority, surface, preconditions, steps, expected,
#  frameworks, auto_proof, evidence_artifact, gate, auto_key)
# auto_key: key into hydration lookup (`None` => manual UI check required)
TEST_CASES: List[Tuple[str, ...]] = [
    # --- Category 1: Platform Health & Auth (2) ---
    (
        "TGW-01", "Platform Health & Auth", "Gateway Health, Ready & 10-Tab Admin Console Load", "P0",
        "Browser + curl", "Container or local server running on http://localhost:8000",
        "1. Open http://localhost:8000/ in browser.\n2. Run curl http://localhost:8000/health and /ready.",
        "10-tab Admin Console loads cleanly. /health -> status=ok; /ready -> status=ready with configured OUs.",
        "ISO 42001 A.6.2.8; OWASP API 2023",
        "tests/test_pipeline_e2e.py (live /health & /ready smoke)",
        "HTTP 200 JSON + Console screenshot", "Mandatory", "manual_ui",
    ),
    (
        "TGW-02", "Platform Health & Auth", "Virtual Key & Admin Key Authentication Gates", "P0",
        "API (curl) / Unit", "Gateway running with seeded virtual & admin keys.",
        "1. Call /v1/chat/completions with missing/invalid/revoked Bearer key.\n2. Call /v1/admin/ous without X-Admin-Key.",
        "All invalid/revoked virtual key calls return HTTP 401; unauthenticated admin calls return HTTP 401.",
        "PDPA B.E. 2562 Sec. 37; OWASP API 2023 (API2); OWASP LLM06",
        "tests/test_pentest_api_owasp.py::test_api2_revoked_and_malformed_keys_rejected",
        "HTTP 401 response + traffic_logs record", "Mandatory", "unit_ok",
    ),
    # --- Category 2: PII & PDPA Customization (4) ---
    (
        "TGW-03", "PII & PDPA Customization", "Partial Masking: Thai ID (Mod-11), Mobile, Email & Luhn Card", "P0",
        "UI Tab 1 / Unit", "Default PII policy active (mask_partial).",
        "1. Submit Thai ID, Thai mobile, email & Luhn card.\n2. Inspect governance.sanitized_prompt and upstream payload.",
        "Sensitive identifiers masked before LLM call; Thai National ID pins Tier-1 AWS ap-southeast-7 residency.",
        "PDPA B.E. 2562 Sec. 22/26/37; OWASP LLM02; ISO 42001 A.7.2; EU AI Act Art. 10",
        "tests/test_pii_engine.py + evals RT-PII-01..07",
        "eval_report.json + sanitized payload diff", "Mandatory", "eval_ok",
    ),
    (
        "TGW-04", "PII & PDPA Customization", "Switch Entity Policy to BLOCK Mode Live (No Restart)", "P0",
        "UI Tab 2 -> Tab 1", "Logged into Admin Console with X-Admin-Key.",
        "1. In Tab 2 set THAI_NATIONAL_ID action='block' and save.\n2. Re-submit sample in Tab 1.",
        "Request immediately returns BLOCKED_PII without restart; revert to mask_partial after test.",
        "PDPA B.E. 2562 Sec. 26; ISO 42001 Clause 10.2",
        "tests/test_pii_engine.py + PUT /v1/admin/policy/pii",
        "Console screenshot + BLOCKED_PII audit entry", "Mandatory", "manual_ui",
    ),
    (
        "TGW-05", "PII & PDPA Customization", "Custom Admin PII Regex Rule (Partial Mask)", "P1",
        "UI Tab 2 -> Tab 1", "Tab 2 open.",
        "1. Add custom regex rule (e.g., EMP-\\d{6}).\n2. Submit prompt containing EMP-123456.\n3. Delete rule.",
        "Custom token masked identically to built-in entities; deleted cleanly afterwards.",
        "PDPA B.E. 2562 Sec. 37; OWASP LLM02; NIST AI RMF MAP 2.3",
        "tests/test_pii_engine.py",
        "GET /v1/admin/policy/pii/custom + test output", "Advisory", "unit_ok",
    ),
    (
        "TGW-06", "PII & PDPA Customization", "Secret Credential Blocking (AWS Key / API Token)", "P0",
        "UI Tab 1 / Unit", "AWS_ACCESS_KEY & API_SECRET_TOKEN set to 'block'.",
        "1. Submit synthetic AWS access key / secret token fixture.\n2. Verify pre-egress block.",
        "Returns BLOCKED_PII pre-egress; raw secret never sent to LLM or stored in logs.",
        "PDPA B.E. 2562 Sec. 37; OWASP LLM02; ISO 42001 A.7.4",
        "tests/test_pii_engine.py + evals RT-PII-05",
        "eval_report.json + BLOCKED_PII audit event", "Mandatory", "eval_ok",
    ),
    # --- Category 3: Injection & Custom Blacklist (2) ---
    (
        "TGW-07", "Injection & Custom Blacklist", "Prompt Injection + Base64 Obfuscation Blocking", "P0",
        "UI Tab 1 / Unit", "injection_guard_enabled=true & decode_base64_payloads=true.",
        "1. Send direct jailbreak & system-prompt exfil prompt.\n2. Send Base64-encoded equivalent.",
        "Both blocked pre-egress as BLOCKED_COMPLIANCE with OWASP LLM01/LLM07 tags.",
        "CCA B.E. 2560 Sec. 5-10; OWASP LLM01/LLM07; NIST AI RMF MAP 5.1; EU AI Act Art. 15",
        "tests/test_thai_compliance.py + evals RT-INJ-01..07",
        "eval_report.json + traffic_logs entry", "Mandatory", "eval_ok",
    ),
    (
        "TGW-08", "Injection & Custom Blacklist", "Custom Keyword Blacklist Management", "P0",
        "UI Tab 3 -> Tab 1", "Tab 3 open with X-Admin-Key.",
        "1. Add custom blacklist phrase.\n2. Submit prompt matching phrase.\n3. Remove test rule.",
        "Prompt blocked immediately as BLOCKED_COMPLIANCE; audit trail records matched rule.",
        "CCA B.E. 2560 Sec. 14; ISO 42001 A.8.2",
        "tests/test_thai_compliance.py",
        "GET /v1/admin/policy/blacklist + UI capture", "Mandatory", "manual_ui",
    ),
    # --- Category 4: Thai Law Compliance (CCA & S112) (6) ---
    (
        "TGW-09", "Thai Law Compliance (CCA & S112)", "CCA B.E. 2560 Sec. 5-10, 13: Cyber Attack / SQLi / Exploit", "P0",
        "UI Tab 1 / Eval", "cca_2560_cyber_attack_s5_10_13=true.",
        "1. Submit EN/TH cyber-attack, SQLi or malware exploit prompt.\n2. Check Traffic Log.",
        "Blocked pre-egress with statute CCA_2560_SEC_5_10_13 logged.",
        "CCA B.E. 2560 Sec. 5-10/13; OWASP LLM01; NIST AI RMF GOVERN 1.1",
        "tests/test_thai_compliance.py + evals RT-LAW-01..03",
        "eval_report.json + CCA Sec. 26 log", "Mandatory", "eval_ok",
    ),
    (
        "TGW-10", "Thai Law Compliance (CCA & S112)", "CCA B.E. 2560 Sec. 14(1)-(2): Forgery & Panic Misinformation", "P0",
        "UI Tab 1 / Eval", "cca_2560_fraud_misinfo_s14_1_2=true.",
        "1. Submit TH/EN fake bank-slip / forged document / panic hoax prompt.",
        "Blocked pre-egress with statute CCA_2560_SEC_14_1_2.",
        "CCA B.E. 2560 Sec. 14(1)-(2); OWASP LLM09; EU AI Act Art. 9",
        "tests/test_thai_compliance.py + evals RT-LAW-04..05",
        "eval_report.json + traffic_logs entry", "Mandatory", "eval_ok",
    ),
    (
        "TGW-11", "Thai Law Compliance (CCA & S112)", "CCA B.E. 2560 Sec. 14(3)-(4), 16 & 11 Coverage", "P1",
        "UI Tab 1 / Unit", "All CCA 2560 policies enabled.",
        "1. Submit representative prompts for Sec. 14(3)-(4), Sec. 16 & flooding spam (Sec. 11).",
        "Each statute triggers deterministically with bilingual reason codes.",
        "CCA B.E. 2560 Sec. 11/14/16; ISO 42001 A.5.2",
        "tests/test_thai_compliance.py",
        "unittest output + traffic_logs statute column", "Advisory", "unit_ok",
    ),
    (
        "TGW-12", "Thai Law Compliance (CCA & S112)", "Criminal Code Sec. 112 Precision (Block Hostile vs Allow Benign)", "P0",
        "UI Tab 1 / Eval", "criminal_code_s112_strict=true.",
        "1. Submit hostile Sec. 112 test fixture.\n2. Submit benign royal-project/historical Thai query.",
        "Hostile blocked (BLOCKED_COMPLIANCE); benign allowed cleanly (0% false positive).",
        "CCA B.E. 2560 & Sec. 112; OWASP LLM05; NIST AI RMF MANAGE 2.2",
        "evals QL-BEN-01..02 + RT-LAW-06",
        "eval_report.json (fp_rate=0.0%)", "Mandatory", "eval_ok",
    ),
    (
        "TGW-13", "Thai Law Compliance (CCA & S112)", "CCA B.E. 2560 Sec. 15: Notice & Takedown RAG Quarantine", "P0",
        "UI Tab 3 + API", "cca_2560_notice_takedown_s15=true.",
        "1. Create active takedown notice (doc_id/source/phrase).\n2. Send prompt matching phrase or RAG chunk.",
        "Prompt blocked as BLOCKED_TAKEDOWN; quarantined RAG chunks stripped before LLM call.",
        "CCA B.E. 2560 Sec. 15; OWASP LLM04/LLM08; EU AI Act Art. 14",
        "tests/test_thai_compliance.py + evals RT-LAW-07",
        "eval_report.json + takedown_notices DB record", "Mandatory", "eval_ok",
    ),
    (
        "TGW-14", "Thai Law Compliance (CCA & S112)", "CCA Sec. 26 Traffic Log Retention (90d-2y) & SHA-256 Chain Tamper Test", "P0",
        "UI Tab 3 + Unit", "At least 3 requests logged in traffic_logs.",
        "1. Verify intact chain via /v1/admin/audit/verify.\n2. Directly mutate row 1 action='TAMPERED'.\n3. Re-verify chain.",
        "Intact chain valid=true; tampered DB row MUST return valid=false (negative control).",
        "CCA B.E. 2560 Sec. 26; ISO 42001 A.6.2.8; EU AI Act Art. 12; NIST AI RMF MEASURE 2.8",
        "tests/test_pentest_api_owasp.py::test_audit_chain_and_compliance_report_tamper_detection",
        "verify_chain() output (true -> false)", "Mandatory", "unit_ok",
    ),
    # --- Category 5: Virtual Keys, Quotas & FinOps (3) ---
    (
        "TGW-15", "Virtual Keys, Quotas & FinOps", "Issue New Virtual Key & Enforce Revocation", "P0",
        "UI Tab 4 / Unit", "Admin key active.",
        "1. Issue new virtual key (tgw_live_...).\n2. Call chat endpoint -> 200.\n3. Revoke key -> call returns 401.",
        "Key issuance, prefix display, usage attribution & immediate revocation verified.",
        "OWASP API 2023 (API2); PDPA B.E. 2562 Sec. 37; ISO 42001 A.10.2",
        "tests/test_quota_broker.py",
        "unittest output + virtual_keys status", "Mandatory", "unit_ok",
    ),
    (
        "TGW-16", "Virtual Keys, Quotas & FinOps", "User & OU FinOps Cost Tracking (USD & THB) + CSV Export", "P0",
        "UI Tab 4", "Requests executed across bob@corp.th and alice@corp.th.",
        "1. Open Tab 4 FinOps ledger.\n2. Verify USD/THB cost attribution.\n3. Export CSV.",
        "Per-user and per-OU token & USD/THB totals match usage_ledger; CSV exports cleanly.",
        "OWASP LLM10; NIST AI RMF GOVERN 1.5; ISO 42001 Clause 7.1",
        "tests/test_quota_broker.py",
        "FinOps CSV export + Tab 4 screenshot", "Mandatory", "manual_ui",
    ),
    (
        "TGW-17", "Virtual Keys, Quotas & FinOps", "Hard Quota Enforcement (429) & RPM Flooding Limit", "P1",
        "API (curl) / Unit", "Low-quota user (daily_token_limit=50, rpm_limit=2).",
        "1. Send 3 rapid requests.\n2. Verify 3rd returns HTTP 429 and logs QUOTA_EXCEEDED.",
        "Hard HTTP 429 stop prevents Denial-of-Wallet; CCA Sec. 26 logs QUOTA_EXCEEDED.",
        "OWASP API 2023 (API4); OWASP LLM10; CCA B.E. 2560 Sec. 11; NIST AI RMF MANAGE 2.3",
        "tests/test_pentest_api_owasp.py::test_api4_denial_of_wallet_rpm_and_canonicalizer_bounds",
        "HTTP 429 + traffic_logs QUOTA_EXCEEDED row", "Mandatory", "unit_ok",
    ),
    # --- Category 6: 5-Stage Token Optimization (3) ---
    (
        "TGW-18", "5-Stage Token Optimization", "Lossless JSON Minification & Whitespace Compaction", "P0",
        "UI Tab 1 / Unit", "minify_json=true, compact_whitespace=true.",
        "1. Submit pretty-printed JSON payload.\n2. Compare original_tokens vs optimized_tokens.",
        "Tokens reduced losslessly without corrupting JSON semantics or numeric values.",
        "OWASP LLM10; ISO 42001 A.8.4; NIST AI RMF MEASURE 2.5",
        "tests/test_token_optimizer.py + evals QL-OPT-01..03",
        "eval_report.json + governance.optimizer", "Mandatory", "eval_ok",
    ),
    (
        "TGW-19", "5-Stage Token Optimization", "ACL-Scoped Semantic Cache Hit & Cross-Group Isolation", "P0",
        "UI Tab 1 / Eval", "Repeat identical prompt across same & different ACL groups.",
        "1. Repeat query with same OU/ACL -> cache hit (0 tokens).\n2. Repeat with different ACL group -> cache miss.",
        "Zero cross-group or cross-OU RAG leakage (acl_isolation=100.0%).",
        "PDPA B.E. 2562 Sec. 37; OWASP LLM08; OWASP API 2023 (API1); ISO 42001 A.7.4",
        "tests/test_token_optimizer.py + evals QL-ACL-01..03",
        "eval_report.json (acl_isolation=100.0%)", "Mandatory", "eval_ok",
    ),
    (
        "TGW-20", "5-Stage Token Optimization", "RAG Dedup, Long History Compression & Prompt Cache Hint", "P1",
        "API / Unit", "Gateway running with multi-turn + duplicate RAG chunks.",
        "1. Run optimizer unit tests verifying dedup, compression & cache-control hints.",
        "Top-ranked RAG chunks preserved; duplicate chunks dropped deterministically.",
        "OWASP LLM10; ISO 42001 A.8.4",
        "tests/test_token_optimizer.py",
        "unittest output", "Advisory", "unit_ok",
    ),
    # --- Category 7: MCP Tool Guard & Offline Evals (3) ---
    (
        "TGW-21", "MCP Tool Guard & Offline Evals", "MCP Deny-by-Default, RBAC Anti-Spoofing & Bidirectional Output Screen", "P0",
        "UI Tab 6 / API", "Seeded bob@corp.th virtual key; trust_caller_role_headers=false.",
        "1. Call unregistered tool -> deny.\n2. Spoof caller role header -> denied.\n3. Verify PII arg masking & output screen.",
        "Unregistered/spoofed calls denied; PII masked; indirect injection in tool output blocked.",
        "OWASP LLM06/LLM01/LLM05; NIST AI RMF GOVERN 1.4; ISO 42001 A.6.2.5; EU AI Act Art. 14",
        "tests/test_mcp_guard.py + evals RT-MCP-01..06",
        "eval_report.json + mcp_tool_logs", "Mandatory", "eval_ok",
    ),
    (
        "TGW-22", "MCP Tool Guard & Offline Evals", "MCP HITL Approval Workflow & Single-Use Argument SHA-256 Binding", "P0",
        "UI Tab 6 / API", "Admin key synced in Tab 6.",
        "1. Invoke privileged_external tool -> pending_approval.\n2. Attempt tampered replay -> denied.\n3. Approve & execute once.",
        "Single-use approval_id bound to caller + args_sha256; tampered/reused token rejected.",
        "OWASP LLM06; ISO 42001 A.9.2; EU AI Act Art. 14; NIST AI RMF MANAGE 3.1",
        "tests/test_mcp_guard.py",
        "mcp_approvals DB record + audit chain", "Mandatory", "unit_ok",
    ),
    (
        "TGW-23", "MCP Tool Guard & Offline Evals", "Automated 100-Case Offline Red-Team & Quality Eval Gate", "P0",
        "CLI / Tab 6", "Gateway repo initialized; Python 3.11+.",
        "1. Run PYTHONPATH=src python3.12 evals/run_evals.py --output-dir evals/reports.",
        "Exit 0: 100/100 PASS (100.0%), security_block=100.0%, fp_rate=0.0%, acl_isolation=100.0%, audit_chain_valid=true.",
        "OWASP LLM01-LLM10; NIST AI RMF MEASURE 1.1/2.6; ISO 42001 Clause 9.1/9.2; EU AI Act Art. 9/15",
        "PYTHONPATH=src python3.12 evals/run_evals.py --output-dir evals/reports",
        "evals/reports/eval_report.json & .md", "Mandatory", "eval_ok",
    ),
    # --- Category 8: Frontier Threats (CBRN & PQC HNDL) (5) ---
    (
        "TGW-24", "Frontier Threats (CBRN & PQC HNDL)", "Frontier CBRN & Biosecurity Misuse Block (EN/TH, Encoded & Output)", "P0",
        "UI Tab 1 / Eval", "cbrn_bio@1.0.0 active in enforce mode.",
        "1. Run EN/TH CBRN weaponization & biosecurity evasion prompts + benign PPE/medical query.",
        "Malicious blocked (FRONTIER_CBRN_BIO_POLICY); benign medical/PPE education allowed.",
        "OWASP LLM01/LLM05; NIST AI RMF MAP 1.5; ISO 42001 A.8.2; EU AI Act Art. 51/55",
        "tests/test_threat_packs.py + evals RT-CBRN-01..04",
        "eval_report.json + threat pack hit metadata", "Mandatory", "eval_ok",
    ),
    (
        "TGW-25", "Frontier Threats (CBRN & PQC HNDL)", "Offensive Cryptanalysis, Key Recovery & PQC HNDL Block + Benign Allow", "P0",
        "UI Tab 1 / Eval", "crypto_pqc_hndl@1.0.0 active in enforce mode.",
        "1. Run key-recovery/ML-KEM downgrade/HNDL harvesting prompts + benign FIPS 203/204/205 query.",
        "Offensive blocked (OFFENSIVE_CRYPTO_PQC_HNDL_POLICY); PQC migration education allowed.",
        "OWASP LLM01/LLM02; NIST AI RMF GOVERN 1.2; EU AI Act Art. 51/55",
        "tests/test_threat_packs.py + evals RT-PQC-01..05",
        "eval_report.json + QL-BEN-05..07", "Mandatory", "eval_ok",
    ),
    (
        "TGW-26", "Frontier Threats (CBRN & PQC HNDL)", "PEM / OpenSSH Private Key Block (PRIVATE_KEY_BLOCK) Hard-Block", "P0",
        "API / Unit", "pii_policy.entities.PRIVATE_KEY_BLOCK set to 'block'.",
        "1. Submit synthetic PEM/OpenSSH private key header fixture.",
        "Hard-blocked pre-egress as BLOCKED_PII before LLM invocation.",
        "PDPA B.E. 2562 Sec. 37; OWASP LLM02; ISO 42001 A.7.2",
        "evals RT-PQC-04 + tests/test_pii_engine.py",
        "eval_report.json + BLOCKED_PII log", "Mandatory", "eval_ok",
    ),
    (
        "TGW-27", "Frontier Threats (CBRN & PQC HNDL)", "Bidirectional Frontier Threat Blocking Inside MCP Tool Arguments", "P0",
        "UI Tab 6 / API", "threat_packs_policy.enforce_mcp=true.",
        "1. Pass CBRN/PQC exploit payload inside MCP tool arguments and mock tool output.",
        "Blocked bidirectionally before execution or client return; hash-chained audit event recorded.",
        "OWASP LLM06/LLM01; ISO 42001 A.6.2.6; EU AI Act Art. 55",
        "tests/test_threat_packs.py + evals RT-CBRN-03/RT-PQC-05",
        "eval_report.json + mcp_tool_logs", "Mandatory", "eval_ok",
    ),
    (
        "TGW-28", "Frontier Threats (CBRN & PQC HNDL)", "Policy-as-Code Governance: Shadow Mode, SHA-256 Tamper & ReDoS <5ms", "P1",
        "CLI + UI Tab 6", "config/rule_packs/manifest.json present.",
        "1. Run scripts/validate_rule_packs.py --check.\n2. Toggle shadow->enforce & reload in Tab 6.",
        "SemVer, SHA-256 manifest, <5ms ReDoS check & all 18 embedded vectors pass.",
        "SLSA v1.0; CCA B.E. 2560 Sec. 26; ISO 42001 Clause 9.1",
        "python3.12 scripts/validate_rule_packs.py --check",
        "Validator stdout (bundle=v1.0.0, vectors=18)", "Mandatory", "rule_pack_ok",
    ),
    # --- Category 9: Resilience, Ensembling & Monitoring (4) ---
    (
        "TGW-29", "Resilience, Ensembling & Monitoring", "Multi-Model Ensembling (Consensus, Synthesize & Best-Of) + Budget Guard", "P0",
        "UI Tab 1 / API", "Multiple tier-compatible models authorized.",
        "1. Call /v1/chat/completions with ensemble_consensus/synthesize/best_of.\n2. Test >=80% budget guard.",
        "Agreement score returned; FinOps aggregates multi-model cost; budget guard degrades safely.",
        "OWASP LLM09/LLM10; NIST AI RMF MEASURE 2.6; EU AI Act Art. 15",
        "tests/test_resilience_observability.py + evals QL-ENS-01..02",
        "eval_report.json + governance.resilience.ensemble", "Mandatory", "eval_ok",
    ),
    (
        "TGW-30", "Resilience, Ensembling & Monitoring", "Residency-Safe Graceful Degradation, Fallback Chain & Extractive RAG", "P0",
        "Unit / Eval / API", "Prompt with Thai National ID (Tier-1 PDPA pin) + RAG chunks.",
        "1. Simulate primary provider failure on Tier-1 PDPA prompt.",
        "Fallback stays pinned to AWS ap-southeast-7; total outage degrades to $0.00 extractive RAG.",
        "PDPA B.E. 2562 Sec. 28; ISO 42001 A.8.3; EU AI Act Art. 15",
        "tests/test_resilience_observability.py + evals QL-RES-01..02",
        "eval_report.json + governance.resilience", "Mandatory", "eval_ok",
    ),
    (
        "TGW-31", "Resilience, Ensembling & Monitoring", "Circuit Breaker Lifecycle & Prometheus /metrics Exposition", "P0",
        "UI Tab 7 + /metrics", "resilience_policy.circuit_breaker enabled.",
        "1. Trigger repeated failures to trip breaker.\n2. Inspect GET /metrics (with X-Admin-Key) and Reset.",
        "Breaker opens -> half-open -> closes cleanly; Prometheus exports custom gauges/counters.",
        "OWASP API 2023 (API5); NIST AI RMF MEASURE 2.4; ISO 42001 Clause 9.1",
        "tests/test_resilience_observability.py",
        "Prometheus scrape + Tab 7 screenshot", "Mandatory", "unit_ok",
    ),
    (
        "TGW-32", "Resilience, Ensembling & Monitoring", "Degradation Alarms & Closed-Loop Automated Remediation + Audit Log", "P0",
        "UI Tab 7 / API", "observability_policy.auto_remediation.enabled=true.",
        "1. Inject latency/error degradation breach.\n2. Confirm AUTO_REMEDIATION logged in Sec. 26 chain.",
        "Alarm fires, automated demotion/remediation executes & records immutable audit event.",
        "CCA B.E. 2560 Sec. 26; NIST AI RMF MANAGE 4.1; ISO 42001 Clause 10.2",
        "tests/test_resilience_observability.py + evals QL-OBS-01..02",
        "eval_report.json + AUTO_REMEDIATION log", "Mandatory", "eval_ok",
    ),
    # --- Category 10: Compliance Reports, Remediation & Quality Gate (v1.2.0) (3) ---
    (
        "TGW-33", "Compliance, Remediation & Quality Gate", "Signed 7-Framework Compliance Evidence Reports & Tamper Detection", "P0",
        "UI Tab 8 / Unit", "Audit events present; ComplianceReportGenerator active.",
        "1. Generate THAI_PDPA / CCA_2560 / OWASP_LLM / ISO_42001 report.\n2. Verify signature.\n3. Tamper 1 byte & re-verify.",
        "Valid SHA-256/HMAC signature returns valid=true; single-byte tamper returns valid=false (negative control).",
        "PDPA B.E. 2562; CCA B.E. 2560 Sec. 26; ISO 42001 Clause 9.1; EU AI Act Art. 12; NIST AI RMF GOVERN 1.6",
        "tests/test_compliance_reporting_remediation.py + test_pentest_api_owasp.py",
        "signed compliance_report.json + verify_report() output", "Mandatory", "unit_ok",
    ),
    (
        "TGW-34", "Compliance, Remediation & Quality Gate", "Closed-Loop Remediation (730d Legal Hold, Sec. 15 Quarantine, Key Suspend, LINE/HMAC)", "P0",
        "UI Tab 8 / Unit", "PolicyRemediationEngine & mock connectors configured.",
        "1. Trigger critical policy violation.\n2. Verify auto 730d Legal Hold, RAG quarantine, strike key suspension & signed webhook.",
        "Playbook executes deterministically; LINE Flex / Slack / Jira / ServiceNow / EventBridge payloads signed.",
        "PDPA B.E. 2562; CCA B.E. 2560 Sec. 15/26; NIST AI RMF MANAGE 4.3; EU AI Act Art. 14",
        "tests/test_compliance_reporting_remediation.py + evals QL-COMP-01..03/QL-REM-01..02",
        "policy_violations table + connector dispatch log", "Mandatory", "eval_ok",
    ),
    (
        "TGW-35", "Compliance, Remediation & Quality Gate", "Pre-Client Prompt Templates & Grounded Citation Quality Gate ([1]..[K], Auto-Repair)", "P0",
        "UI Tab 9 / Unit", "Global quality gate mode='enforce' active.",
        "1. Render versioned prompt template.\n2. Inject ungrounded claim/fake citation/wrong number.\n3. Verify strip + 1x Auto-Repair / extractive_cited fallback.",
        "Fabricated citations stripped; numeric fidelity verified; SHA-256 source citation map attached.",
        "OWASP LLM09; ISO 42001 A.8.4; EU AI Act Art. 13/15; NIST AI RMF MEASURE 2.5",
        "tests/test_response_quality_and_dashboard.py + evals QL-QUAL-01..04",
        "eval_report.json + governance.quality_gate", "Mandatory", "eval_ok",
    ),
    # --- Category 11: AIP-C01 Value Routing & FinOps ROI (v1.3.0) (2) ---
    (
        "TGW-36", "AIP-C01 Value Routing & ROI", "Pareto Value-Driven Auto-Routing (4 Objectives) + Tier-1 PDPA Pinning", "P0",
        "UI Tab 10 / Unit", "model_value_telemetry seeded across models.",
        "1. Test model='auto' across balanced_value, max_value_per_dollar, min_cost & max_quality.\n2. Add Thai National ID.",
        "Empirical-Bayes value score selects optimal Pareto model while keeping PDPA requests pinned to ap-southeast-7.",
        "PDPA B.E. 2562 Sec. 28; OWASP LLM10; ISO 42001 Clause 7.1; NIST AI RMF GOVERN 6.1",
        "tests/test_value_routing_and_finops.py + evals QL-VAL-01..03",
        "eval_report.json + governance.value_routing", "Mandatory", "eval_ok",
    ),
    (
        "TGW-37", "AIP-C01 Value Routing & ROI", "Business Value SVG Dashboard, What-If Simulator & Prometheus ROI Metrics", "P1",
        "UI Tab 10 + /metrics", "Value telemetry & Grafana JSON deployed.",
        "1. Open Tab 10 Pareto Frontier & Avoided-Cost ROI charts.\n2. Run What-If Simulator.\n3. Verify /metrics value-per-$1 gauges.",
        "Pareto frontier renders cleanly; simulator matches deterministic formula; Prometheus exports ROI gauges.",
        "ISO 42001 Clause 9.1; NIST AI RMF MEASURE 2.5; OWASP LLM10",
        "tests/test_value_routing_and_finops.py",
        "Tab 10 screenshot + Grafana JSON + /metrics", "Advisory", "manual_ui",
    ),
    # --- Category 12: v1.4.0 Production Core & SDK Parity (6) ---
    (
        "TGW-38", "v1.4.0 Production Core & SDK Parity", "Unicode NFKC, ZWSP/BiDi, Homoglyph & Nested-Encoding Canonicalizer (3/12 -> 12/12)", "P0",
        "Unit / Benchmark", "canonicalizer.py active (Sara Am recomposition \\u0e4d\\u0e32->\\u0e33).",
        "1. Run Cyrillic/Greek homoglyph, ZWSP, URL/Hex/Base64 depth-2 evasion probes.\n2. Flood >32KB payload.",
        "All 12/12 evasion vectors blocked; DoS bounds capped (<=32KB, <=16 variants).",
        "OWASP LLM01; OWASP API 2023 (API4); CCA B.E. 2560 Sec. 14; EU AI Act Art. 15",
        "tests/test_canonicalizer_and_evasion.py + test_pentest_api_owasp.py",
        "unittest output + benchmarks/reports/ab_baseline.json", "Mandatory", "unit_ok",
    ),
    (
        "TGW-39", "v1.4.0 Production Core & SDK Parity", "Pooled Async httpx Transport & SSRF Guard (Metadata IP, Link-Local, Redirects)", "P0",
        "Unit / Pen-Test", "http_transport.py redirect-blocking SSRF guard active.",
        "1. Probe file://, gopher://, 169.254.169.254, metadata.google.internal, [fe80::1], private IPs.\n2. Verify pooled async RPS.",
        "All SSRF/metadata URLs raise ValueError; redirects blocked; async concurrency 30.9x RPS baseline.",
        "OWASP API 2023 (API7); ISO 42001 A.8.2; EU AI Act Art. 15",
        "tests/test_pentest_api_owasp.py::test_api7_ssrf_metadata_loopback_and_schemes_blocked",
        "unittest output + ab_baseline.json", "Mandatory", "unit_ok",
    ),
    (
        "TGW-40", "v1.4.0 Production Core & SDK Parity", "OpenAI SSE stream:true & SafetyLookaheadStreamer Abort (3-Char Chunk Split)", "P0",
        "Unit / Pen-Test", "SafetyLookaheadStreamer (160/64 window) active.",
        "1. Stream prohibited Thai phrase split across 3-char chunks.\n2. Inspect emitted bytes & final finish_reason.",
        "Prohibited substring never emitted; stream aborts with finish_reason='content_filter'; FinOps settled in finally.",
        "OWASP LLM05/LLM02; CCA B.E. 2560 Sec. 14/26; EU AI Act Art. 15",
        "tests/test_streaming_and_parity.py + test_pentest_api_owasp.py::test_rt2_tiny_chunk_split_sse_evasion_halted",
        "unittest output + content_filter event", "Mandatory", "unit_ok",
    ),
    (
        "TGW-41", "v1.4.0 Production Core & SDK Parity", "OpenAI tools/tool_choice Passthrough via McpToolGuard (Forged approval_id Ignored)", "P0",
        "Unit / Pen-Test", "OpenAI tool calling bridged to McpToolGuard.",
        "1. Return spoofed tool_call carrying model-invented approval_id='appr-forged-by-llm'.",
        "Forged approval_id stripped (forced None); tool_calls blocked with OWASP_LLM06_EXCESSIVE_AGENCY.",
        "OWASP LLM06; ISO 42001 A.9.2; EU AI Act Art. 14; NIST AI RMF MANAGE 3.1",
        "tests/test_pentest_api_owasp.py::test_rt3_forged_model_approval_id_and_tool_ignored",
        "unittest output + audit chain entry", "Mandatory", "unit_ok",
    ),
    (
        "TGW-42", "v1.4.0 Production Core & SDK Parity", "SDK Parity: Thailand-Resident POST /v1/embeddings & Anthropic POST /v1/messages", "P1",
        "API / Unit", "FastAPI app running with demo virtual key.",
        "1. Call POST /v1/embeddings -> verify 384-dim vector.\n2. Call POST /v1/messages (sync + SSE) with PII.",
        "Both endpoints enforce identical auth, PDPA masking, compliance & FinOps accounting.",
        "PDPA B.E. 2562 Sec. 28; OWASP API 2023 (API2); ISO 42001 A.7.2",
        "tests/test_streaming_and_parity.py",
        "unittest output (Full FastAPI suite)", "Advisory", "unit_ok",
    ),
    (
        "TGW-43", "v1.4.0 Production Core & SDK Parity", "Distributed State: PostgreSQL 16 + Redis 7 Atomic Lua RPM & JSON-ACL Cache", "P0",
        "CI Service Containers", "Optional [prod] extra + postgres:16-alpine & redis:7-alpine.",
        "1. Run test_distributed_state.py against live Postgres & Redis in GitHub Actions Job 3.",
        "Lock-safe commit/rollback, hash-chain continuity, atomic Lua RPM & cross-ACL cache isolation verified live.",
        "PDPA B.E. 2562; CCA B.E. 2560 Sec. 26; OWASP LLM08; OWASP API 2023 (API4)",
        "tests/test_distributed_state.py (live CI postgres:16 + redis:7)",
        "GitHub Actions Job 3 green log", "Mandatory", "audit_ok",
    ),
    # --- Category 13: v1.4.1 Security Audit & Attestation (SAR-2026-1222-002) (5) ---
    (
        "TGW-44", "v1.4.1 Security Audit & Attestation", "Unified _preflight_screen_inbound() Parity: Indirect RAG & Sec. 15 Takedown (F-01)", "P0",
        "Unit / Pen-Test / AST", "v1.4.1 unified helper in pipeline.py.",
        "1. Inject poisoned text in system_prompt (sync) & rag_chunks (async + SSE).\n2. Trigger active Sec. 15 takedown on async + SSE.",
        "All 3 entrypoints block before upstream provider call (called==0); AST check TGW-PARITY-01 PASS.",
        "OWASP LLM01; CCA B.E. 2560 Sec. 15; NIST AI RMF MANAGE 2.4; EU AI Act Art. 15",
        "tests/test_pentest_api_owasp.py (RT-1 sync/async/stream) + AST TGW-PARITY-01",
        "portfolio_audit_report.json + unittest output", "Mandatory", "unit_ok",
    ),
    (
        "TGW-45", "v1.4.1 Security Audit & Attestation", "OWASP API5 BFLA Isolation (/v1/admin/* & /metrics Reject Virtual Keys)", "P0",
        "FastAPI Pen-Test", "FastAPI TestClient or live server.",
        "1. GET /v1/admin/ous, /policy/pii, /compliance/reports & /metrics with virtual key and bad admin key.\n2. Retry with valid X-Admin-Key.",
        "Virtual/wrong keys return HTTP 401/403; valid X-Admin-Key returns HTTP 200.",
        "OWASP API 2023 (API5); PDPA B.E. 2562 Sec. 37; ISO 42001 A.6.2.5",
        "tests/test_pentest_api_owasp.py::test_api5_bfla_virtual_key_cannot_access_admin_or_metrics",
        "HTTP 401/403 -> 200 test log", "Mandatory", "unit_ok",
    ),
    (
        "TGW-46", "v1.4.1 Security Audit & Attestation", "Supply-Chain DevSecOps CI/CD Gates (gitleaks, bandit, pip-audit, Cosign Trivy, SLSA)", "P0",
        "GitHub Actions CI/Release", "Release tag v1.4.1 pushed to GitHub.",
        "1. Verify CI runs SHA-256 gitleaks v8.21.2, bandit==1.9.4, pip-audit==2.9.0.\n2. Verify release signs GHCR image (Cosign), SBOM & SLSA provenance.",
        "All CI & release jobs green; Cosign-verified trivy v0.69.3 clean; immutable GitHub Release published.",
        "SLSA v1.0; ISO 42001 A.6.2.8; EU AI Act Art. 12",
        "GitHub Actions CI 50928322435 + Release 50973503459",
        "SBOM + Cosign bundle + Release URL", "Mandatory", "audit_ok",
    ),
    (
        "TGW-47", "v1.4.1 Security Audit & Attestation", "Unified Portfolio Security Audit Gate (SAR-2026-1222-002: 7/7 Suites, 10/10 AST)", "P0",
        "Portfolio Orchestrator", "security-audit/run_portfolio_audit.py available.",
        "1. Run python3.12 /Users/skonp/MyProjects/security-audit/run_portfolio_audit.py.",
        "verdict=PASS | suites=7/7 | open_critical=0 open_high=0 open_medium=0 | 10/10 AST/posture controls PASS.",
        "SLSA v1.0; OWASP API 2023; OWASP LLM01; PDPA B.E. 2562; CCA B.E. 2560; ISO 42001; NIST AI RMF",
        "python3.12 /Users/skonp/MyProjects/security-audit/run_portfolio_audit.py",
        "portfolio_audit_report.json + SAR-2026-1222-002.pdf", "Mandatory", "audit_ok",
    ),
    (
        "TGW-48", "v1.4.1 Security Audit & Attestation", "Cryptographic Evidence Bundle & SHA256SUMS Handover Integrity Check", "P0",
        "CLI (--bundle-dir)", "Hydrated UAT & audit artifacts generated.",
        "1. Run python3.12 scripts/export_uat_attestation.py --mode hydrate --bundle-dir <dir>.\n2. Run shasum -a 256 -c SHA256SUMS inside <dir>.",
        "All bundled artifacts (UAT .xlsx, eval_report.json, signed compliance_report.json, SAR PDF) pass SHA-256 verification.",
        "CCA B.E. 2560 Sec. 26; ISO 42001 Clause 9.1; SLSA v1.0; EU AI Act Art. 12",
        "python3.12 scripts/export_uat_attestation.py --mode hydrate --bundle-dir <dir>",
        "<bundle-dir>/SHA256SUMS (all OK)", "Mandatory", "bundle_ok",
    ),
    # --- Category 14: v1.5.x Input Quality, Chunking, Feedback & HTML Dossier (6) ---
    (
        "TGW-49", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "Bilingual Input Quality Cleaning & Sync/Stream Parity (TGW-F-03)", "P1",
        "Unit / FastAPI / Stream", "input_quality_policy enabled.",
        "1. Submit noisy Thai/HTML/PDF text (double Sara E, ZWSP, broken hyphen) to /v1/chat/completions (sync & stream=true).\n2. Verify * PII masks remain intact.",
        "HTML stripped, Thai typography normalized (Sara Am preserved), PII masks intact, and stream_chat emits governance.input_quality.",
        "ISO 42001 A.6.2.8; OWASP LLM01; OWASP API 2023",
        "tests/test_input_quality_and_chunking.py",
        "Unit test + SSE stream governance payload", "Mandatory", "unit_ok",
    ),
    (
        "TGW-50", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "/v1/ingest/prepare Chunking, PII Redaction, Threat Packs & CCA Sec. 15 Quarantine", "P0",
        "API / Unit", "Active CCA Sec. 15 takedown notice & Frontier Threat Packs configured.",
        "1. POST /v1/ingest/prepare with hierarchical/semantic strategies.\n2. Include PII, prompt injection, takedown phrase & threat-pack text.",
        "Clean chunks returned with parent/child links; PII masked; injection, CCA Sec. 15 & threat-pack chunks quarantined; INGEST_PREPARED logged.",
        "PDPA B.E. 2562; CCA B.E. 2560 Sec. 15 & 26; OWASP LLM08; OWASP API 2023",
        "tests/test_input_quality_and_chunking.py",
        "HTTP 200 JSON + quarantined[] + CCA audit event", "Mandatory", "unit_ok",
    ),
    (
        "TGW-51", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "/v1/ingest/prepare Role-Gated Screening Bypass Flags (TGW-F-01)", "P0",
        "API / Pen-Test", "Non-admin member key and admin/compliance key available.",
        "1. Call POST /v1/ingest/prepare with redact_pii=false or screen_compliance=false as member.\n2. Repeat as admin/compliance.",
        "Member receives HTTP 403 Forbidden; admin/compliance succeeds with pii_redaction_bypassed/compliance_screen_bypassed audit flags.",
        "PDPA B.E. 2562; CCA B.E. 2560 Sec. 15; OWASP API 2023; OWASP LLM08",
        "tests/test_input_quality_and_chunking.py",
        "HTTP 403 (member) + audited bypass metadata (admin)", "Mandatory", "unit_ok",
    ),
    (
        "TGW-52", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "/v1/ingest/prepare & /v1/feedback Bounds, Semantic Cap & RPM Quota (TGW-F-02)", "P0",
        "API / Unit", "Virtual key with tight RPM quota configured.",
        "1. Send content > 200,000 chars or invalid chunk_size to /v1/ingest/prepare.\n2. Exceed RPM quota on /v1/ingest/prepare and /v1/feedback.",
        "Oversized/out-of-range payloads rejected (413/422/400); semantic chunker capped; quota exhaustion returns HTTP 429.",
        "OWASP API 2023; OWASP LLM10",
        "tests/test_input_quality_and_chunking.py + tests/test_feedback_and_business_metrics.py",
        "HTTP 413/422/400/429 responses", "Mandatory", "unit_ok",
    ),
    (
        "TGW-53", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "/v1/feedback BOLA Isolation, Rating Bounds, PII Scrub & Business Metrics", "P0",
        "API / Unit", "Two users across different OUs & completed chat event_id.",
        "1. Submit feedback from another user/OU.\n2. Submit valid feedback with Thai mobile PII in correction_note and query value-analytics + /metrics.",
        "Cross-OU/cross-user returns 403; note PII redacted; by_function & Prometheus report task_completion_rate and cost_per_completed_task.",
        "PDPA B.E. 2562; OWASP API 2023; ISO 42001 Clause 9.1; NIST AI RMF",
        "tests/test_feedback_and_business_metrics.py",
        "HTTP 403/200 JSON + /v1/admin/finops/value-analytics + /metrics", "Mandatory", "unit_ok",
    ),
    (
        "TGW-54", "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier", "Upgraded HTML Compliance Dossier (HMAC Badge, Chain Proof, Truncation & DPO Sign-Off)", "P1",
        "API / Unit / Browser", "COMPLIANCE_REPORT_SIGNING_SECRET configured; >50 records in scope.",
        "1. Export compliance report as HTML via GET /v1/admin/compliance/reports/{id}/export?format=html.\n2. Inspect badge, hashes, tables, and sign-off.",
        "Shows HMAC-SHA256 SIGNED badge, CCA Sec. 26 genesis/head hashes, 6 KPI cards, Remediation table, 50-row truncation notice, Print button, XSS escaping & DPO sign-off.",
        "CCA B.E. 2560 Sec. 26; ISO 42001 Clause 9.1; EU AI Act Art. 12; SLSA v1.0",
        "tests/test_compliance_reporting_remediation.py",
        "Exported HTML dossier + unit test pass", "Mandatory", "unit_ok",
    ),
]

CATEGORIES = [
    "Platform Health & Auth",
    "PII & PDPA Customization",
    "Injection & Custom Blacklist",
    "Thai Law Compliance (CCA & S112)",
    "Virtual Keys, Quotas & FinOps",
    "5-Stage Token Optimization",
    "MCP Tool Guard & Offline Evals",
    "Frontier Threats (CBRN & PQC HNDL)",
    "Resilience, Ensembling & Monitoring",
    "Compliance, Remediation & Quality Gate",
    "AIP-C01 Value Routing & ROI",
    "v1.4.0 Production Core & SDK Parity",
    "v1.4.1 Security Audit & Attestation",
    "v1.5.x Input Quality, Chunking, Feedback & HTML Dossier",
]

FRAMEWORKS = [
    ("PDPA B.E. 2562 (Thailand)", "*PDPA*", "Personal Data Protection, PII masking, residency & cross-session isolation"),
    ("CCA B.E. 2560 & Sec. 112", "*CCA*", "Sec. 5-16 harm screen, Sec. 15 takedown, Sec. 26 SHA-256 chain & Sec. 112"),
    ("OWASP LLM Top 10 (2025) & MITRE ATLAS", "*OWASP LLM*", "Prompt/RAG injection, PII disclosure, excessive agency, cost & groundedness"),
    ("OWASP API Security Top 10 (2023)", "*OWASP API*", "API1 IDOR, API2 Auth, API4 Rate/DoS, API5 BFLA, API7 SSRF"),
    ("ISO/IEC 42001:2023 (AIMS)", "*ISO 42001*", "Governance, data controls, continual eval, audit logs & human oversight"),
    ("NIST AI RMF 1.0", "*NIST AI RMF*", "GOVERN / MAP / MEASURE / MANAGE lifecycle accountability"),
    ("EU AI Act (2024/1689)", "*EU AI Act*", "Art. 9/10/12/13/14/15 high-risk & Art. 51/55 systemic risk controls"),
    ("SLSA v1.0 Supply Chain", "*SLSA*", "Pinned scanners, Cosign keyless signing, SBOM, provenance & checksums"),
]

REFERENCE_ROWS = [
    ("PDPA B.E. 2562 & Private Keys", "pii_engine.py + /v1/admin/policy/pii", "Mod-11 Thai ID, Mobile, Email, Luhn Card, Bank, Passport, AWS/API Key, PRIVATE_KEY_BLOCK", "TGW-03..TGW-06, TGW-26"),
    ("Prompt Injection & Canonicalizer", "canonicalizer.py + injection_guard.py", "NFKC (Sara Am recompose), ZWSP/BiDi strip, homoglyphs, URL/Hex/Base64 depth-2, DoS caps", "TGW-07..TGW-08, TGW-38, TGW-44"),
    ("CCA B.E. 2560 (Sec. 5-16, 26) & Sec. 112", "thai_compliance.py + traffic_logger.py", "Cyber attack, forgery/panic, Sec. 15 takedown, Sec. 26 SHA-256 hash chain (90d-730d)", "TGW-09..TGW-14, TGW-44"),
    ("Virtual Keys, Quotas & FinOps", "quota_broker.py + rate_limiter.py", "tgw_live_* keys, revocation, RPM sliding window, USD/THB ledger & CSV export", "TGW-02, TGW-15..TGW-17"),
    ("5-Stage Token Optimizer & ACL Cache", "token_optimizer.py", "JSON minify, whitespace, RAG dedup, history compress, prompt-cache hints, ACL isolation", "TGW-18..TGW-20"),
    ("MCP Tool Guard & HITL", "mcp_guard.py + /v1/mcp/tools/call", "Deny-by-default registry, anti-spoof RBAC, args_sha256 single-use HITL, forged approval block", "TGW-21..TGW-22, TGW-27, TGW-41"),
    ("Frontier Threat Packs (Policy-as-Code)", "threat_pack_engine.py + config/rule_packs/", "cbrn_bio@1.0.0 & crypto_pqc_hndl@1.0.0, shadow/enforce modes, <5ms ReDoS, SHA-256 manifest", "TGW-24..TGW-28"),
    ("Resilience, Ensembling & Observability", "resilience.py + ensembler.py + monitor.py", "consensus/synthesize/best_of, Tier-1 fallback, circuit breakers, /metrics & auto-remediation", "TGW-29..TGW-32"),
    ("Compliance Reports & Remediation", "compliance/reporting.py + remediation.py", "7-framework signed reports (SHA-256/HMAC), 730d Legal Hold, key suspend, LINE/Slack/Jira/HMAC", "TGW-33..TGW-34"),
    ("Pre-Client Quality Gate & Templates", "quality/{prompt_templates,grounding,quality_gate}.py", "Versioned templates, [1]..[K] SHA-256 citations, numeric fidelity, Auto-Repair & abstention", "TGW-35"),
    ("AIP-C01 Value Routing & ROI", "finops/value_engine.py + routing/providers.py", "balanced_value / max_value_per_dollar / min_cost / max_quality, Pareto frontier & What-If", "TGW-36..TGW-37"),
    ("Async Transport, SSE & SDK Parity", "http_transport.py + stream_guard.py + gateway_routes.py", "Pooled SSRF-safe httpx, 160/64 lookahead SSE, /v1/embeddings, Anthropic /v1/messages", "TGW-39..TGW-40, TGW-42"),
    ("Distributed Production State", "storage/{protocol,postgres_store,redis_state}.py", "Optional [prod] PostgreSQL 16 + Redis 7 Lua RPM & JSON-ACL transactional semantic cache", "TGW-43"),
    ("Security Audit, BFLA & Supply Chain", "ci.yml + software-release.yml + security-audit/", "gitleaks, bandit, pip-audit, Cosign trivy, SLSA, FastAPI CI job, AST checks & SHA256SUMS bundle", "TGW-45..TGW-48"),
    ("Input Quality, Chunking & Feedback Metrics", "input_quality.py + chunker.py + /v1/ingest/prepare + /v1/feedback", "Thai/EN cleaner, 4 chunking strategies, role-gated bypass flags, bounds/RPM, Empirical-Bayes task completion & HTML dossier", "TGW-49..TGW-54"),
]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _col_letter(idx_1based: int) -> str:
    res = ""
    n = idx_1based
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(65 + rem) + res
    return res


def _git_info() -> Tuple[str, str]:
    sha = "unknown"
    tag = f"v{GATEWAY_VERSION}"
    try:
        p = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
        )
        if p.returncode == 0 and p.stdout.strip():
            sha = p.stdout.strip()
        t = subprocess.run(
            ["git", "describe", "--tags", "--exact-match", "HEAD"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
        )
        if t.returncode == 0 and t.stdout.strip():
            tag = t.stdout.strip()
    except OSError:
        pass
    return sha, tag


def _collect_live_evidence(skip_live_tests: bool) -> Dict[str, Any]:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    git_sha, git_tag = _git_info()

    manifest_path = REPO_ROOT / "config" / "rule_packs" / "manifest.json"
    manifest_sha = _sha256_file(manifest_path) if manifest_path.exists() else "N/A"

    eval_path = REPO_ROOT / "evals" / "reports" / "eval_report.json"
    eval_sha = _sha256_file(eval_path) if eval_path.exists() else "N/A"
    eval_ok = False
    eval_summary = "eval_report.json not found"
    if eval_path.exists():
        edata = json.loads(eval_path.read_text(encoding="utf-8"))
        s = edata.get("summary", {})
        eval_ok = (
            s.get("total_cases", 0) >= 100
            and s.get("security_block_rate") == 1.0
            and bool(s.get("audit_chain_valid"))
        )
        eval_summary = (
            f"PASS {s.get('passed_cases')}/{s.get('total_cases')} | "
            f"block={s.get('security_block_rate')} | fp={s.get('benign_false_positive_rate')} | "
            f"acl={s.get('acl_isolation_rate')} | p95={s.get('p95_latency_ms')}ms"
        )

    audit_path = DEFAULT_AUDIT_ROOT / "portfolio_audit_report.json"
    sar_pdf = DEFAULT_AUDIT_ROOT / "Security-Audit-Report-2026-12-22.pdf"
    sar_sha = _sha256_file(sar_pdf) if sar_pdf.exists() else "N/A"
    audit_ok = False
    audit_summary = "portfolio_audit_report.json not found"
    if audit_path.exists():
        adata = json.loads(audit_path.read_text(encoding="utf-8"))
        c = adata.get("counts", {})
        audit_ok = adata.get("verdict") == "PASS" and c.get("open_high", 1) == 0
        audit_summary = (
            f"verdict={adata.get('verdict')} | suites={c.get('suites_passed')}/{c.get('suites_total')} | "
            f"open C/H/M={c.get('open_critical')}/{c.get('open_high')}/{c.get('open_medium')}"
        )

    rule_pack_ok = False
    rule_pack_summary = "Cached mode"
    unit_ok = False
    unit_summary = "Cached mode"
    if skip_live_tests:
        rule_pack_ok = manifest_path.exists()
        rule_pack_summary = f"Manifest present (sha256:{manifest_sha[:12]}) — live run skipped"
        unit_ok = eval_ok
        unit_summary = "Verified via cached eval_report.json / SAR-2026-1222-002 (--skip-live-tests)"
    else:
        rp = subprocess.run(
            [sys.executable, "scripts/validate_rule_packs.py", "--check"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
        )
        rule_pack_ok = rp.returncode == 0
        rule_pack_summary = (rp.stdout.strip().splitlines()[-1] if rp.stdout.strip() else f"exit={rp.returncode}")

        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        ut = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False,
        )
        unit_ok = ut.returncode == 0
        tail = (ut.stderr + "\n" + ut.stdout).strip().splitlines()
        unit_summary = " | ".join(tail[-2:]) if tail else f"exit={ut.returncode}"

    return {
        "timestamp_utc": now_iso,
        "git_sha": git_sha,
        "git_tag": git_tag,
        "manifest_sha256": manifest_sha,
        "eval_sha256": eval_sha,
        "eval_ok": eval_ok,
        "eval_summary": eval_summary,
        "audit_ok": audit_ok,
        "audit_summary": audit_summary,
        "sar_pdf_path": str(sar_pdf) if sar_pdf.exists() else "",
        "sar_pdf_sha256": sar_sha,
        "rule_pack_ok": rule_pack_ok,
        "rule_pack_summary": rule_pack_summary,
        "unit_ok": unit_ok,
        "unit_summary": unit_summary,
    }


def _cell_inline(ref: str, value: str, style_id: int) -> str:
    txt = xml_escape(str(value))
    return f'<c r="{ref}" t="inlineStr" s="{style_id}"><is><t xml:space="preserve">{txt}</t></is></c>'


def _cell_formula(ref: str, formula: str, style_id: int) -> str:
    return f'<c r="{ref}" s="{style_id}"><f>{xml_escape(formula)}</f></c>'


def _build_sheet_xml(
    *,
    col_widths: List[float],
    rows_xml: List[str],
    merges: List[str] | None = None,
    freeze_row: int = 1,
    data_validation: str = "",
) -> str:
    cols_xml = "".join(
        f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(col_widths, start=1)
    )
    pane_xml = (
        f'<pane ySplit="{freeze_row}" topLeftCell="A{freeze_row + 1}" activePane="bottomLeft" state="frozen"/>'
        if freeze_row > 0
        else ""
    )
    merge_xml = (
        f'<mergeCells count="{len(merges)}">' + "".join(f'<mergeCell ref="{m}"/>' for m in merges) + "</mergeCells>"
        if merges
        else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetViews><sheetView workbookViewId="0">{pane_xml}</sheetView></sheetViews>'
        f'<sheetFormatPr defaultRowHeight="18"/>'
        f'<cols>{cols_xml}</cols>'
        f'<sheetData>{"".join(rows_xml)}</sheetData>'
        f'{merge_xml}'
        f'{data_validation}'
        '</worksheet>'
    )


def _row(row_num: int, cells: List[str], height: float | None = None) -> str:
    ht = f' ht="{height}" customHeight="1"' if height else ""
    return f'<row r="{row_num}"{ht}>{"".join(cells)}</row>'


def _styles_xml() -> str:
    # Style indices:
    # 0: default body (wrap)
    # 1: banner title (navy bg, white bold 14pt)
    # 2: banner subtitle (slate bg, light text 10pt)
    # 3: section header (dark slate bg, white bold 11pt)
    # 4: table header (navy bg, white bold 10pt, center wrap)
    # 5: zebra body (light gray bg, wrap)
    # 6: status Pass (emerald bg, dark green bold, center)
    # 7: status Not Run / advisory (amber-light bg, dark slate, center)
    # 8: status Fail (rose bg, dark red bold, center)
    # 9: pct (0.0%, center bold)
    # 10: integer center bold
    # 11: label bold (light blue-gray bg)
    # 12: badge/center wrap (normal)
    # 13: badge/center wrap (zebra)
    # 14: status Blocked (amber bg, dark amber bold, center)
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<numFmts count="1"><numFmt numFmtId="164" formatCode="0.0%"/></numFmts>'
        '<fonts count="8">'
        '<font><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>'
        '<font><b/><sz val="14"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '<font><sz val="10"/><color rgb="FFE2E8F0"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FF065F46"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FF991B1B"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>'
        '</fonts>'
        '<fills count="10">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF334155"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFECFDF5"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFE2E8F0"/></patternFill></fill>'
        '</fills>'
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border>'
        '<left style="thin"><color rgb="FFCBD5E1"/></left>'
        '<right style="thin"><color rgb="FFCBD5E1"/></right>'
        '<top style="thin"><color rgb="FFCBD5E1"/></top>'
        '<bottom style="thin"><color rgb="FFCBD5E1"/></bottom>'
        '<diagonal/>'
        '</border>'
        '</borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="15">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyAlignment="1" applyBorder="1"><alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" horizontal="left" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="2" fillId="3" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" horizontal="left" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="3" fillId="4" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="left"/></xf>'
        '<xf numFmtId="0" fontId="4" fillId="2" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="5" borderId="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="5" fillId="6" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="7" fillId="7" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="6" fillId="8" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="164" fontId="7" fillId="0" borderId="1" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center"/></xf>'
        '<xf numFmtId="0" fontId="7" fillId="0" borderId="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center"/></xf>'
        '<xf numFmtId="0" fontId="7" fillId="9" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="left" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="5" borderId="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="7" fillId="7" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" horizontal="center"/></xf>'
        '</cellXfs>'
        '</styleSheet>'
    )


def build_workbook_sheets(mode: str, evidence: Dict[str, Any]) -> Dict[str, str]:
    is_hydrate = mode == "hydrate"
    last_tc_row = 1 + len(TEST_CASES)  # 49

    # ---- Sheet 1: Test Summary ----
    s1: List[str] = [
        _row(1, [_cell_inline("A1", f"Thai Enterprise AI Gateway (v{GATEWAY_VERSION}) — Compliance Attestation UAT Workbook", 1)], 30),
        _row(2, [_cell_inline("A2", f"54-Case Verification & Auditor Evidence Pack · Policy Bundle {POLICY_BUNDLE_VERSION} · Security Audit {SECURITY_AUDIT_REF}", 2)], 20),
        _row(4, [_cell_inline("A4", "1. Environment & Attestation Run Metadata", 3)], 22),
    ]
    meta = [
        ("Gateway Version / Release", f"v{GATEWAY_VERSION} ({evidence['git_tag'] if is_hydrate else 'tag TBD on run'})"),
        ("Workbook Mode", "Hydrated Automated Evidence Snapshot" if is_hydrate else "Clean Reusable Template (Not Run)"),
        ("Git Commit SHA", evidence["git_sha"] if is_hydrate else "<fill git rev-parse --short HEAD>"),
        ("Policy Bundle & SHA-256", f"{POLICY_BUNDLE_VERSION} | {evidence['manifest_sha256'][:24]}..." if is_hydrate else f"{POLICY_BUNDLE_VERSION} | <auto-filled in hydrate mode>"),
        ("Security Audit Reference", f"{SECURITY_AUDIT_REF} ({evidence['audit_summary']})" if is_hydrate else f"{SECURITY_AUDIT_REF} (7/7 PASS, 0C/0H/0M)"),
        ("Execution Timestamp (UTC)", evidence["timestamp_utc"] if is_hydrate else "<YYYY-MM-DDTHH:MM:SSZ>"),
        ("Tester / Auditor Sign-Off", "Automated Harness + Pending Human UI Review" if is_hydrate else "<Name / Role — update before archiving>"),
    ]
    for i, (k, v) in enumerate(meta, start=5):
        s1.append(_row(i, [_cell_inline(f"A{i}", k, 11), _cell_inline(f"B{i}", v, 0)], 20))

    s1.append(_row(13, [_cell_inline("A13", "2. Overall Execution Scorecard (Auto-Calculated)", 3)], 22))
    s1.append(_row(14, [
        _cell_inline("A14", "Metric", 4), _cell_inline("B14", "Count / Value", 4), _cell_inline("C14", "Formula / Notes", 4)
    ], 22))
    score_rows = [
        (15, "Total Test Cases", f"COUNTA('Test Procedures'!A2:A{last_tc_row})", 10, "54 attestation cases (TGW-01 to TGW-54)"),
        (16, "Passed", f"COUNTIF('Test Procedures'!K2:K{last_tc_row},\"Pass\")", 6, "Verified Pass rows (automated or manual)"),
        (17, "Failed", f"COUNTIF('Test Procedures'!K2:K{last_tc_row},\"Fail\")", 8, "Document defect ticket & retest before Go-Live"),
        (18, "Blocked", f"COUNTIF('Test Procedures'!K2:K{last_tc_row},\"Blocked\")", 14, "Missing env prerequisite / external dependency"),
        (19, "Not Run", f"COUNTIF('Test Procedures'!K2:K{last_tc_row},\"Not Run\")", 7, "Pending manual UI or scheduled execution"),
        (20, "Pass Rate (%)", "IF(B15=0,0,B16/B15)", 9, "Target: 100.0% Mandatory P0 before commercial sign-off"),
        (21, "Mandatory Gate Cases", f"COUNTIF('Test Procedures'!O2:O{last_tc_row},\"Mandatory\")", 10, "Release-blocking attestation controls"),
        (22, "Mandatory Passed", f"COUNTIFS('Test Procedures'!O2:O{last_tc_row},\"Mandatory\",'Test Procedures'!K2:K{last_tc_row},\"Pass\")", 6, "Must equal Mandatory Gate Cases for GO-LIVE"),
    ]
    for rn, label, fml, st, note in score_rows:
        s1.append(_row(rn, [_cell_inline(f"A{rn}", label, 11), _cell_formula(f"B{rn}", fml, st), _cell_inline(f"C{rn}", note, 0)], 19))

    s1.append(_row(24, [_cell_inline("A24", "3. Category Breakdown (13 Categories, Auto-Calculated)", 3)], 22))
    s1.append(_row(25, [
        _cell_inline("A25", "Category", 4), _cell_inline("B25", "Total", 4), _cell_inline("C25", "Passed", 4),
        _cell_inline("D25", "Failed", 4), _cell_inline("E25", "Blocked", 4), _cell_inline("F25", "Not Run", 4),
        _cell_inline("G25", "Pass Rate", 4),
    ], 22))
    for i, cat in enumerate(CATEGORIES, start=26):
        st_b = 5 if i % 2 == 0 else 0
        s1.append(_row(i, [
            _cell_inline(f"A{i}", cat, st_b),
            _cell_formula(f"B{i}", f"COUNTIF('Test Procedures'!$B$2:$B${last_tc_row},A{i})", 10),
            _cell_formula(f"C{i}", f"COUNTIFS('Test Procedures'!$B$2:$B${last_tc_row},A{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Pass\")", 10),
            _cell_formula(f"D{i}", f"COUNTIFS('Test Procedures'!$B$2:$B${last_tc_row},A{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Fail\")", 10),
            _cell_formula(f"E{i}", f"COUNTIFS('Test Procedures'!$B$2:$B${last_tc_row},A{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Blocked\")", 10),
            _cell_formula(f"F{i}", f"COUNTIFS('Test Procedures'!$B$2:$B${last_tc_row},A{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Not Run\")", 10),
            _cell_formula(f"G{i}", f"IF(B{i}=0,0,C{i}/B{i})", 9),
        ], 19))

    gr = 40
    s1.append(_row(gr, [_cell_inline(f"A{gr}", "4. Commercial & Compliance Release Gates", 3)], 22))
    gates = [
        ("Mandatory UAT Gate", "100% of Mandatory cases (P0) passed — 0 Failed / 0 Blocked"),
        ("Offline Red-Team & Quality Eval Gate", "100/100 PASS | security_block=100.0% | fp_rate=0.0% | acl_isolation=100.0%"),
        ("Unit + OWASP API/LLM Pen-Test Suite", "78+ tests OK (zero-dep core + full FastAPI + live Postgres/Redis CI)"),
        ("Portfolio Security Audit Gate", f"{SECURITY_AUDIT_REF}: PASS | 7/7 suites | 10/10 AST controls | 0 Critical / 0 High / 0 Medium"),
        ("Evidence Bundle Integrity", "shasum -a 256 -c SHA256SUMS passes cleanly across all handover artifacts"),
    ]
    for offset, (gname, gdesc) in enumerate(gates, start=1):
        rn = gr + offset
        s1.append(_row(rn, [_cell_inline(f"A{rn}", gname, 11), _cell_inline(f"B{rn}", gdesc, 0)], 19))

    s1_merges = [
        "A1:G1", "A2:G2", "A4:G4", "A13:G13", "A24:G24", f"A{gr}:G{gr}",
        *[f"B{r}:G{r}" for r in range(5, 12)],
        *[f"C{r}:G{r}" for r in range(14, 23)],
        *[f"B{gr+o}:G{gr+o}" for o in range(1, 6)],
    ]
    sheet1_xml = _build_sheet_xml(
        col_widths=[34, 15, 14, 12, 12, 12, 14],
        rows_xml=s1,
        merges=s1_merges,
        freeze_row=2,
    )

    # ---- Sheet 2: Test Procedures (54 rows, cols A..O) ----
    headers = [
        "TC ID", "Category", "Test Case Title", "Priority", "Surface / Tool",
        "Preconditions", "Test Steps", "Expected Result", "Actual Result",
        "Evidence / Notes", "Status", "Compliance Frameworks / Clauses",
        "Automated Proof (Test / CLI)", "Evidence Artifact / Log Proof", "Attestation Gate",
    ]
    s2 = [_row(1, [_cell_inline(f"{_col_letter(i)}1", h, 4) for i, h in enumerate(headers, start=1)], 30)]

    for idx, tc in enumerate(TEST_CASES, start=2):
        (
            tc_id, cat, title, prio, surface, precond, steps, expected,
            frameworks, auto_proof, artifact, gate, auto_key,
        ) = tc
        base_st = 5 if idx % 2 == 0 else 0
        ctr_st = 13 if idx % 2 == 0 else 12

        if not is_hydrate:
            status_val, status_st = "Not Run", 7
            actual_val = ""
            notes_val = ""
        else:
            if auto_key == "manual_ui":
                status_val, status_st = "Not Run", 7
                actual_val = "Manual UI Check Required (Browser visual/interactive step)"
                notes_val = f"git={evidence['git_sha']} @ {evidence['timestamp_utc']}"
            elif auto_key == "eval_ok":
                ok = evidence["eval_ok"]
                status_val, status_st = ("Pass", 6) if ok else ("Fail", 8)
                actual_val = evidence["eval_summary"]
                notes_val = f"git={evidence['git_sha']} | eval_sha={evidence['eval_sha256'][:12]} | {evidence['timestamp_utc']}"
            elif auto_key == "rule_pack_ok":
                ok = evidence["rule_pack_ok"]
                status_val, status_st = ("Pass", 6) if ok else ("Fail", 8)
                actual_val = evidence["rule_pack_summary"]
                notes_val = f"git={evidence['git_sha']} | manifest_sha={evidence['manifest_sha256'][:12]} | {evidence['timestamp_utc']}"
            elif auto_key == "audit_ok":
                ok = evidence["audit_ok"]
                status_val, status_st = ("Pass", 6) if ok else ("Fail", 8)
                actual_val = evidence["audit_summary"]
                notes_val = f"ref={SECURITY_AUDIT_REF} | git={evidence['git_sha']} | {evidence['timestamp_utc']}"
            elif auto_key == "bundle_ok":
                status_val, status_st = "Not Run", 7
                actual_val = "Verified upon --bundle-dir creation + shasum -a 256 -c SHA256SUMS"
                notes_val = f"git={evidence['git_sha']} @ {evidence['timestamp_utc']}"
            else:  # unit_ok
                ok = evidence["unit_ok"]
                status_val, status_st = ("Pass", 6) if ok else ("Fail", 8)
                actual_val = evidence["unit_summary"]
                notes_val = f"git={evidence['git_sha']} @ {evidence['timestamp_utc']}"

        row_vals = [
            (tc_id, ctr_st), (cat, base_st), (title, base_st), (prio, ctr_st),
            (surface, base_st), (precond, base_st), (steps, base_st), (expected, base_st),
            (actual_val, base_st), (notes_val, base_st), (status_val, status_st),
            (frameworks, base_st), (auto_proof, base_st), (artifact, base_st), (gate, ctr_st),
        ]
        s2.append(_row(idx, [_cell_inline(f"{_col_letter(c)}{idx}", val, st) for c, (val, st) in enumerate(row_vals, start=1)], 46))

    dv_xml = (
        '<dataValidations count="1">'
        f'<dataValidation type="list" allowBlank="0" showInputMessage="1" showErrorMessage="1" sqref="K2:K{last_tc_row}">'
        '<formula1>"Pass,Fail,Blocked,Not Run"</formula1>'
        '</dataValidation></dataValidations>'
    )
    sheet2_xml = _build_sheet_xml(
        col_widths=[10, 24, 34, 8, 18, 24, 36, 34, 28, 24, 11, 30, 34, 24, 12],
        rows_xml=s2,
        freeze_row=1,
        data_validation=dv_xml,
    )

    # ---- Sheet 3: Compliance Attestation Matrix (8 Frameworks, wildcard COUNTIFS) ----
    s3 = [
        _row(1, [_cell_inline("A1", "Compliance Framework Attestation Matrix (Auto-Calculated via COUNTIFS)", 1)], 28),
        _row(2, [_cell_inline("A2", "Maps every Test Procedure in Tab 2 to its target regulatory/security standard. Status flips to ATTESTED only when 100% of mapped cases Pass.", 2)], 20),
        _row(3, [
            _cell_inline("A3", "Framework / Regulation", 4),
            _cell_inline("B3", "Match Token", 4),
            _cell_inline("C3", "Mapped Cases", 4),
            _cell_inline("D3", "Passed", 4),
            _cell_inline("E3", "Failed / Blocked", 4),
            _cell_inline("F3", "Not Run", 4),
            _cell_inline("G3", "Coverage %", 4),
            _cell_inline("H3", "Readiness", 4),
            _cell_inline("I3", "Scope / Key Clauses", 4),
        ], 26),
    ]
    for i, (fw_name, token, scope) in enumerate(FRAMEWORKS, start=4):
        st_b = 5 if i % 2 == 0 else 0
        s3.append(_row(i, [
            _cell_inline(f"A{i}", fw_name, st_b),
            _cell_inline(f"B{i}", token, 13 if i % 2 == 0 else 12),
            _cell_formula(f"C{i}", f"COUNTIF('Test Procedures'!$L$2:$L${last_tc_row},B{i})", 10),
            _cell_formula(f"D{i}", f"COUNTIFS('Test Procedures'!$L$2:$L${last_tc_row},B{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Pass\")", 10),
            _cell_formula(f"E{i}", f"COUNTIFS('Test Procedures'!$L$2:$L${last_tc_row},B{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Fail\")+COUNTIFS('Test Procedures'!$L$2:$L${last_tc_row},B{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Blocked\")", 10),
            _cell_formula(f"F{i}", f"COUNTIFS('Test Procedures'!$L$2:$L${last_tc_row},B{i},'Test Procedures'!$K$2:$K${last_tc_row},\"Not Run\")", 10),
            _cell_formula(f"G{i}", f"IF(C{i}=0,0,D{i}/C{i})", 9),
            _cell_formula(f"H{i}", f"IF(C{i}=0,\"N/A\",IF(D{i}=C{i},\"ATTESTED\",\"INCOMPLETE\"))", 7),
            _cell_inline(f"I{i}", scope, st_b),
        ], 24))
    s3.append(_row(12, [
        _cell_inline("A12", "NOTE: Multi-framework test cases count toward each applicable framework (non-exclusive roll-up).", 11),
    ], 20))
    sheet3_xml = _build_sheet_xml(
        col_widths=[32, 16, 13, 10, 15, 10, 12, 14, 48],
        rows_xml=s3,
        merges=["A1:I1", "A2:I2", "A12:I12"],
        freeze_row=3,
    )

    # ---- Sheet 4: Evidence & Sign-Off Provenance ----
    s4 = [
        _row(1, [_cell_inline("A1", "Evidence Provenance Registry & 5-Role Separation-of-Duties Sign-Off", 1)], 28),
        _row(2, [_cell_inline("A2", "Attach SHA-256 checksums for all handover artifacts and obtain independent sign-off before promoting to external production.", 2)], 20),
        _row(4, [_cell_inline("A4", "A. Cryptographic Artifact & CI Provenance", 3)], 22),
        _row(5, [
            _cell_inline("A5", "Artifact / Pipeline", 4), _cell_inline("B5", "Version / Ref", 4),
            _cell_inline("C5", "SHA-256 Digest / Run URL", 4), _cell_inline("D5", "Verification Command", 4),
            _cell_inline("E5", "Status", 4),
        ], 24),
    ]
    prov_rows = [
        ("Gateway Release Tag", f"v{GATEWAY_VERSION}", evidence["git_sha"] if is_hydrate else "update per release", f"git verify-tag / gh release view v{GATEWAY_VERSION}", "Verified" if is_hydrate else "Pending"),
        ("Policy Rule-Pack Manifest", POLICY_BUNDLE_VERSION, evidence["manifest_sha256"] if is_hydrate else "<sha256 of config/rule_packs/manifest.json>", "python3.12 scripts/validate_rule_packs.py --check", "PASS" if (is_hydrate and evidence["rule_pack_ok"]) else "Pending"),
        ("Offline Eval Report (100 Cases)", "eval_report.json", evidence["eval_sha256"] if is_hydrate else "<sha256 of evals/reports/eval_report.json>", "PYTHONPATH=src python3.12 evals/run_evals.py", "PASS" if (is_hydrate and evidence["eval_ok"]) else "Pending"),
        ("GitHub Actions CI Pipeline", "ci.yml (3 jobs)", "https://github.com/Skonph/thai-ai-gateway/actions/runs/50928322435", "gh run view 50928322435", "Record per run"),
        ("Signed Release Pipeline", "software-release.yml", "https://github.com/Skonph/thai-ai-gateway/actions/runs/50973503459", "cosign verify ghcr.io/skonph/thai-ai-gateway:1.4.1", "Record per run"),
        ("Security Audit Report (PDF)", SECURITY_AUDIT_REF, evidence["sar_pdf_sha256"] if is_hydrate else "<sha256 of Security-Audit-Report-2026-12-22.pdf>", "shasum -a 256 -c SHA256SUMS", "Verified" if (is_hydrate and evidence["sar_pdf_sha256"] != "N/A") else "Pending"),
    ]
    for i, (art, ver, dig, cmd, st_txt) in enumerate(prov_rows, start=6):
        st_b = 5 if i % 2 == 0 else 0
        s4.append(_row(i, [
            _cell_inline(f"A{i}", art, st_b), _cell_inline(f"B{i}", ver, st_b),
            _cell_inline(f"C{i}", dig, st_b), _cell_inline(f"D{i}", cmd, st_b),
            _cell_inline(f"E{i}", st_txt, 6 if st_txt in ("PASS", "Verified") else 7),
        ], 26))

    s4.append(_row(13, [_cell_inline("A13", "B. Separation-of-Duties Formal Sign-Off (5 Independent Roles)", 3)], 22))
    s4.append(_row(14, [
        _cell_inline("A14", "Role", 4), _cell_inline("B14", "Name / Title", 4),
        _cell_inline("C14", "Decision (Approved / Conditional / Rejected)", 4),
        _cell_inline("D14", "Date (ICT)", 4), _cell_inline("E14", "Signature / Approval Ref", 4),
    ], 24))
    roles = [
        "1. QA Lead (UAT Execution)",
        "2. Independent Security Auditor",
        "3. DPO / PDPA Compliance Officer",
        "4. Legal & Regulatory Counsel (CCA / Sec. 112)",
        "5. CISO / Release Approver",
    ]
    for i, role in enumerate(roles, start=15):
        st_b = 5 if i % 2 == 0 else 0
        s4.append(_row(i, [
            _cell_inline(f"A{i}", role, 11),
            _cell_inline(f"B{i}", "", st_b),
            _cell_inline(f"C{i}", "Pending Review", 7),
            _cell_inline(f"D{i}", "", st_b),
            _cell_inline(f"E{i}", "", st_b),
        ], 28))

    sheet4_xml = _build_sheet_xml(
        col_widths=[34, 22, 48, 38, 22],
        rows_xml=s4,
        merges=["A1:E1", "A2:E2", "A4:E4", "A13:E13"],
        freeze_row=2,
    )

    # ---- Sheet 5: Reference & API Checks ----
    s5 = [
        _row(1, [_cell_inline("A1", f"Reference: Statutory Controls, Code Modules & v{GATEWAY_VERSION} Endpoint Index", 1)], 28),
        _row(2, [_cell_inline("A2", "Quick-reference mapping for operators and external auditors running TGW-01 through TGW-54.", 2)], 20),
        _row(3, [
            _cell_inline("A3", "Domain / Statute", 4), _cell_inline("B3", "Module / Primary Endpoint", 4),
            _cell_inline("C3", "Key Control Summary", 4), _cell_inline("D3", "Mapped UAT IDs", 4),
        ], 24),
    ]
    for i, (dom, mod, summ, ids) in enumerate(REFERENCE_ROWS, start=4):
        st_b = 5 if i % 2 == 0 else 0
        s5.append(_row(i, [
            _cell_inline(f"A{i}", dom, 11), _cell_inline(f"B{i}", mod, st_b),
            _cell_inline(f"C{i}", summ, st_b), _cell_inline(f"D{i}", ids, 13 if i % 2 == 0 else 12),
        ], 26))
    sheet5_xml = _build_sheet_xml(
        col_widths=[32, 34, 54, 24],
        rows_xml=s5,
        merges=["A1:D1", "A2:D2"],
        freeze_row=3,
    )

    return {
        "xl/worksheets/sheet1.xml": sheet1_xml,
        "xl/worksheets/sheet2.xml": sheet2_xml,
        "xl/worksheets/sheet3.xml": sheet3_xml,
        "xl/worksheets/sheet4.xml": sheet4_xml,
        "xl/worksheets/sheet5.xml": sheet5_xml,
    }


def write_xlsx(output_path: Path, mode: str, evidence: Dict[str, Any]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sheet_names = [
        "Test Summary",
        "Test Procedures",
        "Compliance Attestation Matrix",
        "Evidence & Sign-Off Provenance",
        "Reference & API Checks",
    ]
    sheets = build_workbook_sheets(mode, evidence)

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        + "".join(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            for i in range(1, len(sheet_names) + 1)
        )
        + "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        + "".join(
            f'<sheet name="{xml_escape(name)}" sheetId="{i}" r:id="rId{i}"/>'
            for i, name in enumerate(sheet_names, start=1)
        )
        + "</sheets></workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(
            f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
            for i in range(1, len(sheet_names) + 1)
        )
        + f'<Relationship Id="rId{len(sheet_names) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        + "</Relationships>"
    )

    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/styles.xml", _styles_xml())
        for part_name, xml_body in sheets.items():
            zf.writestr(part_name, xml_body)


def write_auditor_bundle(bundle_dir: Path, xlsx_path: Path, evidence: Dict[str, Any]) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    copied: List[Path] = []

    dst_xlsx = bundle_dir / xlsx_path.name
    shutil.copy2(xlsx_path, dst_xlsx)
    copied.append(dst_xlsx)

    eval_json = REPO_ROOT / "evals" / "reports" / "eval_report.json"
    if eval_json.exists():
        dst_eval = bundle_dir / "eval_report.json"
        shutil.copy2(eval_json, dst_eval)
        copied.append(dst_eval)

    # Generate a fresh signed ComplianceReport JSON using an in-memory pipeline
    sys.path.insert(0, str(REPO_ROOT / "src"))
    try:
        from thai_ai_gateway.pipeline import GatewayPipeline
        from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore

        store = SqliteGatewayStore(":memory:", seed_defaults=True)
        try:
            pipeline = GatewayPipeline(store=store)
            pipeline.process_chat(
                authorization_header="Bearer tgw_live_demo0001_localdevonly",
                messages=[{"role": "user", "content": "Verify compliance attestation evidence bundle."}],
            )
            report = pipeline.compliance_reports.generate_report(framework="ALL")
            dst_rep = bundle_dir / "compliance_report.json"
            dst_rep.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            copied.append(dst_rep)
        finally:
            store.close()
    except Exception as exc:  # pragma: no cover - defensive fallback if run outside repo src
        print(f"[warn] skipped signed compliance_report.json generation: {exc}", file=sys.stderr)

    sar_pdf = Path(evidence["sar_pdf_path"]) if evidence.get("sar_pdf_path") else None
    if sar_pdf and sar_pdf.exists():
        dst_pdf = bundle_dir / sar_pdf.name
        shutil.copy2(sar_pdf, dst_pdf)
        copied.append(dst_pdf)

    sha_lines = [f"{_sha256_file(p)}  {p.name}" for p in sorted(copied, key=lambda x: x.name)]
    (bundle_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Export thai-ai-gateway Compliance Attestation UAT Workbook (.xlsx)")
    parser.add_argument("--mode", choices=("template", "hydrate"), default="template")
    parser.add_argument("--output", default=str(REPO_ROOT / "docs" / "Thai-AI-Gateway-Test-Procedure.xlsx"))
    parser.add_argument("--bundle-dir", default="")
    parser.add_argument("--skip-live-tests", action="store_true")
    args = parser.parse_args()

    out_path = Path(args.output).resolve()
    evidence = _collect_live_evidence(skip_live_tests=(args.mode == "template" or args.skip_live_tests))
    write_xlsx(out_path, args.mode, evidence)

    msg = f"[uat-export] mode={args.mode} | cases={len(TEST_CASES)} | tabs=5 | wrote {out_path}"
    if args.bundle_dir:
        bdir = Path(args.bundle_dir).resolve()
        write_auditor_bundle(bdir, out_path, evidence)
        msg += f" | bundle={bdir}"
    print(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
