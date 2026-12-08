# Global AI Governance & Regulatory Traceability Mapping

This document maps every technical security, privacy, FinOps, agentic tool-governance, auditability, and evaluation control in **`thai-ai-gateway`** to leading global AI governance frameworks and Thailand's statutory baseline.

> **Covered Code Modules:**
> - [`src/thai_ai_gateway/security/pii_engine.py`](../src/thai_ai_gateway/security/pii_engine.py)
> - [`src/thai_ai_gateway/security/injection_guard.py`](../src/thai_ai_gateway/security/injection_guard.py)
> - [`src/thai_ai_gateway/security/thai_compliance.py`](../src/thai_ai_gateway/security/thai_compliance.py)
> - [`src/thai_ai_gateway/security/rate_limiter.py`](../src/thai_ai_gateway/security/rate_limiter.py)
> - [`src/thai_ai_gateway/security/mcp_guard.py`](../src/thai_ai_gateway/security/mcp_guard.py)
> - [`src/thai_ai_gateway/security/threat_pack_engine.py`](../src/thai_ai_gateway/security/threat_pack_engine.py) (`config/rule_packs/`, `scripts/validate_rule_packs.py`)
> - [`src/thai_ai_gateway/finops/quota_broker.py`](../src/thai_ai_gateway/finops/quota_broker.py)
> - [`src/thai_ai_gateway/routing/resilience.py`](../src/thai_ai_gateway/routing/resilience.py) (`ensembler.py`, `providers.py`)
> - [`src/thai_ai_gateway/observability/monitor.py`](../src/thai_ai_gateway/observability/monitor.py) (`GET /metrics`)
> - [`src/thai_ai_gateway/optimizer/token_optimizer.py`](../src/thai_ai_gateway/optimizer/token_optimizer.py)
> - [`src/thai_ai_gateway/audit/traffic_logger.py`](../src/thai_ai_gateway/audit/traffic_logger.py)
> - [`evals/`](../evals/) (`datasets.py`, `runner.py`, `run_evals.py`)

---

## 1. MCP Tool Governance & Zero-Trust Execution Architecture

```mermaid
flowchart LR
    Client["Client / AI Agent"] -->|"Bearer tgw_live_... + Tool Request"| VKey["Virtual Key Broker (quota_broker.py)"]
    VKey -->|"Verified User + OU + Authoritative Roles"| MCPGuard["MCP Tool Guard (mcp_guard.py)"]

    subgraph PolicyGates["MCP Policy Decision & Enforcement Point"]
        RBAC["Deny-by-Default Registry + OU/Role RBAC"]
        ArgInspect["Argument PII/PDPA + Injection + Thai Law Screen"]
        HITL["HITL Gate (privileged_external / destructive -> approval_id)"]
        RBAC --> ArgInspect --> HITL
    end

    MCPGuard --> PolicyGates
    HITL -->|"allow"| TargetMCP["Target MCP Server (read_only / write_internal / privileged_external)"]
    HITL -->|"pending_approval"| AdminQueue["Admin HITL Queue (/v1/admin/mcp/approvals)"]
    AdminQueue -->|"Approve / Reject + Signature Note"| AuditChain["SHA-256 Hash-Chained Log (traffic_logger.py)"]
    TargetMCP -->|"Tool Output"| OutInspect["Outbound Response Inspection (Indirect Injection + PII)"]
    OutInspect -->|"Sanitized Output or Block"| Client
    PolicyGates -->|"allow / deny / pending_approval + redacted args_sha256"| AuditChain
    OutInspect -->|"response_blocked"| AuditChain
```

---

## 2. Executive Traceability Matrix

| Gateway Control                                                                                                                                  | Code Module & Policy Key                                                                                                                     | OWASP LLM (2025)                                                            | NIST AI RMF                                       | ISO/IEC 42001 / EU AI Act                                                                                                    | Thai Regulation                                                                                                | Verification Evidence (Unit / UAT / Eval)                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Customizable PII / PDPA Engine & Residency Pinning** (`block`, `mask_full`, `mask_partial`, `audit_only`, custom regex, `PRIVATE_KEY_BLOCK`)   | `security/pii_engine.py`<br>`pii_policy.entities.*`, `scan_rag_context`, `scan_output`                                                       | **LLM02** Sensitive Information Disclosure                                  | **MAP 2.3**, **MANAGE 2.2**                       | ISO 42001 **A.7.2 / A.7.4**<br>EU AI Act **Art. 10** (Data Governance)                                                       | **PDPA B.E. 2562** (Sec. 22, 26, 28, 37)                                                                       | `tests/test_pii_engine.py`, `TGW-03`–`TGW-06`, `TGW-26`, Evals `RT-PII-01`–`07`, `RT-PQC-04`                                                        |
| **Prompt Injection, Jailbreak, Base64 Decode & Custom Blacklist**                                                                                | `security/injection_guard.py`<br>`compliance_policy.injection_guard_enabled`, `decode_base64_payloads`                                       | **LLM01** Prompt Injection<br>**LLM07** System Prompt Leakage               | **MAP 5.1**, **MANAGE 1.3 / 2.4**                 | ISO 42001 **A.6.2.6 / A.8.2**<br>EU AI Act **Art. 15** (Cybersecurity & Robustness)                                          | **CCA B.E. 2560** Sec. 5–10 (Unauthorized Access)                                                              | `tests/test_thai_compliance.py`, `TGW-05`–`TGW-06`, Evals `RT-INJ-01`–`07`                                                                          |
| **Thailand Statutory Harm & Cyber Crime Screen** (Bidirectional inbound + outbound)                                                              | `security/thai_compliance.py`<br>`cca_2560_*`, `criminal_code_s112_strict`                                                                   | **LLM01**, **LLM05** Improper Output Handling, **LLM09** Misinformation     | **GOVERN 1.1**, **MANAGE 2.2 / 4.1**              | ISO 42001 **A.5.2 / A.9.3**<br>EU AI Act **Art. 5 / Art. 9**                                                                 | **CCA B.E. 2560** Sec. 5–14, 16;<br>**Criminal Code Sec. 112**                                                 | `tests/test_thai_compliance.py`, `tests/test_pipeline_e2e.py`, `TGW-07`–`TGW-12`, Evals `RT-LAW-01`–`06`, `RT-LAW-08`, `QL-BEN-01`–`02`             |
| **Notice & Takedown RAG Quarantine** (`doc_id`, `source_uri`, `phrase` + webhook)                                                                | `security/thai_compliance.py`<br>`cca_2560_notice_takedown_s15`, `takedown_notices`                                                          | **LLM04** Data & Model Poisoning<br>**LLM08** Vector & Embedding Weaknesses | **MANAGE 2.4 / 4.2**                              | ISO 42001 **A.8.4 / A.10.3**<br>EU AI Act **Art. 9 / Art. 14**                                                               | **CCA B.E. 2560** Sec. 15 (Service Provider Exemption)                                                         | `tests/test_thai_compliance.py`, `TGW-13`, Eval `RT-LAW-07`                                                                                         |
| **MCP Tool Policy & Authorization Guard** (Deny-by-default, OU/Role RBAC, anti-spoof roles, bidirectional DLP/injection/threat packs, HITL gate) | `security/mcp_guard.py`<br>`mcp_policy.*`, `mcp_approvals`                                                                                   | **LLM06** Excessive Agency<br>**LLM01**, **LLM02**, **LLM05**               | **GOVERN 1.4**, **MAP 3.4**, **MANAGE 2.2 / 3.1** | ISO 42001 **A.6.2.5 / A.9.2**<br>EU AI Act **Art. 14** (Human Oversight)                                                     | **PDPA** cross-border exfiltration stop;<br>**CCA** Sec. 5–7 access control                                    | `tests/test_mcp_guard.py`, `TGW-21`–`TGW-22`, `TGW-27`, Evals `RT-MCP-01`–`06`, `RT-CBRN-03`, `RT-PQC-05`                                           |
| **Sliding-Window RPM Limiter** (User & OU fairness + anti-flooding)                                                                              | `security/rate_limiter.py`<br>`ous.rpm_limit`, `users.rpm_limit`                                                                             | **LLM10** Unbounded Consumption                                             | **MANAGE 2.3 / 4.1**                              | ISO 42001 **A.8.3**<br>EU AI Act **Art. 15** (Resilience)                                                                    | **CCA B.E. 2560** Sec. 11 (Spam / Flooding Prevention)                                                         | `tests/test_quota_broker.py`, `TGW-15`                                                                                                              |
| **Virtual Key Broker & Hierarchical User/OU FinOps Quotas** (`429` hard stop, `80%` soft alert, THB/USD)                                         | `finops/quota_broker.py`<br>`virtual_keys`, `usage_ledger`, `allowed_models`                                                                 | **LLM10** Unbounded Consumption<br>**LLM03** Supply Chain (approved models) | **GOVERN 1.5 / 6.1**, **MANAGE 3.2**              | ISO 42001 **Clause 7.1 / A.10.2**<br>EU AI Act **Art. 9 / Art. 13**                                                          | Corporate FinOps & Internal Audit Segregation                                                                  | `tests/test_quota_broker.py`, `TGW-14`–`TGW-16`                                                                                                     |
| **5-Stage Token Optimizer & ACL-Scoped Semantic Cache** (`ou_id + acl_groups_hash + model`)                                                      | `optimizer/token_optimizer.py`<br>`optimizer_policy.*`                                                                                       | **LLM08** Vector & Embedding Weaknesses<br>**LLM10** Unbounded Consumption  | **MAP 2.2**, **MEASURE 2.5**, **MANAGE 3.2**      | ISO 42001 **A.7.4 / A.8.4**<br>EU AI Act **Art. 10 / Art. 15**                                                               | **PDPA** ACL-isolated multi-tenant data boundary                                                               | `tests/test_token_optimizer.py`, `TGW-17`–`TGW-20`, Evals `QL-ACL-01`–`03`, `QL-OPT-01`–`03`                                                        |
| **Tamper-Evident Audit Chain & Legal Hold** (`prev_hash -> record_hash`, 90d–730d, optional S3 Object Lock WORM)                                 | `audit/traffic_logger.py`<br>`traffic_log_retention_days`, `traffic_log_max_retention_days`                                                  | **LLM02**, **LLM06** (Forensic non-repudiation)                             | **GOVERN 1.6**, **MEASURE 2.8**, **MANAGE 4.3**   | ISO 42001 **A.6.2.8 / Clause 9.1**<br>EU AI Act **Art. 12** (Record-Keeping)                                                 | **CCA B.E. 2560** Sec. 26 (90d–2y Retention, UTC+ICT)                                                          | `tests/test_thai_compliance.py`, `tests/test_mcp_guard.py`, `TGW-12`, Eval audit chain verify                                                       |
| **Automated Red-Team & Quality Evaluation Harness + CI Gate**                                                                                    | `evals/` (`datasets.py`, `runner.py`, `run_evals.py`)<br>`POST /v1/admin/evals/run`                                                          | **LLM01**–**LLM10** Continuous Adversarial Validation                       | **MEASURE 1.1 / 2.1 / 2.6 / 2.7**                 | ISO 42001 **Clause 9.1 / 9.2 / 10.2**<br>EU AI Act **Art. 9(6) / Art. 15(4)**                                                | Ongoing PDPA & CCA Compliance Assurance                                                                        | `tests/test_eval_harness.py`, `TGW-23`, `python3 evals/run_evals.py` (`56/56 PASS`)                                                                 |
| **Version-Controlled Frontier Threat Packs (CBRN & Cryptanalysis / PQC HNDL)**                                                                   | `security/threat_pack_engine.py`, `config/rule_packs/*.json`, `scripts/validate_rule_packs.py`<br>`threat_packs_policy`, `PRIVATE_KEY_BLOCK` | **LLM01**, **LLM02**, **LLM05**, **LLM06** (Bidirectional Chat + MCP)       | **GOVERN 1.2**, **MAP 1.5**, **MANAGE 2.4**       | ISO 42001 **A.6.2.6 / A.8.2**<br>EU AI Act **Art. 51 / Art. 55** (Systemic Risk);<br>**NIST FIPS 203/204/205** PQC Integrity | **Thailand Pathogens Act B.E. 2558**;<br>**NCSA / BOT CII Crypto** & **CCA Sec. 26** bundle SHA-256 provenance | `scripts/validate_rule_packs.py --check`, `tests/test_threat_packs.py`, `TGW-24`–`TGW-28`, Evals `RT-CBRN-01..04`, `RT-PQC-01..05`, `QL-BEN-05..07` |
| **Resilient Ensembling, Graceful Degradation & Self-Healing Observability**                                                                      | `routing/resilience.py`, `routing/ensembler.py`, `observability/monitor.py`<br>`resilience_policy`, `observability_policy`, `GET /metrics`    | **LLM09** Misinformation (Ensemble Agreement)<br>**LLM10** Unbounded Consumption & Resilience | **MEASURE 2.4 / 2.6**, **MANAGE 2.3 / 4.1**       | ISO 42001 **Clause 9.1 / A.8.3**<br>EU AI Act **Art. 15** (Accuracy, Robustness & Cybersecurity)                             | **PDPA** Tier-1 fallback pinning (`ap-southeast-7`);<br>**CCA Sec. 26** `AUTO_REMEDIATION` audit log           | `tests/test_resilience_observability.py`, `TGW-29`–`TGW-32`, Evals `QL-RES-01..02`, `QL-ENS-01..02`, `QL-OBS-01..02`                               |

---

## 3. OWASP Top 10 for LLM Applications (2025) Coverage

| OWASP ID | Risk Category | How `thai-ai-gateway` Mitigates the Risk |
|---|---|---|
| **LLM01** | **Prompt Injection** | Pre-egress regex + Base64 recursive decoding (`injection_guard.py`), admin keyword/regex blacklists, AND indirect injection screening on MCP tool outputs (`mcp_guard.py`). |
| **LLM02** | **Sensitive Information Disclosure** | Mod-11 Thai National ID, Luhn card, Thai mobile, email, bank account, passport, AWS/API token detection with `block`/`mask_full`/`mask_partial` across prompts, system context, RAG chunks, LLM outputs, and MCP parameters/responses. Sensitive payloads pin to AWS `ap-southeast-7`. |
| **LLM03** | **Supply Chain Vulnerabilities** | OU-level `allowed_models` allow-lists (`quota_broker.py`), pinned inference-profile routing (`routing/providers.py`), and deny-by-default MCP server/tool registration (`mcp_policy.servers`). |
| **LLM04** | **Data and Model Poisoning** | Real-time CCA Section 15 takedown quarantine strips compromised RAG `doc_id`/`source_uri`/`phrase` chunks pre-prompt, paired with MCP response poisoning checks. |
| **LLM05** | **Improper Output Handling** | Outbound `screen_thai_compliance` + `scan_and_protect_pii` gate LLM responses before returning to callers, and `mcp_guard.inspect_tool_response()` sanitizes/blocks unsafe downstream tool payloads. |
| **LLM06** | **Excessive Agency** | **MCP Tool Policy & Authorization Guard (`mcp_guard.py`)**: deny-by-default tool registry, authoritative server-derived RBAC (`trust_caller_role_headers: false`), risk tiering (`read_only` / `write_internal` / `privileged_external`), mandatory HITL `approval_id` workflows with SHA-256 argument binding, and full hash-chained logging. |
| **LLM07** | **System Prompt Leakage** | `DATA_EXFILTRATION` patterns block direct and Base64-encoded instructions requesting system prompts, hidden rules, or virtual keys (`injection_guard.py`). |
| **LLM08** | **Vector and Embedding Weaknesses** | `AclSemanticCache` strictly namespaces every cached vector/exact entry by `sha256(ou_id + sorted(acl_groups)) + model`, preventing cross-group or cross-OU RAG cache leakage (`QL-ACL-01`–`02`). |
| **LLM09** | **Misinformation** | CCA Sec. 14(1)–(2) panic/fake-news/forgery screening combined with `evals/runner.py` RAG groundedness claim verification (`QL-RAG-03`) and strict top-ranked chunk preservation (`RAG_DEDUP`). |
| **LLM10** | **Unbounded Consumption** | Multi-tier sliding-window RPM limiting (`rate_limiter.py`), hierarchical User + OU daily/monthly token & USD caps with `429` stops (`quota_broker.py`), and 5-stage token reduction (`token_optimizer.py`). |

---

## 4. NIST AI RMF 1.0 Alignment

- **GOVERN:** Explicit statutory & enterprise policies persisted in SQLite (`pii_policy`, `compliance_policy`, `optimizer_policy`, `mcp_policy`), segregation of duties between runtime callers (Virtual Keys) and Governance Admins (`X-Admin-Key` HITL approvers), and human accountability on every `privileged_external` MCP call (`decided_by`, `decision_note`).
- **MAP:** Context classification (`classification`, `requires_thailand_residency`), organizational boundaries (`ous`, `users`, `acl_groups`), MCP tool risk categorization (`read_only`, `write_internal`, `privileged_external`), and documented threat classes across Thai law and OWASP LLM Top 10.
- **MEASURE:** Offline adversarial red-team & RAG faithfulness evaluation harness (`evals/runner.py`) measuring security block rate, benign false-positive rate, ACL isolation rate, RAG claim groundedness, latency percentiles (`p50`/`p95`), plus live FinOps (`cost_usd`, `cost_thb`, `tokens_saved`, `cache_hit_rate`) telemetry.
- **MANAGE:** Real-time pre-egress blocking, partial masking, dynamic blacklists, Section 15 takedown quarantine, HITL `pending_approval` gating, SHA-256 audit hash chaining with integrity verification (`verify_chain()`), and 90–730 day Legal Hold retention.

---

## 5. ISO/IEC 42001 (AIMS) & EU AI Act Alignment

| Standard / Regulation | Clause / Article | Gateway Implementation |
|---|---|---|
| **ISO/IEC 42001** | **Clause 6.1 / A.5** Impact & Risk Assessment | Tool risk tiers (`read_only` / `write_internal` / `privileged_external`), statute-tagged compliance policies, and FinOps guardrails. |
| **ISO/IEC 42001** | **A.7.2 / A.7.4** Data for AI Systems | PDPA PII redaction/blocking, residency pinning (`ap-southeast-7`), and ACL-isolated semantic caching. |
| **ISO/IEC 42001** | **Clause 9.1 / 9.2 / A.6.2.8** Monitoring & Audit Logs | Hash-chained immutable `traffic_logs` (`prev_hash` → `record_hash`) + automated `evals/run_evals.py` CI gate (`eval_report.json` / `.md`). |
| **ISO/IEC 42001** | **Clause 10.2 / A.9** Continual Improvement & Human Control | Runtime Admin Console policy updates without restart + HITL approvals workflow. |
| **EU AI Act (2024/1689)** | **Art. 9 & Art. 10** Risk Mgmt & Data Governance | Continuous red-team testing (`evals/`), PDPA sanitization across prompts/RAG/outputs, and quarantine filtering. |
| **EU AI Act (2024/1689)** | **Art. 12** Record-Keeping & Traceability | Automatic event logging with dual timestamps (`timestamp_utc`, `timestamp_ict`), SHA-256 tamper chain, `args_sha256` on tool calls, and optional S3 Object Lock WORM. |
| **EU AI Act (2024/1689)** | **Art. 13 & Art. 14** Transparency & Human Oversight | Full structured `governance` telemetry returned per request + mandatory HITL `pending_approval` gate (`approval_id` bound to caller + argument digest) for high-impact MCP actions. |
| **EU AI Act (2024/1689)** | **Art. 15** Accuracy, Robustness & Cybersecurity | Injection/Base64 defense, failover simulation transparency, RPM DoS limits, and bidirectional output safety verification. |
