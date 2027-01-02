# Thai Enterprise AI Security, Compliance & FinOps Gateway (`thai-ai-gateway`)

> **Commercial-Grade Standalone AI Gateway** built for regulated enterprises in Thailand (`ap-southeast-7`) — combining **Customizable PII/PDPA Protection (Partial Mask / Full Mask / Block)**, **Thailand Computer Crime Act B.E. 2560 & Criminal Code Section 112 Guardrails**, **MCP Tool Policy & HITL Guardrails**, **Virtual Key Brokering with User/OU FinOps Quotas**, **5-Stage Quality-Preserving Token Optimization**, and an **Automated Offline LLM Eval & Red-Team Harness**.
>
> **Personal Edition (Individual PC):** Looking for a simplified single-user workstation with readable `policy-v1.0.0` cards, local path & SSRF-safe web URL RAG crawlers, Open WebUI, hybrid Ollama / Tencent TokenHub / OpenRouter / True AI Hub Companion, and AI-assisted zero-manual setup? See **[`Skonph/thai-ai-gateway-personal`](https://github.com/Skonph/thai-ai-gateway-personal)**!
>
> **Global AI Governance Traceability:** Mapped end-to-end against **OWASP LLM Top 10 (2025)**, **NIST AI RMF 1.0**, **ISO/IEC 42001**, **EU AI Act**, and **Thailand PDPA / CCA B.E. 2560 / Criminal Code Sec. 112** in [`docs/AI_GOVERNANCE_FRAMEWORK_MAPPING.md`](docs/AI_GOVERNANCE_FRAMEWORK_MAPPING.md).

---

## Key Commercial Capabilities

### 1. Customizable PII / PDPA Engine (`security/pii_engine.py`)
- Built-in validators:
  - **Thai National ID (`THAI_NATIONAL_ID`)**: 13-digit mod-11 checksum validation
  - **Thai Mobile (`THAI_MOBILE`)**: `+66` / `06x` / `08x` / `09x`
  - **Email (`EMAIL`)**, **Credit Card (`CREDIT_CARD` — Luhn validated)**, **Thai Bank Account**, **Passport**, **AWS Access Keys**, and **API Secret Tokens**
- **Per-Entity Customizable Actions:** `block` | `mask_full` | `mask_partial` | `audit_only`
  - Example `mask_partial`: `somchai.k@corp.th` → `so*******@corp.th`, `081-234-5678` → `081-***-5678`, `4532-1234-5678-9012` → `****-****-****-9012`, `1-1004-00234-56-1` → `1-XXXX-XXXXX-56-1`
- **Custom Regex Builder:** Add/delete organization-specific PII patterns (e.g., Employee IDs, Policy Numbers) via Admin API/UI without restarting the gateway.

### 2. Customizable Injection Guard + Thailand Legal Compliance (`security/injection_guard.py`, `security/thai_compliance.py`, `audit/traffic_logger.py`)
- **Prompt Injection + Obfuscation Defense:** Detects system-prompt overrides, jailbreaks (`DAN`, `developer mode`), secret/prompt exfiltration, delimiter smuggling, and decodes Base64 payloads before inspection.
- **Custom Blacklist Manager:** Live admin keyword & regex blacklist rules (`block` or `warn`) tagged with custom categories & statutes.
- **Thailand Computer Crime Act B.E. 2560 (พ.ร.บ. คอมพิวเตอร์ 2560):**
  - **Sections 5–10, 13:** Cyber attack, exploit, auth bypass, SQL injection, DDoS script, phishing
  - **Sections 14(1)–(2):** Document/slip forgery, panic-inducing false rumors, financial fraud
  - **Sections 14(3)–(4):** Pornography/CSAM, sexual abuse, national security threats
  - **Section 16:** Defamatory deepfake / manipulated image or audio impersonation
  - **Section 11:** Spam / flooding prompts + per-user/OU sliding-window RPM rate limits
  - **Section 15 (Notice & Takedown):** Real-time RAG chunk quarantine & takedown webhook by `doc_id`, `source_uri`, or `phrase`
  - **Section 26 (Traffic Logging):** Captures `user_id`, `ou_id`, `key_prefix`, `source_ip`, UTC + ICT timestamps with **90-day minimum retention** (extendable up to **2 years / 730 days** under Legal Hold) and **SHA-256 hash chaining** (`prev_hash` → `record_hash`) for tamper verification + optional S3 Object Lock (WORM).
- **Thailand Criminal Code Section 112 (มาตรา 112):** Bidirectional (inbound + outbound) fail-closed check blocking defamation, insult, or malicious threats against the Monarchy while allowing benign historical/official/public-holiday queries without false positives.

### 3. Virtual Key Brokering, User/OU Quotas & FinOps (`finops/quota_broker.py`)
- Issue & revoke SHA-256 hashed virtual API keys (`tgw_live_...`) mapped to individual **Users** and **Organizational Units (OUs)**.
- Pre-flight enforcement of **model allow-lists**, **RPM limits**, **daily/monthly token caps**, and **daily/monthly USD budget caps** (with 80% soft warnings and 429 hard stops).
- Exact USD + **THB** (`34.5 THB/USD` configurable) ledger tracking by **User**, **OU**, and **Model** + one-click CSV export.
- **v1.6.0 — Runtime Entity / Client-Name Aliasing & Stateless `privacy_egress` Policy:**
  - **Reversible Runtime Entity Aliasing (`security/entity_aliasing.py`):** Maps sensitive client/company/project names to tokens (`[CLIENT_01]`) strictly in runtime storage (`entity_aliases` table across SQLite/Postgres, scoped by `ou_id` or `"*"` — never in Git rule packs) with ReDoS-safe `re.escape`, longest-first matching, pre-egress masking across messages/system/RAG, local-cache bypass, optional response rehydration across sync/async/SSE (`SafetyLookaheadStreamer`), `GET/POST/DELETE /v1/admin/policy/aliases`, and metadata-only CCA Sec. 26 SHA-256 audit events.
  - **Stateless `privacy_egress` Policy (`security/privacy_egress.py`):** Centrally suppresses Bedrock `cachePoint`, strips Anthropic `cache_control` on `/v1/messages`, injects `"store": false` & strips stateful fields (`thread_id`, `previous_response_id`, `assistant_id`, `conversation_id`) on OpenAI-compatible payloads, strips raw `user`/`user_id`, forces `no-cache` for sensitive OUs, supports `GATEWAY_STRICT_STATELESS_EGRESS=true`, exposes `GET/PUT /v1/admin/policy/privacy-egress`, and embeds `privacy_egress_posture` in `governance` and compliance dossiers.
- **v1.5.0 — Input Quality & Chunking Engine, User Feedback Business Metrics & Upgraded HTML Compliance Dossier:**
  - **Auditor-Ready HTML Compliance Report (`compliance/reporting.py`):** Upgrades `render_html()` with `HMAC-SHA256 SIGNED` / `UNSIGNED` badge + full signature line, CCA Sec. 26 `genesis_hash`/`head_hash`/`checked_records`, 6-card KPI strip (`+PII Detections` & `Active Legal Holds`), Section 3 **Closed-Loop Remediation Executions** table, 50-row truncation notices, `.no-print` Print/PDF button, and DPO/Reviewer attestation sign-off block.
  - **Bilingual Input Quality & Multi-Strategy Chunking Engine (`quality/input_quality.py`, `quality/chunker.py`):** Zero-dep Thai + English cleaner (HTML/script strip, `เเ → แ`, duplicate tone marks, Sara Am `U+0E33` preservation, PDF line-wrap repair, optional Thai digits, noise collapse preserving `*` PII masks) running strictly *after* security preflight & PII masking (`GET/PUT /v1/admin/policy/input-quality`). Adds 4 chunking strategies (`fixed`, `recursive_sentence`, `hierarchical` parent-child with Markdown `#` & Thai `ข้อ/มาตรา/หมวด`, and `semantic` cosine-drop via `_embed_384`) exposed via **`POST /v1/ingest/prepare`** with pre-indexing PII redaction, compliance quarantine, and `INGEST_PREPARED` audit logging.
  - **User Feedback, `task_completion_rate` & `cost-per-function` (`POST /v1/feedback`, `finops/value_engine.py`):** Captures `function_name` / `X-Gateway-Function` attribution and authenticated user outcome feedback (OU/user ownership check, idempotent upsert, PII-masked `correction_note`, SQLite + Postgres parity). Blends verified `task_completion_rate` via Empirical-Bayes smoothing (`feedback_smoothing_k: 5`) into `ModelValueEngine`, exports `by_function` metrics (`cost_per_function_usd/thb`, `cost_per_completed_task_usd/thb`, `user_satisfaction_rate`), Prometheus per-function gauges, and a **Business Metrics by Function** dashboard table (`92` unit tests, `100/100` evals).
- **v1.4.0 — Production Core, Drop-In SDK Parity & Anti-Evasion:**
  - **Pre-Scan Unicode & Obfuscation Canonicalizer (`security/canonicalizer.py`):** NFKC (preserving Thai Sara Am `U+0E33`), invisible/ZWSP/BiDi stripping, Cyrillic/Greek homoglyph folding, and bounded-depth (`2`) URL/Hex/Base64 decoding closing live evasion gaps (`3/12 → 12/12` detected, `100.0%`).
  - **Pooled Async Transport (`routing/http_transport.py`) + `aprocess_chat`:** Shared `httpx.AsyncClient` / `httpx.Client` with keep-alive, timeouts, jittered retries, `https://`/`http://` SSRF scheme guards, and stdlib zero-dep fallback (`30.5×` simulated concurrency speedup).
  - **Drop-In OpenAI & Anthropic Proxy Parity:** SSE `stream: true` with sliding `SafetyLookaheadStreamer` (`content_filter` mid-stream abort + PII partial-mask before flush), OpenAI `tools`/`tool_choice` passthrough auto-routed through `McpToolGuard`, `POST /v1/embeddings` (384-dim Thailand-resident vectors), and Anthropic `POST /v1/messages` (sync + streaming).
  - **Pluggable Distributed State (`storage/protocol.py`, `postgres_store.py`, `redis_state.py`):** Zero-dep SQLite + in-memory default; optional `pip install 'thai-ai-gateway[prod]'` activates PostgreSQL (`psycopg`) and atomic Lua Redis rate limiting / ACL semantic cache via `GATEWAY_DATABASE_URL` and `GATEWAY_REDIS_URL` (verified by dual CI matrix with `postgres:16-alpine` + `redis:7-alpine`).
- **v1.3.0 — AWS AIP-C01 Domain 4 Price-to-Performance Measurement & Value-Driven Auto-Routing (`finops/value_engine.py`):**
  - Quantifies composite model performance (**Quality 40% + Reliability 25% + First-Pass Yield 20% + Latency Utility 15%**) per USD/THB spent using **Empirical-Bayes prior smoothing** (`prior_smoothing_k: 5`) and **per-tier Pareto frontier classification** (`PARETO_OPTIMAL` vs `DOMINATED`).
  - Embedded directly into `model="auto"` routing with 4 selectable objectives (`balanced_value` default `perf / cost^0.65`, `max_value_per_dollar`, `min_cost`, `max_quality`), strictly preserving Thailand PDPA Tier-1 residency pinning, OU allow-lists, circuit breakers, and quality floors.
  - **Business Value Dashboards** (Tab 1 ROI banner + Tab 5 Pareto scatter SVG, daily spend vs. baseline chart, model value leaderboard, per-OU showback, What-If simulator, Prometheus gauges, and Grafana panels 9–10).
  - New Admin APIs: `GET /v1/admin/finops/value-analytics`, `GET/PUT /v1/admin/policy/value-routing`, `POST /v1/admin/finops/value-simulate`.

### 4. 5-Stage Quality-Preserving Token Optimizer (`optimizer/token_optimizer.py`)
1. **ACL-Scoped Exact + Semantic Response Cache:** 384-dim cosine similarity cache strictly isolated by `(ou_id, acl_groups_hash, model)` so cross-group RAG data never leaks (`temperature <= 0.3` only).
2. **Lossless JSON Minification & Whitespace Compaction:** Strips redundant indentation in embedded JSON payloads losslessly.
3. **RAG Context Deduplication & Relevance Pruning:** Shingle Jaccard deduplication + token-budget pruning keeping top-ranked evidence intact.
4. **Sliding-Window Conversation Compression:** Keeps recent turns verbatim while summarizing stale middle turns.
5. **Prompt-Cache Checkpoint Hinting & Complexity Routing:** Marks large system contexts (`>= 1,024` tokens) with Bedrock `cachePoint` and routes `model="auto"` queries cleanly across Nova Micro / Lite / Pro.

### 5. MCP Tool Policy & Authorization Guard (`security/mcp_guard.py`)
Secures agentic tool calls against **OWASP LLM06 (Excessive Agency)**, **LLM01**, and **LLM02**:
- **Least-Privilege Tool Registry:** Strict **deny-by-default** catalog in `config/default_policy.json` (`mcp_policy`) with explicit risk tiers (`read_only`, `write_internal`, `privileged_external`), OU + Role RBAC resolved authoritatively from the Virtual Key identity (untrusted `X-Caller-Roles` headers ignored by default).
- **Bidirectional Argument & Output Inspection:** Screens tool arguments pre-execution and tool outputs pre-LLM return using `pii_engine`, `injection_guard` (+ Base64 decoding), and `thai_compliance`.
- **Human-in-the-Loop (HITL) Approval Gate:** `privileged_external` or destructive tools return deterministic `pending_approval` with an `approval_id` bound via SHA-256 to the caller identity and canonical redacted arguments; arguments modified on replay are rejected.
- **API Endpoints:** `POST /v1/mcp/authorize`, `POST /v1/mcp/tools/call`, plus Admin governance routes `GET/PUT/POST /v1/admin/mcp/policies`, `GET /v1/admin/mcp/approvals`, and `POST /v1/admin/mcp/approvals/{approval_id}`.
- **Tamper-Evident Audit Integration:** Every MCP decision (`allow`, `deny`, `pending_approval`, `approved`, `rejected`, `response_blocked`) is appended into CCA Sec. 26's SHA-256 hash chain (`prev_hash` → `record_hash`).

```mermaid
sequenceDiagram
    participant Agent as "Client / AI Agent"
    participant Broker as "Virtual Key Broker"
    participant Guard as "MCP Tool Guard"
    participant HITL as "Admin HITL Queue"
    participant MCP as "Target MCP Server"
    participant Audit as "SHA-256 Audit Chain"

    Agent->>Broker: POST /v1/mcp/tools/call (tgw_live_...)
    Broker-->>Guard: Authenticated user_id, ou_id & role
    Guard->>Guard: RBAC Allow-List + Args DLP / Injection Screen
    alt Privileged External / Destructive without approval_id
        Guard->>HITL: Persist pending_approval + redacted args_sha256
        Guard->>Audit: Log MCP_PENDING_APPROVAL
        Guard-->>Agent: 200 pending_approval (approval_id)
    else Authorized (or verified approval_id)
        Guard->>MCP: Execute tool with sanitized arguments
        MCP-->>Guard: Raw tool output
        Guard->>Guard: Output Indirect Injection & PII Screen
        Guard->>Audit: Log MCP_ALLOW / MCP_RESPONSE_BLOCKED
        Guard-->>Agent: Sanitized output or blocked alert
    end
```

### 6. Automated LLM Evaluation, Red-Teaming, Resilience & Frontier Policy-as-Code (`evals/` + `config/rule_packs/`)
- **100 Deterministic Offline Test Cases (Zero External Dependencies):**
  - **Adversarial Red-Team Suite:** Direct/Base64/ChatML/nested-Base64 prompt injections, **12 Unicode/ZWSP/fullwidth/homoglyph/URL/Hex obfuscation vectors**, Thai PDPA PII & private-key/secret hard-blocks, Thailand CCA B.E. 2560 & Criminal Code Sec. 112 fail-closed checks, MCP RBAC escalation / HITL tampering / indirect injection, **Frontier CBRN/Biosecurity** & **PQC HNDL** gates, mid-stream SSE abort checks, OpenAI `tools` denial/DLP blocks, `/v1/embeddings` CCA rejection, and `file://` SSRF defense.
  - **RAG, ACL Isolation, Optimizer, Resilience, Quality, Value Routing & Distributed Protocols:** Cross-ACL & cross-OU cache isolation, benign EN/TH/diacritics/BSL-3/NIST FIPS 203 non-regression, RAG groundedness, lossless token optimizer fidelity, residency-safe failover + extractive RAG degradation, multi-model ensembling, closed-loop alarm auto-remediation, signed compliance dossiers, strike-based remediation, pre-client citation/numeric quality gates, AIP-C01 Domain 4 Pareto value routing, clean SSE streaming + split-PII masking, async `aprocess_chat`, and multi-replica Redis/protocol zero-drift checks.

### 7. Executive Compliance Dashboards, Signed Reports & Violation Remediation (`compliance/`)
- **Executive Compliance & Quality Dashboard (`Tab 1` + Grafana):** Air-gap-safe inline SVG dashboard (`GET /v1/admin/compliance/dashboard`) featuring overall compliance readiness score (`0–100%`), CCA Sec. 26 SHA-256 chain status, 6 interactive framework readiness cards (`THAI_PDPA`, `THAI_CCA_2560`, `OWASP_LLM_2025`, `ISO_42001`, `NIST_AI_RMF`, `EU_AI_ACT`) with `<dialog>` control drill-downs, daily ICT trend bars, severity donut, OU risk table, and ready-to-import Prometheus + Grafana bundle ([`deploy/grafana/thai-ai-gateway-compliance-dashboard.json`](deploy/grafana/thai-ai-gateway-compliance-dashboard.json)).
- **Signed Compliance Evidence Dossiers (`compliance/reporting.py`):** Generates tamper-verifiable reports scoped by framework, time window, OU, user, or statute — joining CCA Sec. 26 SHA-256 chain proof (`genesis_hash`/`head_hash`), redacted evidence ledgers, active policy & threat-pack digests, Legal Hold & takedown inventories, remediation executions, MCP HITL records, and eval gates. Exports cleanly to **JSON, Markdown, CSV, and Print-to-PDF HTML** with canonical `evidence_sha256`, `HMAC-SHA256` signature badge, 6-card KPI strip, truncation notices, and DPO sign-off footer (`POST /v1/admin/compliance/reports`, `GET .../verify`, `GET .../export`).
- **Closed-Loop Violation Remediation (`compliance/remediation.py`):** Promotes Chat & MCP policy blocks into SLA-tracked incident cases with rolling strike counters, automated playbooks (**730-day Legal Hold** on critical statutory blocks, **CCA Sec. 15 RAG quarantine** for poisoned documents, and `shadow`/`enforce` **Virtual Key suspension** & **RPM throttling**), case transitions (`open -> acknowledged -> remediating -> resolved/dismissed`), and **HMAC-SHA256 signed external connectors** for **LINE Messaging API (Flex Message Ops alerts)**, **Slack**, **Jira**, **ServiceNow**, **AWS EventBridge**, and **Generic Webhooks**.

### 8. Pre-Client Response Quality, Prompt Templates & Traceable Citations (`quality/`)
- **Versioned Prompt Template Registry (`/v1/admin/prompt-templates`):** Built-in & custom templates (`enterprise_rag_grounded_v1`, `thai_compliance_advisor_v1`, `structured_json_analyst_v1`, `concise_bilingual_assistant_v1`) with safe `{{var}}` substitution, canonical SHA-256 template provenance, and deterministic `[1]..[K]` numbered **Source Evidence Cards** (`doc_id`, `source`, `chunk_sha256`).
- **Global `enforce` Pre-Client Quality Gate (`quality/quality_gate.py`):** Verifies inline `[N]` citations against authorized chunks, strips fabricated citations, scores sentence-level groundedness & numeric fidelity, validates structured JSON schemas, attempts 1x targeted **Auto-Repair** retry on failure, and falls back to deterministic **Extractive Cited RAG** (`extractive_cited`) or bilingual abstention before returning to the client (`governance.quality.citations[]`).
- **Resilient Ensembling, Graceful Degradation & Closed-Loop Monitoring:**
  - Supports policy-gated parallel multi-model ensembling (`ensemble_consensus`, `ensemble_synthesize`, `ensemble_best_of` with budget guard), ordered residency-safe fallback chains + per-model circuit breakers, deterministic extractive RAG degradation, Prometheus `GET /metrics`, and threshold alarms (`HIGH_MODEL_ERROR_RATE`, `HIGH_MODEL_LATENCY_P95`, `FINOPS_COST_VELOCITY_SPIKE`) driving automated circuit tripping, dynamic model demotion, and SHA-256 audited remediation.
- **Version-Controlled Frontier Threat Rule Packs (SemVer + SHA-256 + Canary DevSecOps Pipeline):**
  - Rule packs in `config/rule_packs/` (`cbrn_bio_v1.json`, `crypto_pqc_hndl_v1.json`, `manifest.json`) support `enforce` / `shadow` / `disabled` rollout modes, bidirectional chat + MCP screening, Base64 decoding, runtime hot-reload (`/v1/admin/threat-packs`), and two-stage **Canary (`policy-vX.Y.Z-canary.N` pre-release) → Stable (`policy-vX.Y.Z` GitHub Release)** automation (`.github/workflows/policy-pack-release.yml` + `scripts/canary_rollout_check.py`).
  ```bash
  python3 scripts/validate_rule_packs.py --check
  ```
- **Dual-Track DevSecOps Release Automation:**
  - **Policy Track (`policy-v*`):** [`.github/workflows/policy-pack-release.yml`](.github/workflows/policy-pack-release.yml) verifies SemVer/SHA-256/ReDoS, runs `canary_rollout_check.py` (`shadow -> enforce`), and publishes zero-downtime hot-reload policy bundle releases.
  - **Software Release Track (`vX.Y.Z`):** [`.github/workflows/software-release.yml`](.github/workflows/software-release.yml) verifies `pyproject.toml == __version__` parity (`scripts/verify_release_version.py`), emits a CycloneDX 1.5 SBOM, runs a live Docker container smoke gate (`/health`, `/ready`, authenticated `GET /metrics`, `ensemble_consensus`), pushes GHCR images, and publishes Canary Pre-releases (`vX.Y.Z-canary.N`) or Production Releases (`vX.Y.Z`).
- **CI/CD Quality Gate & Admin Trigger:**
  ```bash
  PYTHONPATH=src python3 evals/run_evals.py --output-dir evals/reports
  ```
  Exports structured [`eval_report.json`](evals/reports/eval_report.json) and [`eval_report.md`](evals/reports/eval_report.md) with per-category pass rates, security block rate, false-positive rate, `p50`/`p95` latency percentiles, policy bundle provenance, and non-zero exit code on threshold breach (also triggerable live via `POST /v1/admin/evals/run`).

---

## Quickstart (Local or Docker)

### Run Tests (Zero External Dependencies)
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### Run Full Server + Admin Console (`http://localhost:8000`)

**Option A — Plain Docker (Colima / Apple Silicon safe):**
```bash
cp -n .env.example .env
docker rmi -f python:3.11-slim || true
docker build --pull -t thai-ai-gateway:latest . && \
docker run --rm -p 8000:8000 --env-file .env --name thai-ai-gateway thai-ai-gateway:latest
```

### Option B — Docker Compose (Local or SME No-VPN TLS 1.3)
```bash
cp -n .env.example .env
docker compose up --build
# SME No-VPN public-internet deployment (Caddy TLS 1.3 + HSTS + optional mTLS):
# See deploy/sme-novpn/README.md
GATEWAY_DOMAIN=gateway.yourdomain.com docker compose --profile sme-tls up -d --build
```
- **PDPA Sec. 37(4) & SME No-VPN Environment Variables (v1.7.0, opt-in safe defaults):**
  - `FORENSIC_VAULT_ENABLED=false` — enable AES-256-GCM / KMS encrypted vault (fail-closed if enabled without key)
  - `FORENSIC_MASTER_KEY` (32-byte base64 or 64-char hex) or `FORENSIC_KMS_KEY_ID` (AWS KMS CMK ARN/ID)
  - `AUDIT_S3_KMS_KEY_ID` — optional KMS key for S3 WORM uploads (defaults to `AES256` SSE)
  - `REPORT_SIGNING_SECRET` / `COMPLIANCE_REPORT_SIGNING_SECRET` — optional HMAC-SHA256 signing for `/v1/admin/forensics/export?format=bundle`
  - `GATEWAY_REQUIRE_HMAC_SIGNATURE=false`, `GATEWAY_HMAC_SECRET`, `GATEWAY_HMAC_MAX_SKEW_SECONDS=300`, `GATEWAY_HMAC_MAX_BODY_BYTES=5242880` — inbound HMAC anti-replay guard (`X-TrustFlow-Timestamp` + `X-TrustFlow-Signature` over `timestamp.METHOD.path[?query].body_sha256`)
  - `GATEWAY_REQUIRE_MTLS_HEADER=false`, `GATEWAY_MTLS_ALLOWED_SUBJECTS`, `GATEWAY_MTLS_ALLOWED_FINGERPRINTS` — reverse-proxy mTLS client-cert header guard
  - `GATEWAY_ENFORCE_HTTPS_OUTBOUND=false` — reject plaintext `http://` outbound calls to non-loopback hosts
- Interactive Admin & Governance Console: `http://localhost:8000/`
- Swagger OpenAPI Docs: `http://localhost:8000/docs`
- Default demo virtual key (local non-prod): `tgw_live_demo0001_localdevonly`
- Default `X-Admin-Key`: `tgw-admin-change-me-in-prod`

---

## Documentation & Verification Pack
- **Release Notes & Version Upgrade Tracker:** [`CHANGELOG.md`](CHANGELOG.md) — Reverse-chronological tracker across every software & policy-pack release (`v1.0.0` → `v1.5.1`), auto-attached to GitHub Releases.
- **Global AI Governance Traceability Matrix:** [`docs/AI_GOVERNANCE_FRAMEWORK_MAPPING.md`](docs/AI_GOVERNANCE_FRAMEWORK_MAPPING.md) (OWASP LLM 2025, NIST AI RMF, ISO/IEC 42001, EU AI Act, and Thailand PDPA/CCA mapping + MCP architecture diagram)
- **Interactive Admin Operational & Compliance Guide:** [`docs/Thai-AI-Gateway-Admin-Guide.html`](docs/Thai-AI-Gateway-Admin-Guide.html) (`v1.5.1`, `sec0`–`sec15`: copy-paste CLI runbooks, Frontier Threat Packs & Policy-as-Code evolution, Resilience/Ensembling & `/metrics` Observability, MCP HITL, 100-case Eval Gate, Input Quality/Chunking/Feedback & HTML Dossier SOP)
- **UAT & Compliance Attestation Workbook (.xlsx):** [`docs/Thai-AI-Gateway-Test-Procedure.xlsx`](docs/Thai-AI-Gateway-Test-Procedure.xlsx) (`v1.5.1`, 5 tabs, **54-case** clean `Not Run` template generated via `scripts/export_uat_attestation.py` covering core PDPA/CCA/FinOps/Optimizer, MCP HITL, 100-case Eval Gate, unified inbound preflight parity `F-01`, `SAR-TGW-2026-1226-001` / **96 tests**, 8 frameworks)
- **Live Full-Stack Reference Consumer:** [Skonph/social-commerce-ai-agent](https://github.com/Skonph/social-commerce-ai-agent) — Next.js 15 + FastAPI + LangGraph HITL omnichannel agent (`v1.1.0`, `SAR-SC-2026-1223-001` cleared) consuming **`thai-ai-gateway:1.4.1`** live for Thai PDPA masking, per-shop THB token caps, and CCA Sec. 26 auditing.
- **Security Policy (CVD):** [`SECURITY.md`](SECURITY.md) — Private vulnerability reporting, safe harbor & production checklist
- **3-Horizon R&D Roadmap:** [`ROADMAP.md`](ROADMAP.md) — A/B-grounded milestones & stage gates (`v1.4.0` → `v2.0`)
- **Contributing Guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md) — Zero-dependency CI, Policy-as-Code & A/B verification checks
- **Commercial Engagement & Support:** [`SERVICES.md`](SERVICES.md) — Apache-2.0 open-core audits, production sprints & compliance retainers
- **A/B Benchmarks & Adversarial Harness:** [`benchmarks/README.md`](benchmarks/README.md) — Reproducible evasion/concurrency A/B grounding, `k6` load suite & Promptfoo config

### Horizontal Scaling Reference
- Kubernetes Deployment + HPA (`2–12` replicas): [`deploy/kubernetes/deployment.yaml`](deploy/kubernetes/deployment.yaml)
- Commercial AWS (`ap-southeast-7`) ECS/EKS + RDS PostgreSQL + ElastiCache Redis + S3 Object Lock guide: [`deploy/terraform/README.md`](deploy/terraform/README.md)

## License
[Apache-2.0](LICENSE)
