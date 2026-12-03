# Thai Enterprise AI Security, Compliance & FinOps Gateway (`thai-ai-gateway`)

> **Commercial-Grade Standalone AI Gateway** built for regulated enterprises in Thailand (`ap-southeast-7`) — combining **Customizable PII/PDPA Protection (Partial Mask / Full Mask / Block)**, **Thailand Computer Crime Act B.E. 2560 & Criminal Code Section 112 Guardrails**, **Virtual Key Brokering with User/OU FinOps Quotas**, and a **5-Stage Quality-Preserving Token Optimizer**.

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

### 4. 5-Stage Quality-Preserving Token Optimizer (`optimizer/token_optimizer.py`)
1. **ACL-Scoped Exact + Semantic Response Cache:** 384-dim cosine similarity cache strictly isolated by `(ou_id, acl_groups_hash, model)` so cross-group RAG data never leaks (`temperature <= 0.3` only).
2. **Lossless JSON Minification & Whitespace Compaction:** Strips redundant indentation in embedded JSON payloads losslessly.
3. **RAG Context Deduplication & Relevance Pruning:** Shingle Jaccard deduplication + token-budget pruning keeping top-ranked evidence intact.
4. **Sliding-Window Conversation Compression:** Keeps recent turns verbatim while summarizing stale middle turns.
5. **Prompt-Cache Checkpoint Hinting & Complexity Routing:** Marks large system contexts (`>= 1,024` tokens) with Bedrock `cachePoint` and routes `model="auto"` queries cleanly across Nova Micro / Lite / Pro.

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

**Option B — Docker Compose:**
```bash
cp -n .env.example .env
docker compose up --build
```
- Interactive Admin & Governance Console: `http://localhost:8000/`
- Swagger OpenAPI Docs: `http://localhost:8000/docs`
- Default demo virtual key (local non-prod): `tgw_live_demo0001_localdevonly`
- Default `X-Admin-Key`: `tgw-admin-change-me-in-prod`

---

## Documentation & Verification Pack
- **Interactive Admin Operational & Compliance Guide:** [`docs/Thai-AI-Gateway-Admin-Guide.html`](docs/Thai-AI-Gateway-Admin-Guide.html) (copy-paste CLI runbooks, checklist progress, Print/PDF export)
- **20-Case UAT & Compliance Test Workbook (.xlsx):** [`docs/Thai-AI-Gateway-Test-Procedure.xlsx`](docs/Thai-AI-Gateway-Test-Procedure.xlsx) (auto-calculating scorecard, Status dropdowns, PDPA/CCA/Sec. 112/FinOps/Optimizer verification)

### Horizontal Scaling Reference
- Kubernetes Deployment + HPA (`2–12` replicas): [`deploy/kubernetes/deployment.yaml`](deploy/kubernetes/deployment.yaml)
- Commercial AWS (`ap-southeast-7`) ECS/EKS + RDS PostgreSQL + ElastiCache Redis + S3 Object Lock guide: [`deploy/terraform/README.md`](deploy/terraform/README.md)

## License
[Apache-2.0](LICENSE)
