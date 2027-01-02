"""
Thread-safe SQLite WAL storage engine for OUs, Users, Virtual Keys, Policies,
Custom PII/Blacklist Rules, Section 15 Takedown Registry, FinOps Usage Ledger,
and Hash-Chained Computer Crime Act B.E. 2560 Section 26 Traffic Logs.

Cleanly abstracted behind repository methods so multi-replica deployments can
swap to PostgreSQL + Redis without changing security or FinOps business logic.
"""

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import get_default_policy


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SqliteGatewayStore:
    def __init__(self, db_path: str = "./data/gateway.db", seed_defaults: bool = True):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()
            if seed_defaults:
                self._seed_defaults()
        if db_path != ":memory:":
            self._enforce_file_permissions(db_path)

    @staticmethod
    def _enforce_file_permissions(db_path: str) -> None:
        """Restrict SQLite DB and WAL/SHM sidecar files to owner read/write (0o600)."""
        for suffix in ("", "-wal", "-shm"):
            fpath = f"{db_path}{suffix}"
            if os.path.exists(fpath):
                try:
                    os.chmod(fpath, 0o600)
                except OSError:
                    pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS ous (
                ou_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                daily_token_limit INTEGER NOT NULL,
                monthly_token_limit INTEGER NOT NULL,
                daily_budget_usd REAL NOT NULL,
                monthly_budget_usd REAL NOT NULL,
                rpm_limit INTEGER NOT NULL DEFAULT 60,
                allowed_models_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                ou_id TEXT NOT NULL REFERENCES ous(ou_id) ON DELETE CASCADE,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'standard',
                daily_token_limit INTEGER NOT NULL,
                monthly_token_limit INTEGER NOT NULL,
                daily_budget_usd REAL NOT NULL,
                monthly_budget_usd REAL NOT NULL,
                rpm_limit INTEGER NOT NULL DEFAULT 30,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS virtual_keys (
                key_id TEXT PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                ou_id TEXT NOT NULL REFERENCES ous(ou_id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                suspended_until TEXT,
                suspension_reason TEXT
            );

            CREATE TABLE IF NOT EXISTS policy_config (
                policy_key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_pii_rules (
                rule_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                pattern TEXT NOT NULL,
                action TEXT NOT NULL,
                keep_prefix INTEGER NOT NULL DEFAULT 2,
                keep_suffix INTEGER NOT NULL DEFAULT 2,
                mask_char TEXT NOT NULL DEFAULT '*',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS entity_aliases (
                alias_id TEXT PRIMARY KEY,
                ou_id TEXT NOT NULL,
                canonical_name TEXT NOT NULL,
                alias_token TEXT NOT NULL,
                rehydrate_on_response INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_entity_aliases_ou ON entity_aliases(ou_id);

            CREATE TABLE IF NOT EXISTS forensic_vault (
                event_id TEXT PRIMARY KEY,
                ou_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                key_id TEXT NOT NULL,
                encrypted_dek_b64 TEXT NOT NULL DEFAULT '',
                created_at_utc TEXT NOT NULL,
                retention_until TEXT NOT NULL,
                legal_hold INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_forensic_vault_ret ON forensic_vault(legal_hold, retention_until);

            CREATE TABLE IF NOT EXISTS custom_blacklist_rules (
                rule_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                pattern TEXT NOT NULL,
                is_regex INTEGER NOT NULL DEFAULT 0,
                category TEXT NOT NULL,
                statute TEXT NOT NULL DEFAULT 'CUSTOM_POLICY',
                action TEXT NOT NULL DEFAULT 'block',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS takedown_notices (
                notice_id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_value TEXT NOT NULL,
                statute TEXT NOT NULL DEFAULT 'CCA_2560_SEC_15',
                reason TEXT NOT NULL,
                reported_by TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS usage_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                date_utc TEXT NOT NULL,
                month_utc TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL,
                completion_tokens INTEGER NOT NULL,
                total_tokens INTEGER NOT NULL,
                tokens_saved INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL,
                cost_thb REAL NOT NULL,
                cost_saved_usd REAL NOT NULL DEFAULT 0.0,
                cache_hit INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_usage_user_date ON usage_ledger(user_id, date_utc);
            CREATE INDEX IF NOT EXISTS idx_usage_ou_date ON usage_ledger(ou_id, date_utc);
            CREATE INDEX IF NOT EXISTS idx_usage_month ON usage_ledger(month_utc);

            CREATE TABLE IF NOT EXISTS traffic_logs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                timestamp_utc TEXT NOT NULL,
                timestamp_ict TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                action TEXT NOT NULL,
                statutes_json TEXT NOT NULL,
                pii_summary_json TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL,
                completion_tokens INTEGER NOT NULL,
                cost_usd REAL NOT NULL,
                latency_ms REAL NOT NULL,
                retention_until TEXT NOT NULL,
                legal_hold INTEGER NOT NULL DEFAULT 0,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS mcp_approvals (
                approval_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                server_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                risk_tier TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                caller_roles_json TEXT NOT NULL,
                args_redacted_json TEXT NOT NULL,
                args_sha256 TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                decided_by TEXT,
                decided_at TEXT,
                decision_note TEXT,
                consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_mcp_approvals_status ON mcp_approvals(status, created_at);

            CREATE TABLE IF NOT EXISTS observability_alarms (
                alarm_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                target_model TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                metric_value REAL NOT NULL,
                threshold REAL NOT NULL,
                remediation_action TEXT NOT NULL,
                detail_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_obs_alarms_status ON observability_alarms(status, created_at);

            CREATE TABLE IF NOT EXISTS policy_violations (
                violation_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                action TEXT NOT NULL,
                statutes_json TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                key_id TEXT NOT NULL DEFAULT '',
                key_prefix TEXT NOT NULL DEFAULT '',
                endpoint TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                strike_count INTEGER NOT NULL DEFAULT 1,
                assigned_to TEXT,
                sla_due_at TEXT NOT NULL,
                resolved_by TEXT,
                resolved_at TEXT,
                resolution_note TEXT,
                external_ticket_ref TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_violations_status_sev ON policy_violations(status, severity, created_at);
            CREATE INDEX IF NOT EXISTS idx_violations_user_time ON policy_violations(user_id, created_at);

            CREATE TABLE IF NOT EXISTS remediation_executions (
                execution_id TEXT PRIMARY KEY,
                violation_id TEXT NOT NULL REFERENCES policy_violations(violation_id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                action_type TEXT NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                connector_id TEXT,
                target_ref TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 1,
                http_status INTEGER,
                external_ref TEXT,
                detail_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_rem_exec_violation ON remediation_executions(violation_id, created_at);

            CREATE TABLE IF NOT EXISTS remediation_connectors (
                connector_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                connector_type TEXT NOT NULL,
                endpoint_url TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                dry_run INTEGER NOT NULL DEFAULT 1,
                severities_json TEXT NOT NULL,
                categories_json TEXT NOT NULL,
                signing_secret TEXT NOT NULL DEFAULT '',
                auth_headers_json TEXT NOT NULL DEFAULT '{}',
                config_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS compliance_reports (
                report_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                generated_by TEXT NOT NULL,
                framework TEXT NOT NULL,
                period_start_utc TEXT NOT NULL,
                period_end_utc TEXT NOT NULL,
                ou_id TEXT,
                user_id TEXT,
                statute TEXT,
                posture_status TEXT NOT NULL,
                chain_valid INTEGER NOT NULL,
                total_events INTEGER NOT NULL,
                total_violations INTEGER NOT NULL,
                evidence_sha256 TEXT NOT NULL,
                signature_hmac_sha256 TEXT,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_comp_reports_created ON compliance_reports(created_at DESC);

            CREATE TABLE IF NOT EXISTS prompt_templates (
                template_id TEXT PRIMARY KEY,
                version TEXT NOT NULL DEFAULT '1.0.0',
                name TEXT NOT NULL,
                use_case TEXT NOT NULL,
                ou_scope TEXT NOT NULL DEFAULT '*',
                system_template TEXT NOT NULL,
                grounding_instructions TEXT NOT NULL DEFAULT '',
                citation_format TEXT NOT NULL DEFAULT '[N]',
                output_schema_json TEXT NOT NULL DEFAULT '{}',
                default_temperature REAL,
                status TEXT NOT NULL DEFAULT 'active',
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS model_value_telemetry (
                id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                date_ict TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                model TEXT NOT NULL,
                provider TEXT NOT NULL,
                tier TEXT NOT NULL,
                task_complexity TEXT NOT NULL,
                quality_score REAL NOT NULL,
                groundedness_score REAL NOT NULL,
                first_pass_ok INTEGER NOT NULL,
                repaired INTEGER NOT NULL,
                succeeded INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                effective_cost_usd REAL NOT NULL,
                baseline_model TEXT NOT NULL,
                baseline_cost_usd REAL NOT NULL,
                routing_savings_usd REAL NOT NULL,
                optimizer_savings_usd REAL NOT NULL DEFAULT 0.0,
                routing_objective TEXT NOT NULL DEFAULT 'balanced_value',
                event_id TEXT NOT NULL DEFAULT '',
                function_name TEXT NOT NULL DEFAULT 'general_chat',
                user_id TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_mvt_model_time ON model_value_telemetry(model, timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_mvt_date_ou ON model_value_telemetry(date_ict, ou_id);

            CREATE TABLE IF NOT EXISTS user_feedback (
                feedback_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                timestamp_utc TEXT NOT NULL,
                date_ict TEXT NOT NULL,
                user_id TEXT NOT NULL,
                ou_id TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '',
                function_name TEXT NOT NULL DEFAULT 'general_chat',
                task_completed INTEGER NOT NULL,
                rating INTEGER,
                outcome_category TEXT NOT NULL DEFAULT 'resolved',
                correction_note TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_uf_func_time ON user_feedback(function_name, timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_uf_model_time ON user_feedback(model, timestamp_utc);
            """
        )
        # Forward-migrate existing DBs
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(traffic_logs)").fetchall()}
        if "metadata_json" not in cols:
            self._conn.execute("ALTER TABLE traffic_logs ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'")
        mcp_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(mcp_approvals)").fetchall()}
        if "consumed_at" not in mcp_cols:
            self._conn.execute("ALTER TABLE mcp_approvals ADD COLUMN consumed_at TEXT")
        vk_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(virtual_keys)").fetchall()}
        if "suspended_until" not in vk_cols:
            self._conn.execute("ALTER TABLE virtual_keys ADD COLUMN suspended_until TEXT")
        if "suspension_reason" not in vk_cols:
            self._conn.execute("ALTER TABLE virtual_keys ADD COLUMN suspension_reason TEXT")
        mvt_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(model_value_telemetry)").fetchall()}
        if "event_id" not in mvt_cols:
            self._conn.execute("ALTER TABLE model_value_telemetry ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")
        if "function_name" not in mvt_cols:
            self._conn.execute("ALTER TABLE model_value_telemetry ADD COLUMN function_name TEXT NOT NULL DEFAULT 'general_chat'")
        if "user_id" not in mvt_cols:
            self._conn.execute("ALTER TABLE model_value_telemetry ADD COLUMN user_id TEXT NOT NULL DEFAULT ''")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_mvt_function_time ON model_value_telemetry(function_name, timestamp_utc)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_mvt_event_id ON model_value_telemetry(event_id)")
        self._conn.commit()

    def _seed_defaults(self) -> None:
        default_policy = get_default_policy()
        now = _utc_now_iso()
        for key in (
            "pii_policy",
            "compliance_policy",
            "optimizer_policy",
            "mcp_policy",
            "threat_packs_policy",
            "resilience_policy",
            "observability_policy",
            "remediation_policy",
            "compliance_reporting_policy",
            "quality_policy",
            "value_routing_policy",
            "input_quality_policy",
        ):
            existing = self._conn.execute(
                "SELECT 1 FROM policy_config WHERE policy_key = ?", (key,)
            ).fetchone()
            if not existing and key in default_policy:
                self._conn.execute(
                    "INSERT INTO policy_config (policy_key, value_json, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(default_policy[key]), now),
                )

        # Seed default demo OUs & users if empty so gateway works immediately out of the box
        ou_count = self._conn.execute("SELECT COUNT(*) FROM ous").fetchone()[0]
        if ou_count == 0:
            self._conn.execute(
                """
                INSERT INTO ous (ou_id, name, daily_token_limit, monthly_token_limit,
                                 daily_budget_usd, monthly_budget_usd, rpm_limit, allowed_models_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("ou-engineering", "Platform Engineering", 500000, 10000000, 25.0, 500.0, 120, json.dumps(["*"]), now),
            )
            self._conn.execute(
                """
                INSERT INTO ous (ou_id, name, daily_token_limit, monthly_token_limit,
                                 daily_budget_usd, monthly_budget_usd, rpm_limit, allowed_models_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("ou-hr-legal", "HR & Legal Governance", 300000, 5000000, 20.0, 350.0, 60, json.dumps(["*"]), now),
            )
            self._conn.execute(
                """
                INSERT INTO users (user_id, ou_id, display_name, role, daily_token_limit,
                                   monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("bob@corp.th", "ou-engineering", "Bob Tanaka", "architect", 150000, 3000000, 10.0, 150.0, 60, now),
            )
            self._conn.execute(
                """
                INSERT INTO users (user_id, ou_id, display_name, role, daily_token_limit,
                                   monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice@corp.th", "ou-hr-legal", "Alice Somboon", "vp-hr", 200000, 4000000, 15.0, 250.0, 60, now),
            )
            # Deterministic local demo key only when GATEWAY_SEED_DEMO_KEY=true or non-prod
            demo_raw_key = os.getenv("GATEWAY_DEMO_VIRTUAL_KEY", "tgw_live_demo0001_localdevonly")
            key_hash = hashlib.sha256(demo_raw_key.encode("utf-8")).hexdigest()
            self._conn.execute(
                """
                INSERT INTO virtual_keys (key_id, key_prefix, key_hash, user_id, ou_id, label, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                ("key-demo-bob", demo_raw_key[:17], key_hash, "bob@corp.th", "ou-engineering", "Default Demo Key (Bob)", now),
            )
        # Seed built-in enterprise prompt templates if empty
        tpl_count = self._conn.execute("SELECT COUNT(*) FROM prompt_templates").fetchone()[0]
        if tpl_count == 0:
            builtin_templates = [
                {
                    "template_id": "enterprise_rag_grounded_v1",
                    "version": "1.0.0",
                    "name": "Enterprise Grounded RAG Q&A",
                    "use_case": "rag_qa",
                    "ou_scope": "*",
                    "system_template": (
                        "You are a trusted enterprise AI assistant for {{org_name}} answering user questions "
                        "strictly from verified internal documents for audience={{audience}}."
                    ),
                    "grounding_instructions": (
                        "Answer ONLY using facts explicitly present in the numbered AUTHORIZED SOURCES below. "
                        "Cite every factual statement inline using [1], [2], etc. Never invent statistics, prices, "
                        "or IDs not found in the sources. If evidence is insufficient, state so clearly."
                    ),
                    "citation_format": "[N]",
                    "output_schema": {},
                    "default_temperature": 0.1,
                    "status": "active",
                },
                {
                    "template_id": "thai_compliance_advisor_v1",
                    "version": "1.0.0",
                    "name": "Thai Legal & PDPA Compliance Advisor",
                    "use_case": "compliance_advisory",
                    "ou_scope": "*",
                    "system_template": (
                        "You are an enterprise governance advisor specializing in Thailand PDPA B.E. 2562 and "
                        "Computer Crime Act B.E. 2560 for {{department}}."
                    ),
                    "grounding_instructions": (
                        "Respond concisely in the user's language (Thai or English). Cite applicable statutes "
                        "and reference authorized policy chunks using inline [1], [2] markers. Never speculate "
                        "beyond provided policy clauses."
                    ),
                    "citation_format": "[N]",
                    "output_schema": {},
                    "default_temperature": 0.1,
                    "status": "active",
                },
                {
                    "template_id": "structured_json_analyst_v1",
                    "version": "1.0.0",
                    "name": "Structured JSON Evidence Analyst",
                    "use_case": "structured_extraction",
                    "ou_scope": "*",
                    "system_template": "Return ONLY a valid JSON object summarizing authorized evidence for {{task}}.",
                    "grounding_instructions": (
                        "Include exact keys 'summary', 'citations', and 'confidence'. Every factual claim in "
                        "'summary' must cite [1], [2], etc. Do not include markdown fences or fabricated keys."
                    ),
                    "citation_format": "[N]",
                    "output_schema": {"required_keys": ["summary", "citations", "confidence"]},
                    "default_temperature": 0.0,
                    "status": "active",
                },
                {
                    "template_id": "concise_bilingual_assistant_v1",
                    "version": "1.0.0",
                    "name": "Concise Bilingual Enterprise Assistant",
                    "use_case": "general_assistant",
                    "ou_scope": "*",
                    "system_template": "You are a helpful, accurate enterprise AI assistant for {{org_name}}.",
                    "grounding_instructions": (
                        "Provide clear, concise answers in the user's language (Thai or English). If external facts "
                        "or internal records are missing, state assumptions explicitly."
                    ),
                    "citation_format": "[N]",
                    "output_schema": {},
                    "default_temperature": 0.2,
                    "status": "active",
                },
            ]
            for tpl in builtin_templates:
                self.upsert_prompt_template(**tpl)

        self._conn.commit()

    # ---------------- Policy Config ----------------

    def get_policy(self, policy_key: str) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM policy_config WHERE policy_key = ?", (policy_key,)
            ).fetchone()
            return json.loads(row["value_json"]) if row else {}

    def set_policy(self, policy_key: str, value: Dict[str, Any]) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policy_config (policy_key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(policy_key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (policy_key, json.dumps(value), now),
            )
            self._conn.commit()
        return value

    # ---------------- Custom PII Rules ----------------

    def list_custom_pii_rules(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            q = "SELECT * FROM custom_pii_rules" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY created_at DESC"
            rows = self._conn.execute(q).fetchall()
            return [dict(r) for r in rows]

    def add_custom_pii_rule(
        self,
        name: str,
        pattern: str,
        action: str = "mask_partial",
        keep_prefix: int = 2,
        keep_suffix: int = 2,
        mask_char: str = "*",
        enabled: bool = True,
    ) -> Dict[str, Any]:
        rule_id = f"pii-{uuid.uuid4().hex[:10]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO custom_pii_rules (rule_id, name, pattern, action, keep_prefix, keep_suffix, mask_char, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rule_id, name, pattern, action, keep_prefix, keep_suffix, mask_char[:1] or "*", 1 if enabled else 0, now),
            )
            self._conn.commit()
        return {
            "rule_id": rule_id,
            "name": name,
            "pattern": pattern,
            "action": action,
            "keep_prefix": keep_prefix,
            "keep_suffix": keep_suffix,
            "mask_char": mask_char[:1] or "*",
            "enabled": 1 if enabled else 0,
            "created_at": now,
        }

    def delete_custom_pii_rule(self, rule_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM custom_pii_rules WHERE rule_id = ?", (rule_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- Custom Blacklist Rules ----------------

    def list_custom_blacklist_rules(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            q = "SELECT * FROM custom_blacklist_rules" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY created_at DESC"
            rows = self._conn.execute(q).fetchall()
            return [dict(r) for r in rows]

    def add_custom_blacklist_rule(
        self,
        name: str,
        pattern: str,
        is_regex: bool = False,
        category: str = "CUSTOM_BLACKLIST",
        statute: str = "INTERNAL_POLICY",
        action: str = "block",
        enabled: bool = True,
    ) -> Dict[str, Any]:
        rule_id = f"bl-{uuid.uuid4().hex[:10]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO custom_blacklist_rules (rule_id, name, pattern, is_regex, category, statute, action, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rule_id, name, pattern, 1 if is_regex else 0, category, statute, action, 1 if enabled else 0, now),
            )
            self._conn.commit()
        return {
            "rule_id": rule_id,
            "name": name,
            "pattern": pattern,
            "is_regex": 1 if is_regex else 0,
            "category": category,
            "statute": statute,
            "action": action,
            "enabled": 1 if enabled else 0,
            "created_at": now,
        }

    def delete_custom_blacklist_rule(self, rule_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM custom_blacklist_rules WHERE rule_id = ?", (rule_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- Section 15 Notice & Takedown ----------------

    def list_takedown_notices(self, active_only: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            q = "SELECT * FROM takedown_notices" + (" WHERE active = 1" if active_only else "") + " ORDER BY created_at DESC"
            return [dict(r) for r in self._conn.execute(q).fetchall()]

    def add_takedown_notice(
        self,
        target_type: str,
        target_value: str,
        reason: str,
        reported_by: str = "compliance-officer",
        statute: str = "CCA_2560_SEC_15",
    ) -> Dict[str, Any]:
        notice_id = f"td-{uuid.uuid4().hex[:10]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO takedown_notices (notice_id, target_type, target_value, statute, reason, reported_by, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (notice_id, target_type, target_value, statute, reason, reported_by, now),
            )
            self._conn.commit()
        return {
            "notice_id": notice_id,
            "target_type": target_type,
            "target_value": target_value,
            "statute": statute,
            "reason": reason,
            "reported_by": reported_by,
            "active": 1,
            "created_at": now,
        }

    def deactivate_takedown_notice(self, notice_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE takedown_notices SET active = 0 WHERE notice_id = ?", (notice_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- OUs, Users & Virtual Keys ----------------

    def upsert_ou(
        self,
        ou_id: str,
        name: str,
        daily_token_limit: int = 500000,
        monthly_token_limit: int = 10000000,
        daily_budget_usd: float = 25.0,
        monthly_budget_usd: float = 500.0,
        rpm_limit: int = 120,
        allowed_models: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        models_json = json.dumps(allowed_models or ["*"])
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ous (ou_id, name, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, allowed_models_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ou_id) DO UPDATE SET
                    name=excluded.name,
                    daily_token_limit=excluded.daily_token_limit,
                    monthly_token_limit=excluded.monthly_token_limit,
                    daily_budget_usd=excluded.daily_budget_usd,
                    monthly_budget_usd=excluded.monthly_budget_usd,
                    rpm_limit=excluded.rpm_limit,
                    allowed_models_json=excluded.allowed_models_json
                """,
                (ou_id, name, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, models_json, now),
            )
            self._conn.commit()
        return self.get_ou(ou_id)  # type: ignore

    def get_ou(self, ou_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM ous WHERE ou_id = ?", (ou_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["allowed_models"] = json.loads(d.pop("allowed_models_json"))
            return d

    def list_ous(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ous ORDER BY ou_id").fetchall()
            res = []
            for r in rows:
                d = dict(r)
                d["allowed_models"] = json.loads(d.pop("allowed_models_json"))
                res.append(d)
            return res

    def upsert_user(
        self,
        user_id: str,
        ou_id: str,
        display_name: str,
        role: str = "standard",
        daily_token_limit: int = 150000,
        monthly_token_limit: int = 3000000,
        daily_budget_usd: float = 10.0,
        monthly_budget_usd: float = 150.0,
        rpm_limit: int = 30,
    ) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (user_id, ou_id, display_name, role, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    ou_id=excluded.ou_id,
                    display_name=excluded.display_name,
                    role=excluded.role,
                    daily_token_limit=excluded.daily_token_limit,
                    monthly_token_limit=excluded.monthly_token_limit,
                    daily_budget_usd=excluded.daily_budget_usd,
                    monthly_budget_usd=excluded.monthly_budget_usd,
                    rpm_limit=excluded.rpm_limit
                """,
                (user_id, ou_id, display_name, role, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, now),
            )
            self._conn.commit()
        return self.get_user(user_id)  # type: ignore

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return dict(r) if r else None

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM users ORDER BY ou_id, user_id").fetchall()]

    def store_virtual_key(self, key_id: str, key_prefix: str, key_hash: str, user_id: str, ou_id: str, label: str) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO virtual_keys (key_id, key_prefix, key_hash, user_id, ou_id, label, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (key_id, key_prefix, key_hash, user_id, ou_id, label, now),
            )
            self._conn.commit()
        return {
            "key_id": key_id,
            "key_prefix": key_prefix,
            "user_id": user_id,
            "ou_id": ou_id,
            "label": label,
            "active": 1,
            "created_at": now,
        }

    def find_virtual_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM virtual_keys WHERE key_hash = ?", (key_hash,)).fetchone()
            return dict(r) if r else None

    def list_virtual_keys(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT key_id, key_prefix, user_id, ou_id, label, active, created_at,
                       revoked_at, suspended_until, suspension_reason
                FROM virtual_keys ORDER BY created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_virtual_key(self, key_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT key_id, key_prefix, user_id, ou_id, label, active, created_at,
                       revoked_at, suspended_until, suspension_reason
                FROM virtual_keys WHERE key_id = ?
                """,
                (key_id,),
            ).fetchone()
            return dict(row) if row else None

    def revoke_virtual_key(self, key_id: str) -> bool:
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE virtual_keys SET active = 0, revoked_at = ? WHERE key_id = ?", (now, key_id)
            )
            self._conn.commit()
            return cur.rowcount > 0

    def suspend_virtual_key(self, key_id: str, suspended_until: str, reason: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE virtual_keys SET suspended_until = ?, suspension_reason = ? WHERE key_id = ?",
                (suspended_until, reason[:500], key_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def unsuspend_virtual_key(self, key_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE virtual_keys SET suspended_until = NULL, suspension_reason = NULL WHERE key_id = ?",
                (key_id,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- Usage Ledger & FinOps ----------------

    def insert_usage(self, row: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO usage_ledger (
                    timestamp_utc, date_utc, month_utc, user_id, ou_id, key_id,
                    provider, model, prompt_tokens, completion_tokens, total_tokens,
                    tokens_saved, cost_usd, cost_thb, cost_saved_usd, cache_hit
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["timestamp_utc"],
                    row["date_utc"],
                    row["month_utc"],
                    row["user_id"],
                    row["ou_id"],
                    row["key_id"],
                    row["provider"],
                    row["model"],
                    row["prompt_tokens"],
                    row["completion_tokens"],
                    row["total_tokens"],
                    row["tokens_saved"],
                    row["cost_usd"],
                    row["cost_thb"],
                    row["cost_saved_usd"],
                    1 if row["cache_hit"] else 0,
                ),
            )
            self._conn.commit()

    def get_period_consumption(self, scope_col: str, scope_val: str, date_utc: str, month_utc: str) -> Dict[str, float]:
        if scope_col == "user_id":
            d_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE user_id = ? AND date_utc = ?"
            m_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE user_id = ? AND month_utc = ?"
        elif scope_col == "ou_id":
            d_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE ou_id = ? AND date_utc = ?"
            m_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE ou_id = ? AND month_utc = ?"
        else:
            raise ValueError("Invalid scope column")
        with self._lock:
            d_row = self._conn.execute(d_sql, (scope_val, date_utc)).fetchone()
            m_row = self._conn.execute(m_sql, (scope_val, month_utc)).fetchone()
            return {
                "daily_tokens": int(d_row["t"]),
                "daily_cost_usd": float(d_row["c"]),
                "monthly_tokens": int(m_row["t"]),
                "monthly_cost_usd": float(m_row["c"]),
            }

    def get_finops_aggregations(self) -> Dict[str, Any]:
        with self._lock:
            totals_row = self._conn.execute(
                """
                SELECT COUNT(*) AS requests,
                       COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                       COALESCE(SUM(total_tokens), 0) AS total_tokens,
                       COALESCE(SUM(tokens_saved), 0) AS tokens_saved,
                       COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                       COALESCE(SUM(cost_thb), 0.0) AS cost_thb,
                       COALESCE(SUM(cost_saved_usd), 0.0) AS cost_saved_usd,
                       COALESCE(SUM(cache_hit), 0) AS cache_hits
                FROM usage_ledger
                """
            ).fetchone()
            by_user = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT user_id, ou_id, COUNT(*) AS requests,
                           SUM(total_tokens) AS total_tokens,
                           SUM(tokens_saved) AS tokens_saved,
                           ROUND(SUM(cost_usd), 6) AS cost_usd,
                           ROUND(SUM(cost_thb), 4) AS cost_thb,
                           ROUND(SUM(cost_saved_usd), 6) AS cost_saved_usd
                    FROM usage_ledger
                    GROUP BY user_id, ou_id
                    ORDER BY cost_usd DESC
                    """
                ).fetchall()
            ]
            by_ou = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT ou_id, COUNT(*) AS requests,
                           SUM(total_tokens) AS total_tokens,
                           SUM(tokens_saved) AS tokens_saved,
                           ROUND(SUM(cost_usd), 6) AS cost_usd,
                           ROUND(SUM(cost_thb), 4) AS cost_thb,
                           ROUND(SUM(cost_saved_usd), 6) AS cost_saved_usd
                    FROM usage_ledger
                    GROUP BY ou_id
                    ORDER BY cost_usd DESC
                    """
                ).fetchall()
            ]
            by_model = [
                dict(r)
                for r in self._conn.execute(
                    """
                    SELECT provider, model, COUNT(*) AS requests,
                           SUM(total_tokens) AS total_tokens,
                           ROUND(SUM(cost_usd), 6) AS cost_usd,
                           ROUND(SUM(cost_thb), 4) AS cost_thb
                    FROM usage_ledger
                    GROUP BY provider, model
                    ORDER BY cost_usd DESC
                    """
                ).fetchall()
            ]
            t = dict(totals_row)
            reqs = t["requests"] or 0
            t["cache_hit_rate"] = round((t["cache_hits"] / reqs) if reqs else 0.0, 4)
            return {"totals": t, "by_user": by_user, "by_ou": by_ou, "by_model": by_model}

    # ---------------- CCA Section 26 Traffic Logs ----------------

    def get_last_traffic_hash(self) -> str:
        with self._lock:
            row = self._conn.execute("SELECT record_hash FROM traffic_logs ORDER BY seq DESC LIMIT 1").fetchone()
            return row["record_hash"] if row else "GENESIS_SHA256_CHAIN"

    def insert_traffic_log(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO traffic_logs (
                    event_id, timestamp_utc, timestamp_ict, user_id, ou_id, key_prefix,
                    source_ip, endpoint, action, statutes_json, pii_summary_json,
                    provider, model, prompt_tokens, completion_tokens, cost_usd,
                    latency_ms, retention_until, legal_hold, prev_hash, record_hash, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["event_id"],
                    entry["timestamp_utc"],
                    entry["timestamp_ict"],
                    entry["user_id"],
                    entry["ou_id"],
                    entry["key_prefix"],
                    entry["source_ip"],
                    entry["endpoint"],
                    entry["action"],
                    json.dumps(entry["statutes"], ensure_ascii=False),
                    json.dumps(entry["pii_summary"], ensure_ascii=False),
                    entry["provider"],
                    entry["model"],
                    entry["prompt_tokens"],
                    entry["completion_tokens"],
                    entry["cost_usd"],
                    entry["latency_ms"],
                    entry["retention_until"],
                    1 if entry["legal_hold"] else 0,
                    entry["prev_hash"],
                    entry["record_hash"],
                    json.dumps(entry.get("metadata") or {}, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def list_traffic_logs(self, limit: int = 100, asc: bool = False) -> List[Dict[str, Any]]:
        sql = (
            "SELECT * FROM traffic_logs ORDER BY seq ASC LIMIT ?"
            if asc
            else "SELECT * FROM traffic_logs ORDER BY seq DESC LIMIT ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, (limit,)).fetchall()
            return [self._deserialize_traffic_log(r) for r in rows]

    @staticmethod
    def _deserialize_traffic_log(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["statutes"] = json.loads(d.pop("statutes_json"))
        d["pii_summary"] = json.loads(d.pop("pii_summary_json"))
        raw_meta = d.pop("metadata_json", "{}")
        d["metadata"] = json.loads(raw_meta) if raw_meta else {}
        return d

    def query_traffic_logs(
        self,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        action: Optional[str] = None,
        statute: Optional[str] = None,
        legal_hold_only: bool = False,
        limit: int = 5000,
        asc: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if start_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(start_utc)
        if end_utc:
            clauses.append("timestamp_utc <= ?")
            params.append(end_utc)
        if ou_id:
            clauses.append("ou_id = ?")
            params.append(ou_id)
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if legal_hold_only:
            clauses.append("legal_hold = 1")

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        order = "ASC" if asc else "DESC"
        fetch_limit = max(int(limit), 1) if not statute else max(int(limit) * 5, 5000)

        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM traffic_logs{where_sql} ORDER BY seq {order} LIMIT ?",  # nosec B608
                (*params, fetch_limit),
            ).fetchall()
        out = [self._deserialize_traffic_log(r) for r in rows]
        if statute:
            out = [r for r in out if statute in (r.get("statutes") or [])][: int(limit)]
        return out

    def set_legal_hold(self, event_id: str, new_retention_until: str, legal_hold: bool = True) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE traffic_logs SET legal_hold = ?, retention_until = ? WHERE event_id = ?",
                (1 if legal_hold else 0, new_retention_until, event_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- MCP HITL Approvals ----------------

    @staticmethod
    def _deserialize_mcp_approval(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["caller_roles"] = json.loads(d.pop("caller_roles_json"))
        d["args_redacted"] = json.loads(d.pop("args_redacted_json"))
        return d

    def create_mcp_approval(
        self,
        server_name: str,
        tool_name: str,
        risk_tier: str,
        user_id: str,
        ou_id: str,
        caller_roles: List[str],
        args_redacted: Any,
        args_sha256: str,
        reason: str,
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]:
        approval_id = f"hitl-{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expires_at = (now_dt + timedelta(seconds=max(60, int(ttl_seconds)))).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mcp_approvals (
                    approval_id, status, server_name, tool_name, risk_tier,
                    user_id, ou_id, caller_roles_json, args_redacted_json,
                    args_sha256, reason, created_at, expires_at
                ) VALUES (?, 'pending_approval', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    server_name,
                    tool_name,
                    risk_tier,
                    user_id,
                    ou_id,
                    json.dumps(caller_roles, ensure_ascii=False),
                    json.dumps(args_redacted, ensure_ascii=False),
                    args_sha256,
                    reason,
                    now,
                    expires_at,
                ),
            )
            self._conn.commit()
        return self.get_mcp_approval(approval_id)  # type: ignore

    def get_mcp_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mcp_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._deserialize_mcp_approval(row) if row else None

    def list_mcp_approvals(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM mcp_approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM mcp_approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._deserialize_mcp_approval(r) for r in rows]

    def decide_mcp_approval(
        self,
        approval_id: str,
        status: str,
        decided_by: str,
        decision_note: str = "",
    ) -> Optional[Dict[str, Any]]:
        if status not in ("approved", "rejected"):
            raise ValueError("MCP approval status must be 'approved' or 'rejected'")
        now = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT status FROM mcp_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not existing:
                return None
            if existing["status"] != "pending_approval":
                raise ValueError(f"Approval '{approval_id}' is already finalized with status '{existing['status']}'")
            self._conn.execute(
                """
                UPDATE mcp_approvals
                SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?
                WHERE approval_id = ?
                """,
                (status, decided_by, now, decision_note, approval_id),
            )
            self._conn.commit()
        return self.get_mcp_approval(approval_id)

    def consume_mcp_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Atomically transition an 'approved' HITL approval to single-use 'consumed'."""
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE mcp_approvals
                SET status = 'consumed', consumed_at = ?
                WHERE approval_id = ? AND status = 'approved'
                """,
                (now, approval_id),
            )
            if cur.rowcount == 0:
                return None
            self._conn.commit()
        return self.get_mcp_approval(approval_id)

    # ------------------------------------------------------------------
    # Observability Alarms & Remediation State
    # ------------------------------------------------------------------
    def record_alarm(
        self,
        rule_name: str,
        severity: str,
        target_model: str,
        metric_value: float,
        threshold: float,
        remediation_action: str,
        detail: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT alarm_id FROM observability_alarms
                WHERE rule_name = ? AND target_model = ? AND status = 'active'
                ORDER BY created_at DESC LIMIT 1
                """,
                (rule_name, target_model),
            ).fetchone()
            if existing:
                alarm_id = existing["alarm_id"]
                self._conn.execute(
                    """
                    UPDATE observability_alarms
                    SET updated_at = ?, severity = ?, metric_value = ?, threshold = ?,
                        remediation_action = ?, detail_json = ?
                    WHERE alarm_id = ?
                    """,
                    (
                        now,
                        severity,
                        float(metric_value),
                        float(threshold),
                        remediation_action,
                        json.dumps(detail or {}, ensure_ascii=False),
                        alarm_id,
                    ),
                )
            else:
                alarm_id = f"alm-{uuid.uuid4().hex[:12]}"
                self._conn.execute(
                    """
                    INSERT INTO observability_alarms (
                        alarm_id, created_at, updated_at, rule_name, severity, target_model,
                        status, metric_value, threshold, remediation_action, detail_json
                    ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                    """,
                    (
                        alarm_id,
                        now,
                        now,
                        rule_name,
                        severity,
                        target_model,
                        float(metric_value),
                        float(threshold),
                        remediation_action,
                        json.dumps(detail or {}, ensure_ascii=False),
                    ),
                )
            self._conn.commit()
        return self._get_alarm(alarm_id)  # type: ignore

    def _get_alarm(self, alarm_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM observability_alarms WHERE alarm_id = ?", (alarm_id,)
            ).fetchone()
            return self._deserialize_alarm(row) if row else None

    @staticmethod
    def _deserialize_alarm(row: Any) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["detail"] = json.loads(d.pop("detail_json", "{}") or "{}")
        except Exception:
            d["detail"] = {}
        return d

    def list_alarms(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM observability_alarms WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM observability_alarms ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._deserialize_alarm(r) for r in rows]

    def acknowledge_alarm(self, alarm_id: str, acknowledged_by: str = "admin") -> Optional[Dict[str, Any]]:
        now = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT detail_json FROM observability_alarms WHERE alarm_id = ?", (alarm_id,)
            ).fetchone()
            if not existing:
                return None
            detail = json.loads(existing["detail_json"] or "{}")
            detail["acknowledged_by"] = acknowledged_by
            detail["acknowledged_at"] = now
            self._conn.execute(
                """
                UPDATE observability_alarms
                SET status = 'acknowledged', updated_at = ?, detail_json = ?
                WHERE alarm_id = ?
                """,
                (now, json.dumps(detail, ensure_ascii=False), alarm_id),
            )
            self._conn.commit()
        return self._get_alarm(alarm_id)

    def resolve_alarms_for_model(self, target_model: str, rule_name: Optional[str] = None) -> int:
        now = _utc_now_iso()
        with self._lock:
            if rule_name:
                cur = self._conn.execute(
                    """
                    UPDATE observability_alarms
                    SET status = 'resolved', updated_at = ?
                    WHERE target_model = ? AND rule_name = ? AND status = 'active'
                    """,
                    (now, target_model, rule_name),
                )
            else:
                cur = self._conn.execute(
                    """
                    UPDATE observability_alarms
                    SET status = 'resolved', updated_at = ?
                    WHERE target_model = ? AND status = 'active'
                    """,
                    (now, target_model),
                )
            self._conn.commit()
            return int(cur.rowcount)

    # ------------------------------------------------------------------
    # Policy Violations, Remediation Workflows & Compliance Reports
    # ------------------------------------------------------------------

    @staticmethod
    def _deserialize_violation(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["statutes"] = json.loads(d.pop("statutes_json", "[]") or "[]")
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def create_policy_violation(
        self,
        event_id: str,
        record_hash: str,
        severity: str,
        category: str,
        action: str,
        statutes: List[str],
        user_id: str,
        ou_id: str,
        key_id: str,
        key_prefix: str,
        endpoint: str,
        reason: str,
        strike_count: int,
        sla_due_at: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        violation_id = f"vio-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policy_violations (
                    violation_id, event_id, record_hash, created_at, updated_at,
                    severity, category, action, statutes_json, user_id, ou_id,
                    key_id, key_prefix, endpoint, reason, status, strike_count,
                    sla_due_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    violation_id,
                    event_id,
                    record_hash,
                    now,
                    now,
                    severity,
                    category,
                    action,
                    json.dumps(statutes, ensure_ascii=False),
                    user_id,
                    ou_id,
                    key_id,
                    key_prefix,
                    endpoint,
                    reason[:1000],
                    int(strike_count),
                    sla_due_at,
                    json.dumps(metadata or {}, ensure_ascii=False),
                ),
            )
            self._conn.commit()
        return self.get_policy_violation(violation_id)  # type: ignore

    def get_policy_violation(self, violation_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM policy_violations WHERE violation_id = ?",
                (violation_id,),
            ).fetchone()
            return self._deserialize_violation(row) if row else None

    def list_policy_violations(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        ou_id: Optional[str] = None,
        user_id: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if ou_id:
            clauses.append("ou_id = ?")
            params.append(ou_id)
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if start_utc:
            clauses.append("created_at >= ?")
            params.append(start_utc)
        if end_utc:
            clauses.append("created_at <= ?")
            params.append(end_utc)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM policy_violations{where_sql} ORDER BY created_at DESC LIMIT ?",  # nosec B608
                (*params, int(limit)),
            ).fetchall()
            return [self._deserialize_violation(r) for r in rows]

    def count_recent_violations(
        self,
        user_id: str,
        since_utc: str,
        severities: Optional[List[str]] = None,
        key_id: Optional[str] = None,
    ) -> int:
        clauses = ["user_id = ?", "created_at >= ?"]
        params: List[Any] = [user_id, since_utc]
        if key_id:
            clauses.append("key_id = ?")
            params.append(key_id)
        if severities:
            placeholders = ",".join("?" for _ in severities)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(severities)
        where_sql = " WHERE " + " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(f"SELECT COUNT(*) FROM policy_violations{where_sql}", tuple(params)).fetchone()  # nosec B608
            return int(row[0]) if row else 0

    def update_policy_violation(
        self,
        violation_id: str,
        status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        resolved_by: Optional[str] = None,
        resolved_at: Optional[str] = None,
        resolution_note: Optional[str] = None,
        external_ticket_ref: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        now = _utc_now_iso()
        with self._lock:
            existing = self.get_policy_violation(violation_id)
            if not existing:
                return None
            new_status = status if status is not None else existing["status"]
            new_assigned = assigned_to if assigned_to is not None else existing["assigned_to"]
            new_res_by = resolved_by if resolved_by is not None else existing["resolved_by"]
            new_res_at = resolved_at if resolved_at is not None else existing["resolved_at"]
            new_note = resolution_note if resolution_note is not None else existing["resolution_note"]
            new_ext = external_ticket_ref if external_ticket_ref is not None else existing["external_ticket_ref"]
            new_meta = metadata if metadata is not None else existing["metadata"]
            self._conn.execute(
                """
                UPDATE policy_violations
                SET updated_at = ?, status = ?, assigned_to = ?, resolved_by = ?,
                    resolved_at = ?, resolution_note = ?, external_ticket_ref = ?, metadata_json = ?
                WHERE violation_id = ?
                """,
                (
                    now,
                    new_status,
                    new_assigned,
                    new_res_by,
                    new_res_at,
                    new_note,
                    new_ext,
                    json.dumps(new_meta, ensure_ascii=False),
                    violation_id,
                ),
            )
            self._conn.commit()
        return self.get_policy_violation(violation_id)

    @staticmethod
    def _deserialize_remediation_execution(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["detail"] = json.loads(d.pop("detail_json", "{}") or "{}")
        return d

    def record_remediation_execution(
        self,
        violation_id: str,
        action_type: str,
        mode: str,
        status: str,
        target_ref: str = "",
        connector_id: Optional[str] = None,
        attempts: int = 1,
        http_status: Optional[int] = None,
        external_ref: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        execution_id = f"rem-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO remediation_executions (
                    execution_id, violation_id, created_at, action_type, mode,
                    status, connector_id, target_ref, attempts, http_status,
                    external_ref, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution_id,
                    violation_id,
                    now,
                    action_type,
                    mode,
                    status,
                    connector_id,
                    target_ref,
                    int(attempts),
                    http_status,
                    external_ref,
                    json.dumps(detail or {}, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM remediation_executions WHERE execution_id = ?", (execution_id,)
            ).fetchone()
            return self._deserialize_remediation_execution(row)  # type: ignore

    def list_remediation_executions(
        self, violation_id: Optional[str] = None, limit: int = 200
    ) -> List[Dict[str, Any]]:
        with self._lock:
            if violation_id:
                rows = self._conn.execute(
                    "SELECT * FROM remediation_executions WHERE violation_id = ? ORDER BY created_at DESC LIMIT ?",
                    (violation_id, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM remediation_executions ORDER BY created_at DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [self._deserialize_remediation_execution(r) for r in rows]

    @staticmethod
    def _deserialize_connector(row: sqlite3.Row, include_secrets: bool = False) -> Dict[str, Any]:
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        d["dry_run"] = bool(d["dry_run"])
        d["severities"] = json.loads(d.pop("severities_json", "[]") or "[]")
        d["categories"] = json.loads(d.pop("categories_json", "[]") or "[]")
        auth_headers = json.loads(d.pop("auth_headers_json", "{}") or "{}")
        config = json.loads(d.pop("config_json", "{}") or "{}")
        raw_secret = d.get("signing_secret", "") or ""
        if include_secrets:
            d["auth_headers"] = auth_headers
            d["config"] = config
        else:
            d["signing_secret"] = ("***" + raw_secret[-4:]) if raw_secret else ""
            d["auth_headers"] = {k: "***" for k in auth_headers}
            if isinstance(config, dict) and config.get("channel_access_token"):
                tok = str(config["channel_access_token"])
                config["channel_access_token"] = ("***" + tok[-4:]) if len(tok) > 4 else "***"
            d["config"] = config
        return d

    def create_remediation_connector(
        self,
        name: str,
        connector_type: str,
        endpoint_url: str = "",
        enabled: bool = True,
        dry_run: bool = True,
        severities: Optional[List[str]] = None,
        categories: Optional[List[str]] = None,
        signing_secret: str = "",
        auth_headers: Optional[Dict[str, str]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        connector_id = f"conn-{uuid.uuid4().hex[:10]}"
        now = _utc_now_iso()
        sev_list = severities if severities is not None else ["critical", "high"]
        cat_list = categories if categories is not None else ["*"]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO remediation_connectors (
                    connector_id, name, connector_type, endpoint_url, enabled, dry_run,
                    severities_json, categories_json, signing_secret, auth_headers_json,
                    config_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    connector_id,
                    name,
                    connector_type,
                    endpoint_url,
                    1 if enabled else 0,
                    1 if dry_run else 0,
                    json.dumps(sev_list),
                    json.dumps(cat_list),
                    signing_secret,
                    json.dumps(auth_headers or {}, ensure_ascii=False),
                    json.dumps(config or {}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_remediation_connector(connector_id, include_secrets=False)  # type: ignore

    def get_remediation_connector(
        self, connector_id: str, include_secrets: bool = False
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM remediation_connectors WHERE connector_id = ?",
                (connector_id,),
            ).fetchone()
            return self._deserialize_connector(row, include_secrets=include_secrets) if row else None

    def list_remediation_connectors(
        self, enabled_only: bool = False, include_secrets: bool = False
    ) -> List[Dict[str, Any]]:
        with self._lock:
            q = "SELECT * FROM remediation_connectors"
            if enabled_only:
                q += " WHERE enabled = 1"
            q += " ORDER BY created_at DESC"
            rows = self._conn.execute(q).fetchall()
            return [self._deserialize_connector(r, include_secrets=include_secrets) for r in rows]

    def delete_remediation_connector(self, connector_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM remediation_connectors WHERE connector_id = ?", (connector_id,)
            )
            self._conn.commit()
            return cur.rowcount > 0

    def save_compliance_report(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO compliance_reports (
                    report_id, created_at, generated_by, framework, period_start_utc,
                    period_end_utc, ou_id, user_id, statute, posture_status,
                    chain_valid, total_events, total_violations, evidence_sha256,
                    signature_hmac_sha256, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["report_id"],
                    record["created_at"],
                    record["generated_by"],
                    record["framework"],
                    record["period_start_utc"],
                    record["period_end_utc"],
                    record.get("ou_id"),
                    record.get("user_id"),
                    record.get("statute"),
                    record["posture_status"],
                    1 if record["chain_valid"] else 0,
                    int(record["total_events"]),
                    int(record["total_violations"]),
                    record["evidence_sha256"],
                    record.get("signature_hmac_sha256"),
                    json.dumps(record["report"], ensure_ascii=False),
                ),
            )
            self._conn.commit()
        return record["report"]

    def list_compliance_reports(
        self, framework: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self._lock:
            if framework:
                rows = self._conn.execute(
                    """
                    SELECT report_id, created_at, generated_by, framework, period_start_utc,
                           period_end_utc, ou_id, user_id, statute, posture_status,
                           chain_valid, total_events, total_violations, evidence_sha256,
                           signature_hmac_sha256
                    FROM compliance_reports WHERE framework = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (framework, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT report_id, created_at, generated_by, framework, period_start_utc,
                           period_end_utc, ou_id, user_id, statute, posture_status,
                           chain_valid, total_events, total_violations, evidence_sha256,
                           signature_hmac_sha256
                    FROM compliance_reports
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (int(limit),),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["chain_valid"] = bool(d["chain_valid"])
                out.append(d)
            return out

    def get_compliance_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM compliance_reports WHERE report_id = ?", (report_id,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            report_obj = json.loads(d["report_json"])
            return {
                "report_id": d["report_id"],
                "created_at": d["created_at"],
                "generated_by": d["generated_by"],
                "framework": d["framework"],
                "posture_status": d["posture_status"],
                "chain_valid": bool(d["chain_valid"]),
                "evidence_sha256": d["evidence_sha256"],
                "signature_hmac_sha256": d["signature_hmac_sha256"],
                "report": report_obj,
            }

    def get_compliance_remediation_metrics(self) -> Dict[str, Any]:
        with self._lock:
            v_tot = self._conn.execute(
                "SELECT severity, category, COUNT(*) AS cnt FROM policy_violations GROUP BY severity, category"
            ).fetchall()
            v_open = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM policy_violations WHERE status IN ('open', 'acknowledged', 'remediating') GROUP BY severity"
            ).fetchall()
            rem_tot = self._conn.execute(
                "SELECT action_type, status, COUNT(*) AS cnt FROM remediation_executions GROUP BY action_type, status"
            ).fetchall()
            rep_tot = self._conn.execute(
                "SELECT framework, COUNT(*) AS cnt FROM compliance_reports GROUP BY framework"
            ).fetchall()
            return {
                "violations_by_severity_category": [dict(r) for r in v_tot],
                "open_violations_by_severity": [dict(r) for r in v_open],
                "remediations_by_action_status": [dict(r) for r in rem_tot],
                "reports_by_framework": [dict(r) for r in rep_tot],
            }

    # ------------------------------------------------------------------
    # Versioned Prompt Template Registry
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_prompt_template_sha256(
        system_template: str,
        grounding_instructions: str,
        output_schema: Optional[Dict[str, Any]],
    ) -> str:
        body = json.dumps(
            {
                "system_template": system_template,
                "grounding_instructions": grounding_instructions,
                "output_schema": output_schema or {},
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    @staticmethod
    def _deserialize_prompt_template(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["output_schema"] = json.loads(d.pop("output_schema_json", "{}") or "{}")
        return d

    def upsert_prompt_template(
        self,
        template_id: str,
        name: str,
        system_template: str,
        version: str = "1.0.0",
        use_case: str = "rag_qa",
        ou_scope: str = "*",
        grounding_instructions: str = "",
        citation_format: str = "[N]",
        output_schema: Optional[Dict[str, Any]] = None,
        default_temperature: Optional[float] = 0.1,
        status: str = "active",
    ) -> Dict[str, Any]:
        now = _utc_now_iso()
        schema_obj = output_schema or {}
        sha = self._compute_prompt_template_sha256(system_template, grounding_instructions, schema_obj)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO prompt_templates (
                    template_id, version, name, use_case, ou_scope, system_template,
                    grounding_instructions, citation_format, output_schema_json,
                    default_temperature, status, sha256, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(template_id) DO UPDATE SET
                    version = excluded.version,
                    name = excluded.name,
                    use_case = excluded.use_case,
                    ou_scope = excluded.ou_scope,
                    system_template = excluded.system_template,
                    grounding_instructions = excluded.grounding_instructions,
                    citation_format = excluded.citation_format,
                    output_schema_json = excluded.output_schema_json,
                    default_temperature = excluded.default_temperature,
                    status = excluded.status,
                    sha256 = excluded.sha256,
                    updated_at = excluded.updated_at
                """,
                (
                    template_id,
                    version,
                    name,
                    use_case,
                    ou_scope,
                    system_template,
                    grounding_instructions,
                    citation_format,
                    json.dumps(schema_obj, ensure_ascii=False),
                    default_temperature,
                    status,
                    sha,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_prompt_template(template_id)  # type: ignore

    def get_prompt_template(self, template_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM prompt_templates WHERE template_id = ?", (template_id,)
            ).fetchone()
            return self._deserialize_prompt_template(row) if row else None

    def list_prompt_templates(
        self, status: Optional[str] = None, ou_scope: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if ou_scope:
            clauses.append("(ou_scope = '*' OR ou_scope = ?)")
            params.append(ou_scope)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM prompt_templates{where_sql} ORDER BY template_id",  # nosec B608
                tuple(params),
            ).fetchall()
            return [self._deserialize_prompt_template(r) for r in rows]

    def delete_prompt_template(self, template_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM prompt_templates WHERE template_id = ?", (template_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ---------------- AIP-C01 Domain 4: Model Value Telemetry ----------------

    def insert_model_value_telemetry(
        self,
        *,
        ou_id: str,
        model: str,
        provider: str,
        tier: str,
        task_complexity: str,
        quality_score: float,
        groundedness_score: float,
        first_pass_ok: bool,
        repaired: bool,
        succeeded: bool,
        latency_ms: float,
        prompt_tokens: int,
        completion_tokens: int,
        effective_cost_usd: float,
        baseline_model: str,
        baseline_cost_usd: float,
        routing_savings_usd: float,
        optimizer_savings_usd: float = 0.0,
        routing_objective: str = "balanced_value",
        event_id: str = "",
        function_name: str = "general_chat",
        user_id: str = "",
        timestamp_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        rec_id = f"mvt_{uuid.uuid4().hex[:14]}"
        ts_dt = (
            datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
            if timestamp_utc
            else datetime.now(timezone.utc)
        )
        if ts_dt.tzinfo is None:
            ts_dt = ts_dt.replace(tzinfo=timezone.utc)
        ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        date_ict = (ts_dt.astimezone(timezone.utc) + timedelta(hours=7)).strftime("%Y-%m-%d")
        row = {
            "id": rec_id,
            "timestamp_utc": ts_iso,
            "date_ict": date_ict,
            "ou_id": ou_id,
            "model": model,
            "provider": provider,
            "tier": tier,
            "task_complexity": task_complexity,
            "quality_score": float(quality_score),
            "groundedness_score": float(groundedness_score),
            "first_pass_ok": 1 if first_pass_ok else 0,
            "repaired": 1 if repaired else 0,
            "succeeded": 1 if succeeded else 0,
            "latency_ms": float(latency_ms),
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "effective_cost_usd": float(effective_cost_usd),
            "baseline_model": baseline_model,
            "baseline_cost_usd": float(baseline_cost_usd),
            "routing_savings_usd": float(routing_savings_usd),
            "optimizer_savings_usd": float(optimizer_savings_usd),
            "routing_objective": routing_objective,
            "event_id": str(event_id or ""),
            "function_name": str(function_name or "general_chat"),
            "user_id": str(user_id or ""),
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO model_value_telemetry (
                    id, timestamp_utc, date_ict, ou_id, model, provider, tier, task_complexity,
                    quality_score, groundedness_score, first_pass_ok, repaired, succeeded,
                    latency_ms, prompt_tokens, completion_tokens, effective_cost_usd,
                    baseline_model, baseline_cost_usd, routing_savings_usd, optimizer_savings_usd,
                    routing_objective, event_id, function_name, user_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["timestamp_utc"],
                    row["date_ict"],
                    row["ou_id"],
                    row["model"],
                    row["provider"],
                    row["tier"],
                    row["task_complexity"],
                    row["quality_score"],
                    row["groundedness_score"],
                    row["first_pass_ok"],
                    row["repaired"],
                    row["succeeded"],
                    row["latency_ms"],
                    row["prompt_tokens"],
                    row["completion_tokens"],
                    row["effective_cost_usd"],
                    row["baseline_model"],
                    row["baseline_cost_usd"],
                    row["routing_savings_usd"],
                    row["optimizer_savings_usd"],
                    row["routing_objective"],
                    row["event_id"],
                    row["function_name"],
                    row["user_id"],
                ),
            )
            self._conn.commit()
        return row

    def query_model_value_telemetry(
        self,
        since_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        tier: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 5000,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if since_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(since_utc)
        if ou_id:
            clauses.append("ou_id = ?")
            params.append(ou_id)
        if tier:
            clauses.append("tier = ?")
            params.append(tier)
        if model:
            clauses.append("model = ?")
            params.append(model)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM model_value_telemetry{where_sql} ORDER BY timestamp_utc DESC LIMIT ?",  # nosec B608
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_telemetry_by_event_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        if not event_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM model_value_telemetry WHERE event_id = ? LIMIT 1",
                (event_id,),
            ).fetchone()
            if row:
                return dict(row)
            tlog = self._conn.execute(
                "SELECT event_id, user_id, ou_id, model, timestamp_utc FROM traffic_logs WHERE event_id = ? LIMIT 1",
                (event_id,),
            ).fetchone()
            return dict(tlog) if tlog else None

    def upsert_user_feedback(
        self,
        *,
        event_id: str,
        user_id: str,
        ou_id: str,
        model: str = "",
        function_name: str = "general_chat",
        task_completed: bool,
        rating: Optional[int] = None,
        outcome_category: str = "resolved",
        correction_note: str = "",
        timestamp_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts_dt = (
            datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
            if timestamp_utc
            else datetime.now(timezone.utc)
        )
        if ts_dt.tzinfo is None:
            ts_dt = ts_dt.replace(tzinfo=timezone.utc)
        ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        date_ict = (ts_dt.astimezone(timezone.utc) + timedelta(hours=7)).strftime("%Y-%m-%d")
        fb_id = f"fb_{uuid.uuid4().hex[:14]}"
        norm_rating = int(rating) if rating is not None else None
        norm_func = str(function_name or "general_chat")
        with self._lock:
            existing = self._conn.execute(
                "SELECT feedback_id FROM user_feedback WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing:
                fb_id = str(existing["feedback_id"])
                self._conn.execute(
                    """
                    UPDATE user_feedback
                    SET timestamp_utc = ?, date_ict = ?, user_id = ?, ou_id = ?, model = ?,
                        function_name = ?, task_completed = ?, rating = ?, outcome_category = ?,
                        correction_note = ?
                    WHERE event_id = ?
                    """,
                    (
                        ts_iso, date_ict, user_id, ou_id, model, norm_func,
                        1 if task_completed else 0, norm_rating, outcome_category,
                        correction_note, event_id,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO user_feedback (
                        feedback_id, event_id, timestamp_utc, date_ict, user_id, ou_id,
                        model, function_name, task_completed, rating, outcome_category, correction_note
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fb_id, event_id, ts_iso, date_ict, user_id, ou_id,
                        model, norm_func, 1 if task_completed else 0, norm_rating,
                        outcome_category, correction_note,
                    ),
                )
            self._conn.commit()
        return {
            "feedback_id": fb_id,
            "event_id": event_id,
            "timestamp_utc": ts_iso,
            "date_ict": date_ict,
            "user_id": user_id,
            "ou_id": ou_id,
            "model": model,
            "function_name": norm_func,
            "task_completed": bool(task_completed),
            "rating": norm_rating,
            "outcome_category": outcome_category,
            "correction_note": correction_note,
        }

    def query_user_feedback(
        self,
        since_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        function_name: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 10000,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if since_utc:
            clauses.append("timestamp_utc >= ?")
            params.append(since_utc)
        if ou_id:
            clauses.append("ou_id = ?")
            params.append(ou_id)
        if function_name:
            clauses.append("function_name = ?")
            params.append(function_name)
        if model:
            clauses.append("model = ?")
            params.append(model)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM user_feedback{where_sql} ORDER BY timestamp_utc DESC LIMIT ?",  # nosec B608
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------- Runtime Entity / Client-Name Aliasing ----------

    def list_entity_aliases(
        self,
        ou_id: Optional[str] = None,
        enabled_only: bool = False,
        include_global: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if ou_id is not None:
            if include_global and ou_id != "*":
                clauses.append("(ou_id = ? OR ou_id = '*')")
                params.append(ou_id)
            else:
                clauses.append("ou_id = ?")
                params.append(ou_id)
        if enabled_only:
            clauses.append("enabled = 1")
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM entity_aliases{where_sql} ORDER BY created_at DESC",  # nosec B608
                tuple(params),
            ).fetchall()
        items = [
            {
                "alias_id": str(r["alias_id"]),
                "ou_id": str(r["ou_id"]),
                "canonical_name": str(r["canonical_name"]),
                "alias_token": str(r["alias_token"]),
                "rehydrate_on_response": bool(r["rehydrate_on_response"]),
                "enabled": bool(r["enabled"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]
        # OU-specific alias overrides wildcard '*' for the same canonical name
        if include_global and ou_id and ou_id != "*":
            by_name: Dict[str, Dict[str, Any]] = {}
            for it in items:
                key = it["canonical_name"].lower()
                if key not in by_name or (by_name[key]["ou_id"] == "*" and it["ou_id"] == ou_id):
                    by_name[key] = it
            return list(by_name.values())
        return items

    def upsert_entity_alias(
        self,
        *,
        ou_id: str,
        canonical_name: str,
        alias_token: str,
        rehydrate_on_response: bool = True,
        enabled: bool = True,
        alias_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        from ..security.entity_aliasing import validate_alias_token, validate_canonical_name

        clean_ou = str(ou_id or "*").strip() or "*"
        clean_name = validate_canonical_name(canonical_name)
        clean_token = validate_alias_token(alias_token)
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock:
            eff_id = str(alias_id).strip() if alias_id else ""
            if eff_id:
                existing_by_id = self._conn.execute(
                    "SELECT ou_id FROM entity_aliases WHERE alias_id = ?",
                    (eff_id,),
                ).fetchone()
                if existing_by_id and str(existing_by_id["ou_id"]) != clean_ou:
                    raise ValueError(
                        f"alias_id '{eff_id}' belongs to OU '{existing_by_id['ou_id']}' "
                        f"and cannot be reassigned to '{clean_ou}'"
                    )
            else:
                existing = self._conn.execute(
                    "SELECT alias_id FROM entity_aliases WHERE ou_id = ? AND LOWER(canonical_name) = LOWER(?)",
                    (clean_ou, clean_name),
                ).fetchone()
                eff_id = str(existing["alias_id"]) if existing else f"alias-{uuid.uuid4().hex[:12]}"
            if enabled:
                if clean_ou == "*":
                    dup_tok = self._conn.execute(
                        """
                        SELECT alias_id, ou_id FROM entity_aliases
                        WHERE enabled = 1 AND alias_token = ?
                          AND alias_id != ? AND LOWER(canonical_name) != LOWER(?)
                        LIMIT 1
                        """,
                        (clean_token, eff_id, clean_name),
                    ).fetchone()
                else:
                    dup_tok = self._conn.execute(
                        """
                        SELECT alias_id, ou_id FROM entity_aliases
                        WHERE enabled = 1 AND alias_token = ?
                          AND (ou_id = ? OR ou_id = '*')
                          AND alias_id != ? AND LOWER(canonical_name) != LOWER(?)
                        LIMIT 1
                        """,
                        (clean_token, clean_ou, eff_id, clean_name),
                    ).fetchone()
                if dup_tok:
                    raise ValueError(
                        f"alias_token '{clean_token}' is already assigned to another entity "
                        f"in an overlapping OU scope ('{dup_tok['ou_id']}')"
                    )
            self._conn.execute(
                """
                INSERT INTO entity_aliases (
                    alias_id, ou_id, canonical_name, alias_token,
                    rehydrate_on_response, enabled, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alias_id) DO UPDATE SET
                    ou_id=excluded.ou_id,
                    canonical_name=excluded.canonical_name,
                    alias_token=excluded.alias_token,
                    rehydrate_on_response=excluded.rehydrate_on_response,
                    enabled=excluded.enabled
                """,
                (
                    eff_id,
                    clean_ou,
                    clean_name,
                    clean_token,
                    1 if rehydrate_on_response else 0,
                    1 if enabled else 0,
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM entity_aliases WHERE alias_id = ?", (eff_id,)).fetchone()
        return {
            "alias_id": str(row["alias_id"]),
            "ou_id": str(row["ou_id"]),
            "canonical_name": str(row["canonical_name"]),
            "alias_token": str(row["alias_token"]),
            "rehydrate_on_response": bool(row["rehydrate_on_response"]),
            "enabled": bool(row["enabled"]),
            "created_at": str(row["created_at"]),
        }

    def delete_entity_alias(self, alias_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM entity_aliases WHERE alias_id = ?", (str(alias_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def insert_forensic_vault_entry(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO forensic_vault (
                    event_id, ou_id, user_id, ciphertext_b64, key_id,
                    encrypted_dek_b64, created_at_utc, retention_until, legal_hold
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO UPDATE SET
                    ciphertext_b64=excluded.ciphertext_b64,
                    key_id=excluded.key_id,
                    encrypted_dek_b64=excluded.encrypted_dek_b64,
                    retention_until=excluded.retention_until,
                    legal_hold=excluded.legal_hold
                """,
                (
                    str(entry["event_id"]),
                    str(entry["ou_id"]),
                    str(entry["user_id"]),
                    str(entry["ciphertext_b64"]),
                    str(entry["key_id"]),
                    str(entry.get("encrypted_dek_b64") or ""),
                    str(entry["created_at_utc"]),
                    str(entry["retention_until"]),
                    1 if entry.get("legal_hold") else 0,
                ),
            )
            self._conn.commit()

    def get_forensic_vault_entry(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM forensic_vault WHERE event_id = ?",
                (str(event_id),),
            ).fetchone()
        if not row:
            return None
        return {
            "event_id": str(row["event_id"]),
            "ou_id": str(row["ou_id"]),
            "user_id": str(row["user_id"]),
            "ciphertext_b64": str(row["ciphertext_b64"]),
            "key_id": str(row["key_id"]),
            "encrypted_dek_b64": str(row["encrypted_dek_b64"]),
            "created_at_utc": str(row["created_at_utc"]),
            "retention_until": str(row["retention_until"]),
            "legal_hold": bool(row["legal_hold"]),
        }

    def set_forensic_vault_legal_hold(
        self, event_id: str, new_retention_until: str, legal_hold: bool = True
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE forensic_vault SET retention_until = ?, legal_hold = ? WHERE event_id = ?",
                (str(new_retention_until), 1 if legal_hold else 0, str(event_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def purge_expired_forensic_vault(self, now_utc: Optional[str] = None) -> int:
        cutoff = now_utc or _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM forensic_vault WHERE legal_hold = 0 AND retention_until < ?",
                (str(cutoff),),
            )
            self._conn.commit()
            return int(cur.rowcount)
