"""
PostgreSQL Storage Backend for Multi-Replica `thai-ai-gateway` Deployments.

Uses lazy `psycopg` (v3) import (optional extra: `pip install 'thai-ai-gateway[prod]'`)
so zero-dependency single-node SQLite mode remains the default. Activated automatically
whenever `GATEWAY_DATABASE_URL` starts with `postgres://` or `postgresql://`.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ..config import get_default_policy
from .sqlite_store import SqliteGatewayStore

try:
    import psycopg  # type: ignore
    from psycopg.rows import dict_row  # type: ignore

    HAS_PSYCOPG = True
except ImportError:
    psycopg = None  # type: ignore
    dict_row = None  # type: ignore
    HAS_PSYCOPG = False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PostgresGatewayStore:
    """Thread-safe PostgreSQL repository implementing `GatewayStoreProtocol`."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        seed_defaults: bool = True,
        conn: Any = None,
    ):
        url = (database_url or os.getenv("GATEWAY_DATABASE_URL", "")).strip()
        if conn is not None:
            self._conn = conn
        else:
            if not HAS_PSYCOPG:
                raise RuntimeError(
                    "psycopg package is required for PostgresGatewayStore. "
                    "Install with: pip install 'thai-ai-gateway[prod]'"
                )
            if not url:
                raise ValueError("database_url or GATEWAY_DATABASE_URL is required")
            self._conn = psycopg.connect(url, autocommit=False, row_factory=dict_row)
        self._lock = threading.RLock()
        with self._lock:
            self._init_schema()
            if seed_defaults:
                self._seed_defaults()

    def close(self) -> None:
        with self._lock:
            if hasattr(self._conn, "close"):
                self._conn.close()

    def _init_schema(self) -> None:
        ddl = """
        CREATE TABLE IF NOT EXISTS ous (
            ou_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            daily_token_limit BIGINT NOT NULL,
            monthly_token_limit BIGINT NOT NULL,
            daily_budget_usd DOUBLE PRECISION NOT NULL,
            monthly_budget_usd DOUBLE PRECISION NOT NULL,
            rpm_limit INTEGER NOT NULL DEFAULT 60,
            allowed_models_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            ou_id TEXT NOT NULL REFERENCES ous(ou_id) ON DELETE CASCADE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'standard',
            daily_token_limit BIGINT NOT NULL,
            monthly_token_limit BIGINT NOT NULL,
            daily_budget_usd DOUBLE PRECISION NOT NULL,
            monthly_budget_usd DOUBLE PRECISION NOT NULL,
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
        CREATE TABLE IF NOT EXISTS usage_ledger (
            usage_id TEXT PRIMARY KEY,
            timestamp_utc TEXT NOT NULL,
            date_utc TEXT NOT NULL,
            month_utc TEXT NOT NULL,
            user_id TEXT NOT NULL,
            ou_id TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            prompt_tokens INTEGER NOT NULL,
            completion_tokens INTEGER NOT NULL,
            total_tokens INTEGER NOT NULL,
            tokens_saved INTEGER NOT NULL DEFAULT 0,
            cost_usd DOUBLE PRECISION NOT NULL,
            cost_thb DOUBLE PRECISION NOT NULL,
            cost_saved_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
            cache_hit INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS traffic_logs (
            seq BIGSERIAL PRIMARY KEY,
            event_id TEXT NOT NULL UNIQUE,
            timestamp_utc TEXT NOT NULL,
            timestamp_ict TEXT NOT NULL,
            retention_until_utc TEXT NOT NULL,
            legal_hold INTEGER NOT NULL DEFAULT 0,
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
            cost_usd DOUBLE PRECISION NOT NULL,
            latency_ms DOUBLE PRECISION NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS model_value_telemetry (
            record_id TEXT PRIMARY KEY,
            timestamp_utc TEXT NOT NULL,
            date_utc TEXT NOT NULL,
            ou_id TEXT NOT NULL,
            model TEXT NOT NULL,
            provider TEXT NOT NULL,
            tier TEXT NOT NULL,
            task_complexity TEXT NOT NULL,
            quality_score DOUBLE PRECISION NOT NULL,
            groundedness_score DOUBLE PRECISION NOT NULL,
            first_pass_ok INTEGER NOT NULL DEFAULT 1,
            repaired INTEGER NOT NULL DEFAULT 0,
            succeeded INTEGER NOT NULL DEFAULT 1,
            latency_ms DOUBLE PRECISION NOT NULL,
            prompt_tokens INTEGER NOT NULL,
            completion_tokens INTEGER NOT NULL,
            effective_cost_usd DOUBLE PRECISION NOT NULL,
            optimizer_savings_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
            baseline_model TEXT NOT NULL,
            baseline_cost_usd DOUBLE PRECISION NOT NULL,
            routing_savings_usd DOUBLE PRECISION NOT NULL,
            routing_savings_thb DOUBLE PRECISION NOT NULL,
            routing_objective TEXT NOT NULL,
            event_id TEXT NOT NULL DEFAULT '',
            function_name TEXT NOT NULL DEFAULT 'general_chat',
            user_id TEXT NOT NULL DEFAULT ''
        );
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
        """
        with self._conn.cursor() as cur:
            for stmt in [s.strip() for s in ddl.split(";") if s.strip()]:
                cur.execute(stmt)
        self._conn.commit()

    def _seed_defaults(self) -> None:
        now = _utc_now_iso()
        with self._conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM ous")
            row = cur.fetchone()
            cnt = int(row["cnt"] if isinstance(row, dict) else row[0])
            if cnt == 0:
                cur.execute(
                    "INSERT INTO ous (ou_id, name, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, allowed_models_json, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (ou_id) DO NOTHING",
                    ("ou_eng", "Engineering", 200000, 4000000, 20.0, 400.0, 120, json.dumps(["*"]), now),
                )
                cur.execute(
                    "INSERT INTO users (user_id, ou_id, display_name, role, daily_token_limit, monthly_token_limit, daily_budget_usd, monthly_budget_usd, rpm_limit, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (user_id) DO NOTHING",
                    ("bob@corp.th", "ou_eng", "Bob Engineer", "standard", 100000, 2000000, 10.0, 200.0, 60, now),
                )
                demo_raw = os.getenv("GATEWAY_DEMO_VIRTUAL_KEY", "tgw_live_demo0001_localdevonly")
                demo_hash = hashlib.sha256(demo_raw.encode("utf-8")).hexdigest()
                cur.execute(
                    "INSERT INTO virtual_keys (key_id, key_prefix, key_hash, user_id, ou_id, label, active, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, 1, %s) ON CONFLICT (key_id) DO NOTHING",
                    ("key-demo-bob", demo_raw[:17], demo_hash, "bob@corp.th", "ou_eng", "Demo Local Key", now),
                )
            defaults = get_default_policy()
            for pkey, pval in defaults.items():
                if isinstance(pval, dict):
                    cur.execute(
                        "INSERT INTO policy_config (policy_key, value_json, updated_at) "
                        "VALUES (%s, %s, %s) ON CONFLICT (policy_key) DO NOTHING",
                        (pkey, json.dumps(pval, ensure_ascii=False), now),
                    )
        self._conn.commit()

    def list_ous(self) -> List[Dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM ous ORDER BY ou_id")
            out = []
            for r in cur.fetchall():
                d = dict(r)
                d["allowed_models"] = json.loads(d.pop("allowed_models_json"))
                out.append(d)
            return out

    def get_ou(self, ou_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM ous WHERE ou_id = %s", (ou_id,))
            r = cur.fetchone()
            if not r:
                return None
            d = dict(r)
            d["allowed_models"] = json.loads(d.pop("allowed_models_json"))
            return d

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
            r = cur.fetchone()
            return dict(r) if r else None

    def get_policy(self, policy_key: str) -> Dict[str, Any]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT value_json FROM policy_config WHERE policy_key = %s", (policy_key,))
            r = cur.fetchone()
            return json.loads(r["value_json"]) if r else {}

    def set_policy(self, policy_key: str, value: Dict[str, Any]) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO policy_config (policy_key, value_json, updated_at) VALUES (%s, %s, %s) "
                        "ON CONFLICT (policy_key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at",
                        (policy_key, json.dumps(value, ensure_ascii=False), now),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return value

    def find_virtual_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM virtual_keys WHERE key_hash = %s", (key_hash,))
            r = cur.fetchone()
            return dict(r) if r else None

    def store_virtual_key(
        self,
        key_id: str,
        key_prefix: str,
        key_hash: str,
        user_id: str,
        ou_id: str,
        label: str,
    ) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO virtual_keys (key_id, key_prefix, key_hash, user_id, ou_id, label, active, created_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, 1, %s)",
                        (key_id, key_prefix, key_hash, user_id, ou_id, label, now),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return {
            "key_id": key_id,
            "key_prefix": key_prefix,
            "user_id": user_id,
            "ou_id": ou_id,
            "label": label,
            "active": 1,
            "created_at": now,
        }

    def get_period_consumption(
        self, scope_col: str, scope_val: str, date_utc: str, month_utc: str
    ) -> Dict[str, float]:
        if scope_col == "user_id":
            d_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE user_id = %s AND date_utc = %s"
            m_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE user_id = %s AND month_utc = %s"
        elif scope_col == "ou_id":
            d_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE ou_id = %s AND date_utc = %s"
            m_sql = "SELECT COALESCE(SUM(total_tokens), 0) AS t, COALESCE(SUM(cost_usd), 0.0) AS c FROM usage_ledger WHERE ou_id = %s AND month_utc = %s"
        else:
            raise ValueError("Invalid scope column")
        with self._lock, self._conn.cursor() as cur:
            cur.execute(d_sql, (scope_val, date_utc))
            d_row = cur.fetchone()
            cur.execute(m_sql, (scope_val, month_utc))
            m_row = cur.fetchone()
            return {
                "daily_tokens": int(d_row["t"]),
                "daily_cost_usd": float(d_row["c"]),
                "monthly_tokens": int(m_row["t"]),
                "monthly_cost_usd": float(m_row["c"]),
            }

    def insert_usage(self, row: Dict[str, Any]) -> None:
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO usage_ledger (usage_id, timestamp_utc, date_utc, month_utc, user_id, ou_id, key_prefix, "
                        "provider, model, prompt_tokens, completion_tokens, total_tokens, tokens_saved, cost_usd, cost_thb, cost_saved_usd, cache_hit) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            row["usage_id"],
                            row["timestamp_utc"],
                            row["date_utc"],
                            row["month_utc"],
                            row["user_id"],
                            row["ou_id"],
                            row["key_prefix"],
                            row["provider"],
                            row["model"],
                            int(row["prompt_tokens"]),
                            int(row["completion_tokens"]),
                            int(row["total_tokens"]),
                            int(row.get("tokens_saved", 0)),
                            float(row["cost_usd"]),
                            float(row["cost_thb"]),
                            float(row.get("cost_saved_usd", 0.0)),
                            1 if row.get("cache_hit") else 0,
                        ),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def list_traffic_logs(self, limit: int = 100, asc: bool = False) -> List[Dict[str, Any]]:
        sql = (
            "SELECT * FROM traffic_logs ORDER BY seq ASC LIMIT %s"
            if asc
            else "SELECT * FROM traffic_logs ORDER BY seq DESC LIMIT %s"
        )
        with self._lock, self._conn.cursor() as cur:
            cur.execute(sql, (int(limit),))
            out = []
            for r in cur.fetchall():
                d = dict(r)
                d["statutes"] = json.loads(d.pop("statutes_json"))
                d["pii_summary"] = json.loads(d.pop("pii_summary_json"))
                raw_meta = d.pop("metadata_json", "{}")
                d["metadata"] = json.loads(raw_meta) if raw_meta else {}
                out.append(d)
            return out

    def insert_traffic_log(self, entry: Dict[str, Any]) -> None:
        ret_until = entry.get("retention_until_utc") or entry.get("retention_until") or _utc_now_iso()
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO traffic_logs (event_id, timestamp_utc, timestamp_ict, retention_until_utc, legal_hold, "
                        "user_id, ou_id, key_prefix, source_ip, endpoint, action, statutes_json, pii_summary_json, provider, "
                        "model, prompt_tokens, completion_tokens, cost_usd, latency_ms, prev_hash, record_hash, metadata_json) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            entry["event_id"], entry["timestamp_utc"], entry["timestamp_ict"],
                            ret_until, 1 if entry.get("legal_hold") else 0,
                            entry["user_id"], entry["ou_id"], entry["key_prefix"],
                            entry["source_ip"], entry["endpoint"], entry["action"],
                            json.dumps(entry.get("statutes", []), ensure_ascii=False),
                            json.dumps(entry.get("pii_summary", []), ensure_ascii=False),
                            entry["provider"], entry["model"], int(entry["prompt_tokens"]),
                            int(entry["completion_tokens"]), float(entry["cost_usd"]),
                            float(entry["latency_ms"]), entry["prev_hash"], entry["record_hash"],
                            json.dumps(entry.get("metadata") or {}, ensure_ascii=False),
                        ),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def get_last_traffic_hash(self) -> str:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT record_hash FROM traffic_logs ORDER BY seq DESC LIMIT 1")
            r = cur.fetchone()
            return str(r["record_hash"]) if r else "GENESIS"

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
        ts_dt = (
            datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
            if timestamp_utc
            else datetime.now(timezone.utc)
        )
        if ts_dt.tzinfo is None:
            ts_dt = ts_dt.replace(tzinfo=timezone.utc)
        ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
        row: Dict[str, Any] = {
            "record_id": f"mvt_{uuid.uuid4().hex[:14]}",
            "timestamp_utc": ts_iso,
            "date_utc": ts_dt.astimezone(timezone.utc).strftime("%Y-%m-%d"),
            "ou_id": ou_id,
            "model": model,
            "provider": provider,
            "tier": tier,
            "task_complexity": task_complexity,
            "quality_score": float(quality_score),
            "groundedness_score": float(groundedness_score),
            "first_pass_ok": bool(first_pass_ok),
            "repaired": bool(repaired),
            "succeeded": bool(succeeded),
            "latency_ms": float(latency_ms),
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "effective_cost_usd": float(effective_cost_usd),
            "optimizer_savings_usd": float(optimizer_savings_usd),
            "baseline_model": baseline_model,
            "baseline_cost_usd": float(baseline_cost_usd),
            "routing_savings_usd": float(routing_savings_usd),
            "routing_savings_thb": round(float(routing_savings_usd) * 34.5, 6),
            "routing_objective": routing_objective,
            "event_id": str(event_id),
            "function_name": str(function_name),
            "user_id": str(user_id),
        }
        with self._lock:
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO model_value_telemetry (record_id, timestamp_utc, date_utc, ou_id, model, provider, tier, "
                        "task_complexity, quality_score, groundedness_score, first_pass_ok, repaired, succeeded, latency_ms, "
                        "prompt_tokens, completion_tokens, effective_cost_usd, optimizer_savings_usd, baseline_model, "
                        "baseline_cost_usd, routing_savings_usd, routing_savings_thb, routing_objective, "
                        "event_id, function_name, user_id) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            row["record_id"], row["timestamp_utc"], row["date_utc"], row["ou_id"], row["model"],
                            row["provider"], row["tier"], row["task_complexity"], float(row["quality_score"]),
                            float(row["groundedness_score"]), 1 if row.get("first_pass_ok", True) else 0,
                            1 if row.get("repaired", False) else 0, 1 if row.get("succeeded", True) else 0,
                            float(row["latency_ms"]), int(row["prompt_tokens"]), int(row["completion_tokens"]),
                            float(row["effective_cost_usd"]), float(row.get("optimizer_savings_usd", 0.0)),
                            row["baseline_model"], float(row["baseline_cost_usd"]), float(row["routing_savings_usd"]),
                            float(row["routing_savings_thb"]), row["routing_objective"],
                            str(row["event_id"]), str(row["function_name"]), str(row["user_id"]),
                        ),
                    )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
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
            clauses.append("timestamp_utc >= %s")
            params.append(since_utc)
        if ou_id:
            clauses.append("ou_id = %s")
            params.append(ou_id)
        if tier:
            clauses.append("tier = %s")
            params.append(tier)
        if model:
            clauses.append("model = %s")
            params.append(model)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM model_value_telemetry{where_sql} ORDER BY timestamp_utc DESC LIMIT %s",  # nosec B608
                tuple(params),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_telemetry_by_event_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        if not event_id:
            return None
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT * FROM model_value_telemetry WHERE event_id = %s LIMIT 1", (event_id,))
            row = cur.fetchone()
            if row:
                return dict(row)
            cur.execute(
                "SELECT event_id, user_id, ou_id, model, timestamp_utc FROM traffic_logs WHERE event_id = %s LIMIT 1",
                (event_id,),
            )
            tlog = cur.fetchone()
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
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO user_feedback (feedback_id, event_id, timestamp_utc, date_ict, user_id, ou_id, "
                        "model, function_name, task_completed, rating, outcome_category, correction_note) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                        "ON CONFLICT (event_id) DO UPDATE SET "
                        "timestamp_utc = EXCLUDED.timestamp_utc, date_ict = EXCLUDED.date_ict, "
                        "user_id = EXCLUDED.user_id, ou_id = EXCLUDED.ou_id, model = EXCLUDED.model, "
                        "function_name = EXCLUDED.function_name, task_completed = EXCLUDED.task_completed, "
                        "rating = EXCLUDED.rating, outcome_category = EXCLUDED.outcome_category, "
                        "correction_note = EXCLUDED.correction_note "
                        "RETURNING feedback_id",
                        (
                            fb_id, event_id, ts_iso, date_ict, user_id, ou_id,
                            model, norm_func, 1 if task_completed else 0, norm_rating,
                            outcome_category, correction_note,
                        ),
                    )
                    ret = cur.fetchone()
                    if ret:
                        fb_id = str(ret["feedback_id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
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
            clauses.append("timestamp_utc >= %s")
            params.append(since_utc)
        if ou_id:
            clauses.append("ou_id = %s")
            params.append(ou_id)
        if function_name:
            clauses.append("function_name = %s")
            params.append(function_name)
        if model:
            clauses.append("model = %s")
            params.append(model)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM user_feedback{where_sql} ORDER BY timestamp_utc DESC LIMIT %s",  # nosec B608
                tuple(params),
            )
            return [dict(r) for r in cur.fetchall()]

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
                clauses.append("(ou_id = %s OR ou_id = '*')")
                params.append(ou_id)
            else:
                clauses.append("ou_id = %s")
                params.append(ou_id)
        if enabled_only:
            clauses.append("enabled = 1")
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM entity_aliases{where_sql} ORDER BY created_at DESC",  # nosec B608
                tuple(params),
            )
            rows = cur.fetchall()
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
        now_iso = _utc_now_iso() if "_utc_now_iso" in globals() else datetime.now(timezone.utc).isoformat()

        with self._lock, self._conn.cursor() as cur:
            eff_id = str(alias_id).strip() if alias_id else ""
            if eff_id:
                cur.execute(
                    "SELECT ou_id FROM entity_aliases WHERE alias_id = %s",
                    (eff_id,),
                )
                existing_by_id = cur.fetchone()
                if existing_by_id and str(existing_by_id["ou_id"]) != clean_ou:
                    raise ValueError(
                        f"alias_id '{eff_id}' belongs to OU '{existing_by_id['ou_id']}' "
                        f"and cannot be reassigned to '{clean_ou}'"
                    )
            else:
                cur.execute(
                    "SELECT alias_id FROM entity_aliases WHERE ou_id = %s AND LOWER(canonical_name) = LOWER(%s)",
                    (clean_ou, clean_name),
                )
                existing = cur.fetchone()
                eff_id = str(existing["alias_id"]) if existing else f"alias-{uuid.uuid4().hex[:12]}"
            if enabled:
                if clean_ou == "*":
                    cur.execute(
                        """
                        SELECT alias_id, ou_id FROM entity_aliases
                        WHERE enabled = 1 AND alias_token = %s
                          AND alias_id != %s AND LOWER(canonical_name) != LOWER(%s)
                        LIMIT 1
                        """,
                        (clean_token, eff_id, clean_name),
                    )
                else:
                    cur.execute(
                        """
                        SELECT alias_id, ou_id FROM entity_aliases
                        WHERE enabled = 1 AND alias_token = %s
                          AND (ou_id = %s OR ou_id = '*')
                          AND alias_id != %s AND LOWER(canonical_name) != LOWER(%s)
                        LIMIT 1
                        """,
                        (clean_token, clean_ou, eff_id, clean_name),
                    )
                dup_tok = cur.fetchone()
                if dup_tok:
                    raise ValueError(
                        f"alias_token '{clean_token}' is already assigned to another entity "
                        f"in an overlapping OU scope ('{dup_tok['ou_id']}')"
                    )
            cur.execute(
                """
                INSERT INTO entity_aliases (
                    alias_id, ou_id, canonical_name, alias_token,
                    rehydrate_on_response, enabled, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT(alias_id) DO UPDATE SET
                    ou_id=EXCLUDED.ou_id,
                    canonical_name=EXCLUDED.canonical_name,
                    alias_token=EXCLUDED.alias_token,
                    rehydrate_on_response=EXCLUDED.rehydrate_on_response,
                    enabled=EXCLUDED.enabled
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
            cur.execute("SELECT * FROM entity_aliases WHERE alias_id = %s", (eff_id,))
            row = cur.fetchone()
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
        with self._lock, self._conn.cursor() as cur:
            cur.execute("DELETE FROM entity_aliases WHERE alias_id = %s", (str(alias_id),))
            self._conn.commit()
            return cur.rowcount > 0

    def insert_forensic_vault_entry(self, entry: Dict[str, Any]) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO forensic_vault (
                    event_id, ou_id, user_id, ciphertext_b64, key_id,
                    encrypted_dek_b64, created_at_utc, retention_until, legal_hold
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT(event_id) DO UPDATE SET
                    ciphertext_b64=EXCLUDED.ciphertext_b64,
                    key_id=EXCLUDED.key_id,
                    encrypted_dek_b64=EXCLUDED.encrypted_dek_b64,
                    retention_until=EXCLUDED.retention_until,
                    legal_hold=EXCLUDED.legal_hold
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
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM forensic_vault WHERE event_id = %s",
                (str(event_id),),
            )
            row = cur.fetchone()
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
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "UPDATE forensic_vault SET retention_until = %s, legal_hold = %s WHERE event_id = %s",
                (str(new_retention_until), 1 if legal_hold else 0, str(event_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def purge_expired_forensic_vault(self, now_utc: Optional[str] = None) -> int:
        cutoff = now_utc or _utc_now_iso()
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "DELETE FROM forensic_vault WHERE legal_hold = 0 AND retention_until < %s",
                (str(cutoff),),
            )
            self._conn.commit()
            return int(cur.rowcount)


def create_gateway_store(
    db_path: str = "./data/gateway.db",
    database_url: Optional[str] = None,
    seed_defaults: bool = True,
) -> Any:
    """Return `PostgresGatewayStore` when `GATEWAY_DATABASE_URL` is Postgres, else `SqliteGatewayStore`."""
    url = (database_url if database_url is not None else os.getenv("GATEWAY_DATABASE_URL", "")).strip()
    if url.startswith(("postgres://", "postgresql://")):
        return PostgresGatewayStore(database_url=url, seed_defaults=seed_defaults)
    return SqliteGatewayStore(db_path=db_path, seed_defaults=seed_defaults)
