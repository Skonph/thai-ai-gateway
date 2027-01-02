"""
Storage, Rate-Limiter & Semantic-Cache Protocols for Pluggable Distributed State.

Zero external dependencies. Keeps SQLite + in-memory as the default single-node
backend while allowing PostgreSQL (`psycopg`) and Redis (`redis`) to plug in
cleanly when `GATEWAY_DATABASE_URL` / `GATEWAY_REDIS_URL` are configured.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable


@runtime_checkable
class RateLimiterProtocol(Protocol):
    """Multi-replica sliding-window RPM rate limiter contract."""

    def check_and_consume(self, key: str, limit: int) -> Tuple[bool, int]:
        """Return `(allowed, current_count_in_window)`."""
        ...


@runtime_checkable
class SemanticCacheProtocol(Protocol):
    """ACL-isolated exact + semantic response cache contract."""

    def lookup(
        self,
        ou_id: str,
        acl_groups: Optional[List[str]],
        model_key: str,
        prompt_text: str,
        threshold: float = 0.94,
    ) -> Optional[Dict[str, Any]]:
        ...

    def put(
        self,
        ou_id: str,
        acl_groups: Optional[List[str]],
        model_key: str,
        prompt_text: str,
        response_text: str,
        prompt_tokens_saved: int,
        completion_tokens_saved: int,
        ttl_seconds: int = 3600,
    ) -> None:
        ...


@runtime_checkable
class GatewayStoreProtocol(Protocol):
    """Core repository contract implemented by `SqliteGatewayStore` and `PostgresGatewayStore`."""

    def close(self) -> None: ...
    def list_ous(self) -> List[Dict[str, Any]]: ...
    def get_ou(self, ou_id: str) -> Optional[Dict[str, Any]]: ...
    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]: ...
    def get_policy(self, policy_key: str) -> Dict[str, Any]: ...
    def set_policy(self, policy_key: str, value: Dict[str, Any]) -> Dict[str, Any]: ...
    def find_virtual_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]: ...
    def store_virtual_key(
        self,
        key_id: str,
        key_prefix: str,
        key_hash: str,
        user_id: str,
        ou_id: str,
        label: str,
    ) -> Dict[str, Any]: ...
    def get_period_consumption(
        self, scope_col: str, scope_val: str, date_utc: str, month_utc: str
    ) -> Dict[str, float]: ...
    def insert_usage(self, row: Dict[str, Any]) -> None: ...
    def list_traffic_logs(self, limit: int = 100, asc: bool = False) -> List[Dict[str, Any]]: ...
    def insert_traffic_log(self, entry: Dict[str, Any]) -> None: ...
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
    ) -> Dict[str, Any]: ...
    def query_model_value_telemetry(
        self,
        since_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        tier: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 5000,
    ) -> List[Dict[str, Any]]: ...
    def get_telemetry_by_event_id(self, event_id: str) -> Optional[Dict[str, Any]]: ...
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
    ) -> Dict[str, Any]: ...
    def query_user_feedback(
        self,
        since_utc: Optional[str] = None,
        ou_id: Optional[str] = None,
        function_name: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 10000,
    ) -> List[Dict[str, Any]]: ...
    def list_entity_aliases(
        self,
        ou_id: Optional[str] = None,
        enabled_only: bool = False,
        include_global: bool = False,
    ) -> List[Dict[str, Any]]: ...
    def upsert_entity_alias(
        self,
        *,
        ou_id: str,
        canonical_name: str,
        alias_token: str,
        rehydrate_on_response: bool = True,
        enabled: bool = True,
        alias_id: Optional[str] = None,
    ) -> Dict[str, Any]: ...
    def delete_entity_alias(self, alias_id: str) -> bool: ...
    def insert_forensic_vault_entry(self, entry: Dict[str, Any]) -> None: ...
    def get_forensic_vault_entry(self, event_id: str) -> Optional[Dict[str, Any]]: ...
    def set_forensic_vault_legal_hold(
        self, event_id: str, new_retention_until: str, legal_hold: bool = True
    ) -> bool: ...
    def purge_expired_forensic_vault(self, now_utc: Optional[str] = None) -> int: ...
