"""
Virtual Key Broker & Multi-Level Quota Engine (Individual User + Organizational Unit).
Handles key issuance (SHA-256), authentication, revocation, soft budget warnings (80%),
hard token/USD/RPM quota enforcement (429), usage ledger recording, and CSV FinOps export.
"""

import csv
import hashlib
import io
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..security.rate_limiter import SlidingWindowRateLimiter
from ..storage.sqlite_store import SqliteGatewayStore
from .pricing import PricingCatalog


@dataclass
class AuthContext:
    key_id: str
    key_prefix: str
    user: Dict[str, Any]
    ou: Dict[str, Any]


@dataclass
class QuotaCheckResult:
    allowed: bool
    status_code: int = 200
    reason: str = "ok"
    warnings: List[str] = field(default_factory=list)


class KeySuspendedError(Exception):
    """Raised when a Virtual API Key is temporarily suspended by violation remediation."""

    def __init__(self, key_id: str, suspended_until: str, reason: str):
        self.key_id = key_id
        self.suspended_until = suspended_until
        self.reason = reason
        super().__init__(
            f"Virtual API key '{key_id}' is suspended until {suspended_until} due to policy remediation: {reason}"
        )


class QuotaBroker:
    def __init__(
        self,
        store: SqliteGatewayStore,
        pricing: Optional[PricingCatalog] = None,
        rate_limiter: Optional[SlidingWindowRateLimiter] = None,
    ):
        self.store = store
        self.pricing = pricing or PricingCatalog()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(window_seconds=60)

    def issue_virtual_key(self, user_id: str, label: str = "API Key") -> Dict[str, Any]:
        user = self.store.get_user(user_id)
        if not user:
            raise ValueError(f"Unknown user_id: {user_id}")
        raw_secret = f"tgw_live_{secrets.token_hex(4)}_{secrets.token_hex(12)}"
        key_id = f"key-{secrets.token_hex(6)}"
        key_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        meta = self.store.store_virtual_key(
            key_id=key_id,
            key_prefix=raw_secret[:17],
            key_hash=key_hash,
            user_id=user["user_id"],
            ou_id=user["ou_id"],
            label=label,
        )
        return {**meta, "virtual_key": raw_secret}

    def authenticate_key(self, raw_key: str) -> Optional[AuthContext]:
        if not raw_key:
            return None
        token = raw_key.replace("Bearer ", "", 1).strip() if raw_key.startswith("Bearer ") else raw_key.strip()
        if not token:
            return None
        key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        vk = self.store.find_virtual_key_by_hash(key_hash)
        if not vk or not vk.get("active", 0):
            return None
        sup_until = vk.get("suspended_until")
        if sup_until:
            try:
                until_dt = datetime.fromisoformat(str(sup_until))
                if until_dt.tzinfo is None:
                    until_dt = until_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) < until_dt:
                    raise KeySuspendedError(
                        key_id=vk["key_id"],
                        suspended_until=str(sup_until),
                        reason=str(vk.get("suspension_reason") or "Policy violation strike threshold reached"),
                    )
                self.store.unsuspend_virtual_key(vk["key_id"])
            except ValueError:
                self.store.unsuspend_virtual_key(vk["key_id"])
        user = self.store.get_user(vk["user_id"])
        ou = self.store.get_ou(vk["ou_id"])
        if not user or not ou:
            return None
        return AuthContext(key_id=vk["key_id"], key_prefix=vk["key_prefix"], user=user, ou=ou)

    def revoke_key(self, key_id: str) -> bool:
        return self.store.revoke_virtual_key(key_id)

    def unsuspend_key(self, key_id: str) -> bool:
        return self.store.unsuspend_virtual_key(key_id)

    def check_preflight_quota(self, ctx: AuthContext, requested_model: str, estimated_prompt_tokens: int = 0) -> QuotaCheckResult:
        user = ctx.user
        ou = ctx.ou

        # 1. OU allowed models check
        allowed_models = ou.get("allowed_models", ["*"])
        if "*" not in allowed_models and requested_model != "auto" and requested_model not in allowed_models:
            return QuotaCheckResult(
                allowed=False,
                status_code=403,
                reason=f"Model '{requested_model}' is not authorized for OU '{ou['ou_id']}'",
            )

        # 2. CCA Sec 11 / FinOps RPM rate limits (User + OU)
        user_ok, _ = self.rate_limiter.check_and_consume(f"user:{user['user_id']}", int(user.get("rpm_limit", 60)))
        if not user_ok:
            return QuotaCheckResult(
                allowed=False,
                status_code=429,
                reason=f"User '{user['user_id']}' exceeded RPM limit ({user['rpm_limit']} req/min)",
            )
        ou_ok, _ = self.rate_limiter.check_and_consume(f"ou:{ou['ou_id']}", int(ou.get("rpm_limit", 120)))
        if not ou_ok:
            return QuotaCheckResult(
                allowed=False,
                status_code=429,
                reason=f"OU '{ou['ou_id']}' exceeded RPM limit ({ou['rpm_limit']} req/min)",
            )

        # 3. Token & USD consumption checks (Daily + Monthly for User & OU)
        now = datetime.now(timezone.utc)
        date_utc = now.strftime("%Y-%m-%d")
        month_utc = now.strftime("%Y-%m")

        u_cons = self.store.get_period_consumption("user_id", user["user_id"], date_utc, month_utc)
        o_cons = self.store.get_period_consumption("ou_id", ou["ou_id"], date_utc, month_utc)

        warnings: List[str] = []

        checks = [
            ("User daily tokens", u_cons["daily_tokens"] + estimated_prompt_tokens, float(user["daily_token_limit"])),
            ("User monthly tokens", u_cons["monthly_tokens"] + estimated_prompt_tokens, float(user["monthly_token_limit"])),
            ("User daily budget USD", u_cons["daily_cost_usd"], float(user["daily_budget_usd"])),
            ("User monthly budget USD", u_cons["monthly_cost_usd"], float(user["monthly_budget_usd"])),
            ("OU daily tokens", o_cons["daily_tokens"] + estimated_prompt_tokens, float(ou["daily_token_limit"])),
            ("OU monthly tokens", o_cons["monthly_tokens"] + estimated_prompt_tokens, float(ou["monthly_token_limit"])),
            ("OU daily budget USD", o_cons["daily_cost_usd"], float(ou["daily_budget_usd"])),
            ("OU monthly budget USD", o_cons["monthly_cost_usd"], float(ou["monthly_budget_usd"])),
        ]

        for label, current_val, limit_val in checks:
            if limit_val <= 0:
                return QuotaCheckResult(allowed=False, status_code=429, reason=f"{label} quota is zero")
            # Hard exceed check: >= limit for budgets, > limit for projected tokens (or >= if already at cap)
            if current_val > limit_val or ("budget" in label and current_val >= limit_val):
                return QuotaCheckResult(
                    allowed=False,
                    status_code=429,
                    reason=f"{label} quota exceeded ({current_val:.4f} / {limit_val:.4f})",
                )
            ratio = current_val / limit_val
            if ratio >= 0.80:
                warnings.append(f"{label} at {ratio * 100:.1f}%")

        return QuotaCheckResult(allowed=True, status_code=200, reason="ok", warnings=warnings)

    def record_usage(
        self,
        ctx: AuthContext,
        provider: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        tokens_saved: int = 0,
        cache_hit: bool = False,
        completion_tokens_avoided: int = 0,
    ) -> Dict[str, float]:
        now = datetime.now(timezone.utc)
        cost_usd, cost_thb = self.pricing.calculate_cost(model, prompt_tokens, completion_tokens)
        cost_saved_usd = self.pricing.estimate_savings_usd(
            model, tokens_saved=tokens_saved, cache_hit=cache_hit, completion_tokens_avoided=completion_tokens_avoided
        )
        self.store.insert_usage(
            {
                "timestamp_utc": now.isoformat(),
                "date_utc": now.strftime("%Y-%m-%d"),
                "month_utc": now.strftime("%Y-%m"),
                "user_id": ctx.user["user_id"],
                "ou_id": ctx.ou["ou_id"],
                "key_id": ctx.key_id,
                "provider": provider,
                "model": model,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
                "tokens_saved": tokens_saved,
                "cost_usd": cost_usd,
                "cost_thb": cost_thb,
                "cost_saved_usd": cost_saved_usd,
                "cache_hit": cache_hit,
            }
        )
        return {"cost_usd": cost_usd, "cost_thb": cost_thb, "cost_saved_usd": cost_saved_usd}

    def get_finops_report(self) -> Dict[str, Any]:
        report = self.store.get_finops_aggregations()
        report["thb_per_usd"] = self.pricing.thb_per_usd
        return report

    def export_finops_csv(self) -> str:
        report = self.get_finops_report()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["scope", "id", "ou_id", "requests", "total_tokens", "tokens_saved", "cost_usd", "cost_thb", "cost_saved_usd"])
        for row in report["by_ou"]:
            writer.writerow(["OU", row["ou_id"], row["ou_id"], row["requests"], row["total_tokens"], row["tokens_saved"], row["cost_usd"], row["cost_thb"], row["cost_saved_usd"]])
        for row in report["by_user"]:
            writer.writerow(["USER", row["user_id"], row["ou_id"], row["requests"], row["total_tokens"], row["tokens_saved"], row["cost_usd"], row["cost_thb"], row["cost_saved_usd"]])
        return buf.getvalue()
