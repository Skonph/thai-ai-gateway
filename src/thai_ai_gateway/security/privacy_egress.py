"""
Privacy Egress Policy Engine — Stateless, Zero-Provider-Cache LLM Dispatch.

Controls:
  - `disable_provider_prompt_caching`: suppresses Bedrock cachePoint, Anthropic cache_control,
    and OpenAI/OpenRouter prompt-cache hints.
  - `force_stateless_egress`: injects `store: false` on OpenAI-compatible payloads and strips
    stateful fields (`thread_id`, `previous_response_id`, `assistant_id`, `conversation_id`).
  - `strip_upstream_user_id`: removes raw `user` / `user_id` fields so emails/IDs never leave.
  - `disable_local_semantic_cache_ous`: OUs (or `"*"`) forced to bypass local semantic cache.

Environment override:
  - `GATEWAY_STRICT_STATELESS_EGRESS=true` forces caching/stateless/user-ID stripping ON
    regardless of stored policy.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

DEFAULT_PRIVACY_EGRESS: Dict[str, Any] = {
    "disable_provider_prompt_caching": False,
    "force_stateless_egress": False,
    "strip_upstream_user_id": True,
    "disable_local_semantic_cache_ous": [],
}

_STATEFUL_FIELDS = ("thread_id", "previous_response_id", "assistant_id", "conversation_id")
_PROMPT_CACHE_FIELDS = ("prompt_cache_key", "prompt_cache_retention", "cache_control")
_OPENAI_COMPAT_KINDS = frozenset({"openai", "cloudflare", "openrouter"})


def _env_strict_stateless() -> bool:
    return os.getenv("GATEWAY_STRICT_STATELESS_EGRESS", "").strip().lower() in ("1", "true", "yes", "on")


def resolve_effective_privacy_egress(stored: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Merge defaults, stored `privacy_egress` policy, and strict env override."""
    raw = stored if isinstance(stored, dict) else {}
    raw_ous = raw.get("disable_local_semantic_cache_ous")
    ou_list: List[str] = (
        [str(x).strip().lower() for x in raw_ous if str(x).strip()]
        if isinstance(raw_ous, list)
        else []
    )
    eff: Dict[str, Any] = {
        "disable_provider_prompt_caching": bool(raw.get("disable_provider_prompt_caching", False)),
        "force_stateless_egress": bool(raw.get("force_stateless_egress", False)),
        "strip_upstream_user_id": bool(raw.get("strip_upstream_user_id", True)),
        "disable_local_semantic_cache_ous": ou_list,
    }
    strict = _env_strict_stateless()
    if strict:
        eff["disable_provider_prompt_caching"] = True
        eff["force_stateless_egress"] = True
        eff["strip_upstream_user_id"] = True
        eff["env_strict_override"] = True
    else:
        eff["env_strict_override"] = False
    return eff


def ou_bypasses_local_cache(ou_id: str, privacy_egress: Optional[Dict[str, Any]]) -> bool:
    """Return True when `ou_id` (or wildcard `"*"`) is excluded from local semantic cache."""
    if not privacy_egress:
        return False
    ous = privacy_egress.get("disable_local_semantic_cache_ous") or []
    norm_ous = {str(x).strip().lower() for x in ous if str(x).strip()}
    norm_ou = str(ou_id or "").strip().lower()
    return "*" in norm_ous or (bool(norm_ou) and norm_ou in norm_ous)


def caller_privacy_egress_summary(ou_id: str, privacy_egress: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return caller-safe privacy_egress booleans without exposing other OUs' identifiers."""
    eff = resolve_effective_privacy_egress(privacy_egress)
    return {
        "disable_provider_prompt_caching": bool(eff.get("disable_provider_prompt_caching", False)),
        "force_stateless_egress": bool(eff.get("force_stateless_egress", False)),
        "strip_upstream_user_id": bool(eff.get("strip_upstream_user_id", True)),
        "env_strict_override": bool(eff.get("env_strict_override", False)),
        "local_semantic_cache_bypassed": ou_bypasses_local_cache(ou_id, eff),
    }


def strip_anthropic_cache_control(obj: Any) -> Any:
    """Recursively strip `cache_control` keys from Anthropic system/message content blocks."""
    if isinstance(obj, dict):
        return {k: strip_anthropic_cache_control(v) for k, v in obj.items() if k != "cache_control"}
    if isinstance(obj, list):
        return [strip_anthropic_cache_control(item) for item in obj]
    return obj


def sanitize_outbound_payload(
    payload: Dict[str, Any],
    *,
    provider_kind: str = "openai",
    privacy_egress: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return a sanitized shallow/recursive copy of an outbound upstream LLM request payload."""
    eff = resolve_effective_privacy_egress(privacy_egress)
    clean: Dict[str, Any] = dict(payload)

    if eff["disable_provider_prompt_caching"]:
        for key in _PROMPT_CACHE_FIELDS:
            clean.pop(key, None)
        if "system" in clean:
            clean["system"] = strip_anthropic_cache_control(clean["system"])
        if "messages" in clean:
            clean["messages"] = strip_anthropic_cache_control(clean["messages"])

    if eff["force_stateless_egress"]:
        for key in _STATEFUL_FIELDS:
            clean.pop(key, None)
        if (provider_kind or "").strip().lower() in _OPENAI_COMPAT_KINDS:
            clean["store"] = False

    if eff["strip_upstream_user_id"]:
        clean.pop("user", None)
        clean.pop("user_id", None)

    return clean
