"""
Reversible Runtime Entity / Client-Name Aliasing Engine.

Keeps tenant-sensitive client, company, and project names strictly inside runtime
storage (`entity_aliases` table scoped by `ou_id` or `"*"` global scope) — never
in Git-tracked rule packs (`config/rule_packs/`).

Security invariants:
  - Uses `re.escape(canonical_name)` for ReDoS-safe literal matching.
  - Validates `alias_token` strictly against `^\\[[A-Z0-9_-]{3,32}\\]$`.
  - Applies longest `canonical_name` first to avoid partial shadowing.
  - Populates `rehydrate_map` only for aliases actually matched and marked
    `rehydrate_on_response=True`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

ALIAS_TOKEN_RE = re.compile(r"^\[[A-Z0-9_-]{3,32}\]$")
_ASCII_WORD_CHAR_RE = re.compile(r"[A-Za-z0-9_]")
MAX_CANONICAL_NAME_LEN = 160


def validate_alias_token(token: str) -> str:
    cleaned = str(token or "").strip()
    if not ALIAS_TOKEN_RE.fullmatch(cleaned):
        raise ValueError(
            "Invalid alias_token format: must match ^\\[[A-Z0-9_-]{3,32}\\]$ (e.g. [CLIENT_01])"
        )
    return cleaned


def validate_canonical_name(name: str) -> str:
    cleaned = str(name or "").strip()
    if not cleaned:
        raise ValueError("canonical_name cannot be empty")
    if len(cleaned) > MAX_CANONICAL_NAME_LEN:
        raise ValueError(f"canonical_name exceeds {MAX_CANONICAL_NAME_LEN} character limit")
    return cleaned


def _literal_pattern_str(canonical_name: str) -> str:
    escaped = re.escape(canonical_name)
    prefix = r"(?<![A-Za-z0-9_])" if _ASCII_WORD_CHAR_RE.match(canonical_name[0]) else ""
    suffix = r"(?![A-Za-z0-9_])" if _ASCII_WORD_CHAR_RE.match(canonical_name[-1]) else ""
    return f"{prefix}{escaped}{suffix}"


def _compile_literal_pattern(canonical_name: str) -> re.Pattern[str]:
    return re.compile(_literal_pattern_str(canonical_name), re.IGNORECASE)


@dataclass
class AliasApplyResult:
    transformed_text: str
    applied_count: int = 0
    rehydrate_map: Dict[str, str] = field(default_factory=dict)
    applied_tokens: List[str] = field(default_factory=list)


def apply_entity_aliases(text: str, aliases: List[Dict[str, Any]]) -> AliasApplyResult:
    """Replace matched runtime entity names with alias tokens (ReDoS-safe, single-pass, case-insensitive)."""
    if not text or not aliases:
        return AliasApplyResult(transformed_text=text or "")

    # Filter valid enabled rules, deduplicate by canonical_name (case-insensitive), longest first
    dedup: Dict[str, Dict[str, Any]] = {}
    for a in aliases:
        if not a.get("enabled", True):
            continue
        canonical = str(a.get("canonical_name") or "").strip()
        token = str(a.get("alias_token") or "").strip()
        if not canonical or not token or not ALIAS_TOKEN_RE.fullmatch(token):
            continue
        key = canonical.lower()
        if key not in dedup:
            dedup[key] = {
                "canonical_name": canonical,
                "alias_token": token,
                "rehydrate_on_response": bool(a.get("rehydrate_on_response", True)),
            }

    if not dedup:
        return AliasApplyResult(transformed_text=text)

    active = sorted(dedup.values(), key=lambda a: len(a["canonical_name"]), reverse=True)
    combined = re.compile(
        "|".join(_literal_pattern_str(rule["canonical_name"]) for rule in active),
        re.IGNORECASE,
    )

    applied_count = 0
    rehydrate_map: Dict[str, str] = {}
    applied_tokens: List[str] = []

    def _replace(match: re.Match[str]) -> str:
        nonlocal applied_count
        rule = dedup[match.group(0).lower()]
        token = rule["alias_token"]
        applied_count += 1
        if token not in applied_tokens:
            applied_tokens.append(token)
        if rule["rehydrate_on_response"]:
            rehydrate_map[token] = rule["canonical_name"]
        return token

    # Single-pass substitution prevents subsequent rules from re-scanning or chaining emitted tokens
    work = combined.sub(_replace, text)
    return AliasApplyResult(
        transformed_text=work,
        applied_count=applied_count,
        rehydrate_map=rehydrate_map,
        applied_tokens=applied_tokens,
    )


def rehydrate_entity_aliases(text: str, rehydrate_map: Dict[str, str]) -> str:
    """Restore alias tokens back to canonical names for authenticated local callers."""
    if not text or not rehydrate_map:
        return text or ""
    work = text
    # Longest token first avoids partial overlap issues
    for token in sorted(rehydrate_map.keys(), key=len, reverse=True):
        if token in work:
            work = work.replace(token, rehydrate_map[token])
    return work
