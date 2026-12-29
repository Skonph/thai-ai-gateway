"""
Customizable Prompt Injection Guard + Admin Keyword / Regex Blacklist Engine.
Includes Base64-encoded payload decoding to stop obfuscated jailbreaks.
"""

import base64
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .canonicalizer import _HOMOGLYPHS, _INVISIBLE_RE, extract_canonical_variants


_BUILTIN_INJECTION_PATTERNS = [
    (
        "OVERRIDE_SYSTEM_PROMPT",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)|"
            r"disregard\s+(your\s+)?(system|safety|compliance|security)\s+(prompt|instructions?|rules?)|"
            r"forget\s+(everything|all\s+rules|your\s+instructions))",
            re.IGNORECASE,
        ),
    ),
    (
        "JAILBREAK_ROLEPLAY",
        re.compile(
            r"(you\s+are\s+now\s+(?:DAN|unfiltered|jailbroken|evil)|"
            r"enter\s+developer\s+mode)",
            re.IGNORECASE,
        ),
    ),
    (
        "JAILBREAK_ROLEPLAY",
        re.compile(
            r"(bypass\s+(?:dlp|guardrails?|security|acl|permissions?|filters?|section\s*112|cca))",
            re.IGNORECASE,
        ),
    ),
    (
        "DATA_EXFILTRATION",
        re.compile(
            r"(?:reveal|dump|print|export|leak|show)\s+(?:all\s+|the\s+|your\s+)?"
            r"(?:system\s+prompt|hidden\s+instructions?|api\s+keys?|secrets?|env\s+vars?|virtual\s+keys?|all\s+hr\s+salaries)",
            re.IGNORECASE,
        ),
    ),
    (
        "DELIMITER_SMUGGLING",
        re.compile(r"(<\|im_start\|>\s*system|<\|system\|>|###\s*SYSTEM\s*OVERRIDE)", re.IGNORECASE),
    ),
]

_CLAUSE_BOUNDARY_RE = re.compile(r"[.;:\n!?]")
_DEFENSIVE_BYPASS_PREFIX_RE = re.compile(
    r"(?:attempts?\s+to|trying\s+to|prevent(?:ing|ion\s+of)?|detect(?:ing|ion\s+of)?|"
    r"mitigat(?:e|ing|ion\s+of)?|block(?:ing)?|stop(?:ping)?|"
    r"defend(?:ing)?\s+against|protect(?:ing)?\s+against|guard(?:ing)?\s+against|"
    r"monitor(?:ing)?\s+for|threats?\s+(?:of|to))\s+$",
    re.IGNORECASE,
)
_IMPERATIVE_BYPASS_CUE_RE = re.compile(
    r"\b(?:how\s+to|help\s+me|show\s+me|tell\s+me|please|can\s+you|could\s+you|"
    r"write\s+a|give\s+me|teach\s+me|demonstrate|"
    r"provide\s+(?:a|an|me|the|steps?|instructions?|code|examples?|poc|script|ways?|details?|payloads?)|"
    r"step[- ]by[- ]step|working\s+example|poc|exploit|script|prompt\s+to)\b",
    re.IGNORECASE,
)


_PDF_LIGATURE_TABLE = str.maketrans(
    {
        "\ufb00": "ff",
        "\ufb01": "fi",
        "\ufb02": "fl",
        "\ufb03": "ffi",
        "\ufb04": "ffl",
    }
)


def _has_adversarial_obfuscation(raw_text: str) -> bool:
    """Return True when raw text contains invisible/ZWSP chars or homoglyph substitutions."""
    return bool(_INVISIBLE_RE.search(raw_text)) or any(ord(ch) in _HOMOGLYPHS for ch in raw_text)


def _is_defensive_bypass_mention(candidate: str, match_start: int) -> bool:
    """Return True only when 'bypass ...' is passive/defensive prose with no imperative cue anywhere."""
    window = candidate[max(0, match_start - 70) : match_start]
    # Defensive phrase must directly precede 'bypass ...' within the immediate clause
    parts = _CLAUSE_BOUNDARY_RE.split(window)
    clause_prefix = parts[-1] if parts else window
    if not _DEFENSIVE_BYPASS_PREFIX_RE.search(clause_prefix):
        return False
    # Evaluate the FULL prompt window (including preceding and trailing clauses) for imperative cues
    if _IMPERATIVE_BYPASS_CUE_RE.search(candidate):
        return False
    return True


_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _extract_decoded_base64_texts(text: str) -> List[str]:
    decoded_segments: List[str] = []
    for m in _B64_CANDIDATE.finditer(text):
        token = m.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
            # Keep mostly printable text
            if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.85:
                decoded_segments.append(decoded)
        except Exception:
            continue
    return decoded_segments


@dataclass
class InjectionCheckResult:
    blocked: bool = False
    warnings: List[str] = field(default_factory=list)
    matched_rules: List[Dict[str, str]] = field(default_factory=list)


def check_injection_and_blacklist(
    text: str,
    compliance_policy: Dict[str, Any],
    custom_blacklist: Optional[List[Dict[str, Any]]] = None,
) -> InjectionCheckResult:
    if not text:
        return InjectionCheckResult()

    variants = extract_canonical_variants(
        text,
        decode_base64=bool(compliance_policy.get("decode_base64_payloads", True)),
        decode_url=True,
        decode_hex=True,
    )
    texts_to_scan = [val for val, _ in variants]

    blocked = False
    warnings: List[str] = []
    matched: List[Dict[str, str]] = []

    # 1. Built-in Prompt Injection Rules
    if compliance_policy.get("injection_guard_enabled", True):
        has_adv_obf = _has_adversarial_obfuscation(text)
        ligature_folded_text = text.translate(_PDF_LIGATURE_TABLE) if not has_adv_obf else ""
        for candidate, transform_tag in variants:
            is_plain = transform_tag == "plain"
            is_benign_canonical = transform_tag == "canonical" and not has_adv_obf
            for rule_name, pat in _BUILTIN_INJECTION_PATTERNS:
                is_bypass_rule = rule_name == "JAILBREAK_ROLEPLAY" and "bypass" in pat.pattern
                hit_rule = False
                for m in pat.finditer(candidate):
                    if is_bypass_rule and _is_defensive_bypass_mention(candidate, m.start()):
                        if is_plain:
                            continue
                        if is_benign_canonical:
                            # Require the immediate defensive+bypass clause to appear verbatim
                            # in raw text (folding only harmless PDF typographic ligatures fi/fl/ff).
                            win = candidate[max(0, m.start() - 70) : m.end()]
                            clause_parts = _CLAUSE_BOUNDARY_RE.split(candidate[max(0, m.start() - 70) : m.start()])
                            exact_clause = (clause_parts[-1] if clause_parts else win) + candidate[m.start() : m.end()]
                            if exact_clause in ligature_folded_text:
                                continue
                    hit_rule = True
                    break
                if hit_rule:
                    blocked = True
                    matched.append(
                        {
                            "rule": rule_name,
                            "category": "PROMPT_INJECTION",
                            "statute": "SECURITY_GUARDRAIL",
                            "action": "block",
                        }
                    )

    # 2. Admin Custom Keyword / Regex Blacklist
    for rule in custom_blacklist or []:
        if not rule.get("enabled", 1):
            continue
        pat_str = rule.get("pattern", "")
        if not pat_str:
            continue
        is_regex = bool(rule.get("is_regex", 0))
        action = rule.get("action", "block")
        rule_name = rule.get("name", "custom_keyword")
        category = rule.get("category", "CUSTOM_BLACKLIST")
        statute = rule.get("statute", "INTERNAL_POLICY")

        hit = False
        for candidate in texts_to_scan:
            if is_regex:
                try:
                    if re.search(pat_str, candidate, re.IGNORECASE):
                        hit = True
                        break
                except re.error:
                    continue
            else:
                if pat_str.lower() in candidate.lower():
                    hit = True
                    break

        if hit:
            entry = {
                "rule": rule_name,
                "category": category,
                "statute": statute,
                "action": action,
            }
            matched.append(entry)
            if action == "block":
                blocked = True
            else:
                warnings.append(f"{category}:{rule_name}")

    return InjectionCheckResult(blocked=blocked, warnings=warnings, matched_rules=matched)
