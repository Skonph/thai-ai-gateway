"""
Customizable PII / PDPA Engine with Block, Full Mask, Partial Mask, and Audit-Only modes.
Supports built-in Thai PDPA & global entities plus runtime admin custom regex rules.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .canonicalizer import has_obfuscation_delta, normalize_text


def valid_thai_cid(digits: str) -> bool:
    """Validate 13-digit Thai National ID checksum (mod-11)."""
    if len(digits) != 13 or not digits.isdigit() or digits[0] in ("0", "9"):
        return False
    total = sum(int(digits[i]) * (13 - i) for i in range(12))
    check = (11 - (total % 11)) % 10
    return check == int(digits[12])


def valid_luhn(digits: str) -> bool:
    """Validate payment card number using Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_partial_email(raw: str, mask_char: str = "*") -> str:
    local, domain = raw.split("@", 1)
    if len(local) <= 1:
        masked_local = mask_char
    elif len(local) == 2:
        masked_local = local[0] + mask_char
    else:
        masked_local = local[:2] + (mask_char * (len(local) - 2))
    return f"{masked_local}@{domain}"


def _mask_partial_keep_digits(raw: str, keep_start: int, keep_end: int, mask_char: str = "*") -> str:
    """Preserve formatting separators while masking middle alphanumeric characters."""
    alnum_positions = [i for i, ch in enumerate(raw) if ch.isalnum()]
    total = len(alnum_positions)
    if total <= keep_start + keep_end:
        return mask_char * len(raw)
    to_mask = set(alnum_positions[keep_start : total - keep_end])
    return "".join(mask_char if i in to_mask else ch for i, ch in enumerate(raw))


def _apply_partial_mask(category: str, raw: str, keep_prefix: int = 2, keep_suffix: int = 2, mask_char: str = "*") -> str:
    if category == "EMAIL" and "@" in raw:
        return _mask_partial_email(raw, mask_char=mask_char)
    if category == "THAI_MOBILE":
        # Preserve +66 or 08x prefix (3 digits) and last 4 digits: 081-234-5678 -> 081-***-5678
        ks = 4 if raw.startswith("+66") else 3
        return _mask_partial_keep_digits(raw, keep_start=ks, keep_end=4, mask_char=mask_char)
    if category == "CREDIT_CARD":
        # 4532-1234-5678-9012 -> ****-****-****-9012
        return _mask_partial_keep_digits(raw, keep_start=0, keep_end=4, mask_char=mask_char)
    if category == "THAI_NATIONAL_ID":
        # 1-1004-00234-56-1 -> 1-XXXX-XXXXX-56-1
        return _mask_partial_keep_digits(raw, keep_start=1, keep_end=3, mask_char="X")
    if category == "THAI_BANK_ACCOUNT":
        return _mask_partial_keep_digits(raw, keep_start=0, keep_end=4, mask_char=mask_char)
    return _mask_partial_keep_digits(raw, keep_start=keep_prefix, keep_suffix=keep_suffix, mask_char=mask_char) if False else _mask_partial_keep_digits(raw, keep_prefix, keep_suffix, mask_char=mask_char)


# Ordered from highest specificity to lowest to avoid overlapping collisions
_BUILTIN_DETECTORS = [
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(
            r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
            r"(?:[\s\S]{0,4096}?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----)?"
        ),
        "[REDACTED_PRIVATE_KEY_BLOCK]",
        26,
        24,
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
        2,
        4,
    ),
    (
        "API_SECRET_TOKEN",
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|tgw_live_[A-Za-z0-9_]{12,}|Bearer\s+[A-Za-z0-9._-]{16,})\b"),
        "[REDACTED_API_TOKEN]",
        4,
        4,
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED_CARD]",
        0,
        4,
    ),
    (
        "THAI_NATIONAL_ID",
        re.compile(r"\b\d{1}-?\d{4}-?\d{5}-?\d{2}-?\d{1}\b"),
        "[REDACTED_THAI_ID]",
        1,
        3,
    ),
    (
        "THAI_MOBILE",
        re.compile(r"(?:\+66|0)[689]\d{1}-?\d{3}-?\d{4}\b"),
        "[REDACTED_TH_PHONE]",
        3,
        4,
    ),
    (
        "THAI_BANK_ACCOUNT",
        re.compile(
            r"(?i)(?:bank\s*(?:acct|account)|account\s*no\.?|acct\.?|kbank|scb|bbl|ktb|เลขบัญชี|บัญชี)\s*[:#\-]?\s*(\d{3}-?\d{1}-?\d{5}-?\d{1}|\d{10})"
        ),
        "[REDACTED_BANK_ACCOUNT]",
        0,
        4,
    ),
    (
        "PASSPORT_NO",
        re.compile(r"(?i)(?:passport(?:\s*no\.?)?|หนังสือเดินทาง)\s*[:#\-]?\s*([A-Z]{1,2}\d{6,8})"),
        "[REDACTED_PASSPORT]",
        2,
        2,
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
        2,
        0,
    ),
]


@dataclass
class PiiFinding:
    category: str
    action: str
    count: int
    samples: List[str] = field(default_factory=list)


@dataclass
class PiiScanResult:
    transformed_text: str
    blocked: bool = False
    block_reasons: List[str] = field(default_factory=list)
    findings: List[PiiFinding] = field(default_factory=list)
    requires_thailand_residency: bool = False


def scan_and_protect_pii(
    text: str,
    pii_policy: Dict[str, Any],
    custom_rules: Optional[List[Dict[str, Any]]] = None,
) -> PiiScanResult:
    """
    Screen text using built-in PII/PDPA detectors + admin custom regex rules.
    Applies configured per-entity actions: block | mask_full | mask_partial | audit_only.
    """
    if not text:
        return PiiScanResult(transformed_text=text)

    entities_cfg = pii_policy.get("entities", {})
    def _scan_single_pass(
        target_text: str,
        *,
        record_findings: bool = True,
    ) -> Tuple[str, bool, List[str], List[PiiFinding], bool]:
        work = target_text
        f_map: Dict[str, PiiFinding] = {}
        blk = False
        b_reasons: List[str] = []
        req_th = False

        def _rec(category: str, action: str, masked_sample: str, residency_pin: bool) -> None:
            nonlocal blk, req_th
            if residency_pin:
                req_th = True
            if action == "block":
                blk = True
                reason = f"PII_BLOCKED:{category}"
                if reason not in b_reasons:
                    b_reasons.append(reason)
            if record_findings:
                if category not in f_map:
                    f_map[category] = PiiFinding(category=category, action=action, count=0, samples=[])
                f_map[category].count += 1
                if len(f_map[category].samples) < 3:
                    f_map[category].samples.append(masked_sample)

        # 1. Built-in detectors
        for category, pattern, full_tag, kp, ks in _BUILTIN_DETECTORS:
            default_act = "block" if category in ("PRIVATE_KEY_BLOCK", "AWS_ACCESS_KEY", "API_SECRET_TOKEN") else "mask_partial"
            cfg = entities_cfg.get(category, {"enabled": True, "action": default_act, "residency_pin": True})
            if not cfg.get("enabled", True):
                continue
            action = cfg.get("action", "mask_partial")
            residency_pin = bool(cfg.get("residency_pin", True))

            matches = list(pattern.finditer(work))
            if not matches:
                continue

            spans: List[Tuple[int, int, str]] = []
            for m in matches:
                group_idx = 1 if m.lastindex else 0
                raw_val = m.group(group_idx)
                digits = re.sub(r"\D", "", raw_val)

                if category == "THAI_NATIONAL_ID":
                    if not valid_thai_cid(digits):
                        continue
                elif category == "CREDIT_CARD":
                    if len(digits) == 13 and valid_thai_cid(digits):
                        continue
                    if not valid_luhn(digits):
                        continue

                start, end = m.span(group_idx)
                if action == "mask_partial":
                    repl = _apply_partial_mask(category, raw_val, keep_prefix=kp, keep_suffix=ks)
                elif action == "mask_full":
                    repl = full_tag
                elif action == "block":
                    repl = full_tag
                else:  # audit_only
                    repl = raw_val
                spans.append((start, end, repl))

            if spans:
                for start, end, repl in reversed(spans):
                    if action != "audit_only":
                        work = work[:start] + repl + work[end:]
                    _rec(category, action, repl if action != "audit_only" else f"[AUDIT:{category}]", residency_pin)

        # 2. Custom Admin Regex Rules
        for rule in custom_rules or []:
            if not rule.get("enabled", 1):
                continue
            name = rule["name"]
            action = rule.get("action", "mask_partial")
            kp = int(rule.get("keep_prefix", 2))
            ks = int(rule.get("keep_suffix", 2))
            mc = rule.get("mask_char", "*") or "*"
            try:
                compiled = re.compile(rule["pattern"])
            except re.error:
                continue

            matches = list(compiled.finditer(work))
            if not matches:
                continue

            for m in reversed(matches):
                raw_val = m.group(0)
                if action == "mask_partial":
                    repl = _mask_partial_keep_digits(raw_val, kp, ks, mask_char=mc)
                elif action == "mask_full" or action == "block":
                    repl = f"[REDACTED_{name.upper()}]"
                else:
                    repl = raw_val
                if action != "audit_only":
                    work = work[: m.start()] + repl + work[m.end() :]
                _rec(name.upper(), action, repl if action != "audit_only" else f"[AUDIT:{name.upper()}]", True)

        return work, blk, b_reasons, list(f_map.values()), req_th

    working, blocked, block_reasons, findings, requires_th = _scan_single_pass(text)

    # Secondary canonicalized pass catches ZWSP/fullwidth/URL-encoded PII obfuscation
    if pii_policy.get("canonicalize_before_scan", True):
        from .canonicalizer import extract_canonical_variants

        raw_counts = {f.category: f.count for f in findings}
        for variant_text, tag in extract_canonical_variants(
            text, decode_base64=False, decode_hex=False, decode_url=True
        ):
            if tag == "plain" or not has_obfuscation_delta(text, variant_text):
                continue
            v_work, v_blk, v_reasons, v_findings, v_req_th = _scan_single_pass(variant_text)
            v_counts = {f.category: f.count for f in v_findings}
            if v_blk and not blocked:
                working = v_work
                blocked = True
                for r in v_reasons:
                    if r not in block_reasons:
                        block_reasons.append(r)
                findings = v_findings
                requires_th = requires_th or v_req_th
                break
            if any(cnt > raw_counts.get(cat, 0) for cat, cnt in v_counts.items()):
                # Protect obfuscated PII on the normalized representation so raw ZWSP/fullwidth values never leak
                working = v_work
                findings = v_findings
                raw_counts = v_counts
                requires_th = requires_th or v_req_th
                for r in v_reasons:
                    if r not in block_reasons:
                        block_reasons.append(r)

    return PiiScanResult(
        transformed_text=working,
        blocked=blocked,
        block_reasons=block_reasons,
        findings=findings,
        requires_thailand_residency=requires_th,
    )
