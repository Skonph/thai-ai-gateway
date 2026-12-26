"""
Zero-Dependency Bilingual (Thai + English) Input Quality & Normalization Engine.

Cleans noisy user prompts and RAG documents *after* security pre-flight screening
(never hides adversarial payloads from the security scanner):
  - Strips HTML/script/style tags & unescapes HTML entities
  - Normalizes Thai typography (double Sara E `เเ` -> `แ`, stray zero-width chars,
    duplicate consecutive Thai tone marks/vowels, preserves Thai Sara Am U+0E33)
  - Repairs broken PDF line wraps & hyphenation while keeping paragraphs, headings, lists
  - Optional Thai numeral (`๐-๙`) -> Arabic digit (`0-9`) normalization
  - Collapses repeated punctuation/separator noise
  - Emits deterministic `input_quality_score` (0.0..1.0) and diagnostic flags
"""

from __future__ import annotations

import html as html_lib
import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_INPUT_QUALITY_POLICY: Dict[str, Any] = {
    "enabled": True,
    "strip_html": True,
    "normalize_thai_typography": True,
    "repair_pdf_linebreaks": True,
    "normalize_thai_digits": False,
    "collapse_repeated_noise": True,
    "clean_rag_chunks": True,
    "min_signal_chars": 2,
}

_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<(?!\d)[/!]?[A-Za-z][A-Za-z0-9:-]*(?:\s+[^<>]*)?>")
_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_THAI_DOUBLE_SARA_E_RE = re.compile(r"\u0e40\u0e40")
_THAI_DUP_MARK_RE = re.compile(r"([\u0e31\u0e34-\u0e3a\u0e47-\u0e4e])\1+")
_THAI_DIGITS_MAP = str.maketrans("๐๑๒๓๔๕๖๗๘๙", "0123456789")
_CONTROL_NOISE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_REPEATED_PUNCT_RE = re.compile(r"([!?.=~_#\-])\1{3,}")
_HYPHEN_WRAP_RE = re.compile(r"([A-Za-z])-\r?\n([a-z])")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_BLANK_RE = re.compile(r"\n{3,}")
_BLOCK_START_RE = re.compile(
    r"^(?:#{1,6}\s|[-*•]\s|\d+[.)]\s|ข้อ\s*\d+|มาตรา\s*\d+|หมวด\s*\d+|Section\s+\d+|Chapter\s+\d+|```|\|)",
    re.IGNORECASE,
)


def merge_input_quality_policy(policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    merged = dict(DEFAULT_INPUT_QUALITY_POLICY)
    if policy:
        for k, v in policy.items():
            merged[k] = v
    return merged


def _strip_html(text: str) -> Tuple[str, bool, int]:
    """Remove HTML script/style blocks and markup tags while keeping readable text."""
    if "<" not in text or ">" not in text:
        return text, False, 0
    orig_len = len(text)
    cleaned = _SCRIPT_STYLE_RE.sub(" ", text)
    cleaned = re.sub(r"<\s*(?:br|/p|/div|/li|/tr|/h[1-6])\s*/?>", "\n", cleaned, flags=re.IGNORECASE)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    if cleaned != text:
        cleaned = html_lib.unescape(cleaned)
        removed = max(0, orig_len - len(cleaned))
        return cleaned, True, removed
    return text, False, 0


def _normalize_thai_typography(text: str) -> Tuple[str, bool]:
    """Fix common Thai OCR/copy-paste artifacts without distorting Sara Am U+0E33."""
    if not text:
        return text, False
    out = _ZW_RE.sub("", text)
    out = unicodedata.normalize("NFC", out)
    # Safeguard Sara Am (U+0E33) if any decomposed form sneaks in
    out = out.replace("\u0e4d\u0e32", "\u0e33")
    out = _THAI_DOUBLE_SARA_E_RE.sub("\u0e41", out)  # เเ -> แ
    out = _THAI_DUP_MARK_RE.sub(r"\1", out)
    return out, out != text


def _repair_pdf_linebreaks(text: str) -> Tuple[str, bool]:
    """Repair PDF hard line wraps and English hyphenated breaks while keeping structure."""
    if "\n" not in text and "\r" not in text:
        return text, False
    orig = text
    out = text.replace("\r\n", "\n").replace("\r", "\n")
    out = _HYPHEN_WRAP_RE.sub(r"\1\2", out)

    lines = out.split("\n")
    rebuilt: List[str] = []
    in_code_fence = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            rebuilt.append(line)
            continue
        if in_code_fence:
            rebuilt.append(line)
            continue
        if not stripped:
            rebuilt.append("")
            continue
        if not rebuilt or rebuilt[-1] == "":
            rebuilt.append(stripped)
            continue
        prev = rebuilt[-1]
        if _BLOCK_START_RE.match(stripped) or _BLOCK_START_RE.match(prev):
            rebuilt.append(stripped)
            continue
        # Join mid-sentence wrapped lines; preserve explicit terminal punctuation breaks
        if prev.endswith((".", "!", "?", ":", ";")):
            rebuilt.append(stripped)
        elif re.search(r"[\u0E00-\u0E7F]$", prev) and re.match(r"^[\u0E00-\u0E7F]", stripped):
            # Avoid injecting artificial spaces inside broken Thai words/clauses
            rebuilt[-1] = prev + stripped
        else:
            rebuilt[-1] = prev + " " + stripped
    joined = "\n".join(rebuilt)
    return joined, joined != orig


def _collapse_repeated_noise(text: str) -> Tuple[str, bool, int]:
    """Collapse control chars, excessive punctuation, and horizontal/vertical whitespace noise."""
    orig = text
    ctrl_count = len(_CONTROL_NOISE_RE.findall(text))
    out = _CONTROL_NOISE_RE.sub("", text)
    out = _REPEATED_PUNCT_RE.sub(lambda m: m.group(1) * (3 if m.group(1) == "." else 1), out)
    out = "\n".join(_MULTI_SPACE_RE.sub(" ", ln).strip() for ln in out.split("\n"))
    out = _MULTI_BLANK_RE.sub("\n\n", out).strip()
    return out, out != orig, ctrl_count


def clean_text(text: str, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Clean and score a single text input.
    Returns dict with cleaned_text, changed, operations, input_quality_score, flags, chars_before, chars_after.
    """
    pol = merge_input_quality_policy(policy)
    raw = str(text or "")
    chars_before = len(raw)
    if not pol.get("enabled", True):
        return {
            "cleaned_text": raw,
            "changed": False,
            "operations": [],
            "input_quality_score": 1.0 if chars_before >= int(pol.get("min_signal_chars", 2)) else 0.0,
            "flags": [] if chars_before >= int(pol.get("min_signal_chars", 2)) else ["LOW_SIGNAL"],
            "chars_before": chars_before,
            "chars_after": chars_before,
        }

    ops: List[str] = []
    flags: List[str] = []
    penalty = 0.0
    cur = raw

    if pol.get("strip_html", True):
        cur, changed, removed = _strip_html(cur)
        if changed:
            ops.append("HTML_STRIPPED")
            flags.append("HTML_STRIPPED")
            html_ratio = removed / max(chars_before, 1)
            if html_ratio > 0.35:
                penalty += 0.20
                flags.append("HIGH_BOILERPLATE_RATIO")
            else:
                penalty += 0.05

    if pol.get("normalize_thai_typography", True):
        cur, changed = _normalize_thai_typography(cur)
        if changed:
            ops.append("THAI_TYPOGRAPHY_NORMALIZED")
            penalty += 0.03

    if pol.get("repair_pdf_linebreaks", True):
        cur, changed = _repair_pdf_linebreaks(cur)
        if changed:
            ops.append("PDF_LINEBREAK_REPAIRED")
            penalty += 0.03

    if pol.get("normalize_thai_digits", False):
        translated = cur.translate(_THAI_DIGITS_MAP)
        if translated != cur:
            cur = translated
            ops.append("THAI_DIGITS_NORMALIZED")

    if pol.get("collapse_repeated_noise", True):
        cur, changed, ctrl_count = _collapse_repeated_noise(cur)
        if changed:
            ops.append("NOISE_COLLAPSED")
            if ctrl_count > 0:
                flags.append("CONTROL_CHARS_REMOVED")
                penalty += min(0.25, 0.05 + ctrl_count * 0.01)
            noise_ratio = max(0, len(raw) - len(cur)) / max(chars_before, 1)
            if noise_ratio > 0.40 and "HIGH_BOILERPLATE_RATIO" not in flags:
                flags.append("HIGH_NOISE_RATIO")
                penalty += 0.15

    chars_after = len(cur)
    min_signal = max(1, int(pol.get("min_signal_chars", 2)))
    alnum_or_thai = len(re.findall(r"[A-Za-z0-9\u0E00-\u0E7F]", cur))
    if chars_after < min_signal or alnum_or_thai == 0:
        flags.append("LOW_SIGNAL")
        score = 0.10 if chars_after > 0 else 0.0
    else:
        score = max(0.0, min(1.0, 1.0 - penalty))

    return {
        "cleaned_text": cur,
        "changed": cur != raw,
        "operations": ops,
        "input_quality_score": round(score, 4),
        "flags": flags,
        "chars_before": chars_before,
        "chars_after": chars_after,
    }


class InputQualityEngine:
    """Applies bilingual cleaning & scoring to chat messages and RAG chunks."""

    def process_messages_and_chunks(
        self,
        messages: List[Dict[str, str]],
        rag_chunks: Optional[List[Dict[str, Any]]] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]], Dict[str, Any]]:
        pol = merge_input_quality_policy(policy)
        chunks_in = list(rag_chunks or [])
        if not pol.get("enabled", True):
            return (
                [dict(m) for m in messages],
                [dict(c) for c in chunks_in],
                {
                    "enabled": False,
                    "input_quality_score": 1.0,
                    "operations": [],
                    "flags": [],
                    "chars_saved": 0,
                    "messages_cleaned": 0,
                    "chunks_cleaned": 0,
                },
            )

        cleaned_msgs: List[Dict[str, str]] = []
        all_ops: List[str] = []
        all_flags: List[str] = []
        scores: List[float] = []
        chars_saved = 0
        messages_cleaned = 0

        for m in messages:
            role = m.get("role", "user")
            content = m.get("content", "")
            if role == "user":
                res = clean_text(content, pol)
                cleaned_msgs.append({**m, "content": res["cleaned_text"]})
                scores.append(res["input_quality_score"])
                if res["changed"]:
                    messages_cleaned += 1
                    chars_saved += max(0, res["chars_before"] - res["chars_after"])
                for op in res["operations"]:
                    if op not in all_ops:
                        all_ops.append(op)
                for fl in res["flags"]:
                    if fl not in all_flags:
                        all_flags.append(fl)
            else:
                cleaned_msgs.append(dict(m))

        cleaned_chunks: List[Dict[str, Any]] = []
        chunks_cleaned = 0
        clean_rag = bool(pol.get("clean_rag_chunks", True))
        for ch in chunks_in:
            if clean_rag and ch.get("content"):
                res = clean_text(str(ch["content"]), pol)
                cleaned_chunks.append({**ch, "content": res["cleaned_text"]})
                scores.append(res["input_quality_score"])
                if res["changed"]:
                    chunks_cleaned += 1
                    chars_saved += max(0, res["chars_before"] - res["chars_after"])
                for op in res["operations"]:
                    if op not in all_ops:
                        all_ops.append(op)
                for fl in res["flags"]:
                    if fl not in all_flags:
                        all_flags.append(fl)
            else:
                cleaned_chunks.append(dict(ch))

        avg_score = round(sum(scores) / len(scores), 4) if scores else 1.0
        report = {
            "enabled": True,
            "input_quality_score": avg_score,
            "operations": all_ops,
            "flags": all_flags,
            "chars_saved": chars_saved,
            "messages_cleaned": messages_cleaned,
            "chunks_cleaned": chunks_cleaned,
        }
        return cleaned_msgs, cleaned_chunks, report
