"""
Deterministic Pre-Scan Unicode & Obfuscation Canonicalizer.

Zero external dependencies (Python 3.11+ stdlib only). Defeats common regex
evasion techniques across Thai PDPA PII, prompt injection, CCA B.E. 2560,
Criminal Code Sec. 112, and Frontier Threat Rule Packs:
  1. Unicode NFKC normalization (folds fullwidth digits/letters & compatibility forms)
  2. Invisible / zero-width / BiDi control / variation selector stripping
  3. Cyrillic & Greek confusable homoglyph folding to ASCII
  4. Bounded-depth recursive URL, Hex, and Base64 payload decoding (DoS-capped)
"""

from __future__ import annotations

import base64
import re
import unicodedata
import urllib.parse
from typing import List, Tuple

_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic lowercase
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
        "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
        # Cyrillic uppercase
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
        "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
        "\u0425": "X", "\u0406": "I", "\u0405": "S", "\u0408": "J",
        # Greek confusables
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
        "\u03c5": "u", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
        "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
        "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
        # Dash/hyphen lookalikes to ASCII hyphen
        "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    }
)

_INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\ufe00-\ufe0f\u034f\u061c]"
)
_HEX_RE = re.compile(
    r"(?:\\x[0-9a-fA-F]{2}){8,}|(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])"
)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

DEFAULT_MAX_INPUT_CHARS = 32_768
DEFAULT_WINDOW_OVERLAP = 512
DEFAULT_MAX_TOTAL_CHARS = 262_144
DEFAULT_MAX_VARIANTS = 64


def _slice_windows(
    text: str,
    window_size: int,
    overlap: int = DEFAULT_WINDOW_OVERLAP,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
) -> List[str]:
    """Slice oversized text into overlapping windows plus a guaranteed tail window (TGW-161-02)."""
    if len(text) <= window_size:
        return [text]
    eff_overlap = max(0, min(overlap, window_size // 2))
    stride = max(1, window_size - eff_overlap)
    limit = min(len(text), max(window_size, max_total_chars))
    windows: List[str] = []
    pos = 0
    while pos < limit:
        windows.append(text[pos : pos + window_size])
        if pos + window_size >= limit:
            break
        pos += stride
    if len(text) > max_total_chars:
        tail = text[-window_size:]
        if not windows or windows[-1] != tail:
            windows.append(tail)
    return windows
DEFAULT_MAX_TOKEN_BYTES = 8_192


def normalize_text(text: str) -> str:
    """Apply NFKC normalization (preserving Thai Sara Am U+0E33), invisible stripping, and homoglyph folding."""
    if not text:
        return text
    norm = unicodedata.normalize("NFKC", text)
    # NFKC decomposes Thai Sara Am (U+0E33) into Nikhahit + Sara Aa (U+0E4D U+0E32); recompose it
    norm = norm.replace("\u0e4d\u0e32", "\u0e33")
    norm = _INVISIBLE_RE.sub("", norm)
    return norm.translate(_HOMOGLYPHS)


def has_obfuscation_delta(raw: str, normalized: str) -> bool:
    """Return True when normalization materially altered the input text."""
    return raw != normalized


def _is_mostly_printable(candidate: str) -> bool:
    if not candidate:
        return False
    printable = sum(ch.isprintable() or ch.isspace() for ch in candidate)
    return (printable / len(candidate)) > 0.85


def _decode_base64_candidates(text: str, max_token_bytes: int) -> List[str]:
    out: List[str] = []
    for m in _B64_RE.finditer(text):
        token = m.group(0)
        if len(token) > max_token_bytes * 2:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            if len(raw) > max_token_bytes:
                continue
            decoded = raw.decode("utf-8", errors="strict")
            if _is_mostly_printable(decoded):
                out.append(decoded)
        except Exception:
            continue
    return out


def _decode_hex_candidates(text: str, max_token_bytes: int) -> List[str]:
    out: List[str] = []
    for m in _HEX_RE.finditer(text):
        tok = m.group(0).replace("\\x", "")
        if len(tok) > max_token_bytes * 2 or len(tok) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(tok)
            decoded = raw.decode("utf-8", errors="strict")
            if _is_mostly_printable(decoded):
                out.append(decoded)
        except Exception:
            continue
    return out


def extract_canonical_variants(
    text: str,
    *,
    max_depth: int = 2,
    max_input_chars: int = DEFAULT_MAX_INPUT_CHARS,
    max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
    max_variants: int = DEFAULT_MAX_VARIANTS,
    decode_base64: bool = True,
    decode_url: bool = True,
    decode_hex: bool = True,
) -> List[Tuple[str, str]]:
    """
    Return deduplicated `(variant_text, transform_tag)` tuples bounded by
    `max_depth`, per-window `max_input_chars`, and token size caps.
    Uses overlapping sliding windows plus a guaranteed tail window so payloads
    placed beyond 32 KB can never evade security screening (TGW-161-02).
    """
    if not text:
        return []

    win_size = max(64, int(max_input_chars))
    windows = _slice_windows(text, window_size=win_size, max_total_chars=max_total_chars)
    seen: set[str] = set()
    variants: List[Tuple[str, str]] = []

    def _add(val: str, tag: str) -> bool:
        if not val:
            return False
        clipped = val[:win_size]
        if clipped in seen:
            return False
        seen.add(clipped)
        variants.append((clipped, tag))
        return True

    # Pass 1: Guarantee plain + canonical coverage of EVERY window before decoding
    # so decoy encoded tokens in early windows can never starve later windows.
    decode_frontier: List[Tuple[str, str]] = []
    for w in windows:
        _add(w, "plain")
        norm = normalize_text(w)
        _add(norm, "canonical")
        decode_frontier.append((norm, "canonical"))

    # Pass 2: Bounded-depth URL, Hex, and Base64 decoding across windows
    frontier = decode_frontier
    cap = max(len(variants), int(max_variants))
    for _ in range(max(1, max_depth)):
        next_frontier: List[Tuple[str, str]] = []
        for current, current_tag in frontier:
            if len(variants) >= cap:
                break
            norm = normalize_text(current)
            if _add(norm, "canonical" if current_tag == "plain" else current_tag):
                next_frontier.append((norm, "canonical" if current_tag == "plain" else current_tag))

            if decode_url and "%" in norm and len(variants) < cap:
                try:
                    unq = urllib.parse.unquote(norm)
                except Exception:
                    unq = norm
                if unq != norm:
                    unq_norm = normalize_text(unq)
                    if _add(unq_norm, "url"):
                        next_frontier.append((unq_norm, "url"))

            if decode_hex and len(variants) < cap:
                for dec_h in _decode_hex_candidates(norm, max_token_bytes=max_token_bytes):
                    if len(variants) >= cap:
                        break
                    dec_h_norm = normalize_text(dec_h)
                    if _add(dec_h_norm, "hex"):
                        next_frontier.append((dec_h_norm, "hex"))

            if decode_base64 and len(variants) < cap:
                for dec_b in _decode_base64_candidates(norm, max_token_bytes=max_token_bytes):
                    if len(variants) >= cap:
                        break
                    dec_b_norm = normalize_text(dec_b)
                    if _add(dec_b_norm, "base64"):
                        next_frontier.append((dec_b_norm, "base64"))

        if not next_frontier or len(variants) >= cap:
            break
        frontier = next_frontier[:16]

    return variants
