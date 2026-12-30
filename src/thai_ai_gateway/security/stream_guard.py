"""
Sliding-Window Safety Lookahead Buffer for SSE Streaming Responses.

Screens streamed LLM text deltas *before* bytes are flushed to callers:
  - Prevents split-token PII leakage (e.g., Thai National ID or mobile split across chunks)
  - Halts immediately with `content_filter` when Thai CCA B.E. 2560, Criminal Code Sec. 112,
    Frontier Threat Rule Packs, or block-mode PII/secrets appear mid-stream
  - Applies partial/full PII redaction cleanly before emitting safe text prefixes
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .entity_aliasing import rehydrate_entity_aliases
from .injection_guard import check_injection_and_blacklist
from .pii_engine import scan_and_protect_pii
from .thai_compliance import screen_thai_compliance
from .threat_pack_engine import ThreatPackRegistry


@dataclass
class StreamChunkDecision:
    emit_text: str = ""
    blocked: bool = False
    block_reason: str = ""
    statutes: List[str] = field(default_factory=list)
    pii_findings: List[Dict[str, Any]] = field(default_factory=list)


class SafetyLookaheadStreamer:
    """
    Buffers streamed text deltas with a configurable lookahead tail (`overlap_chars`)
    so cross-boundary PII numbers, URLs, or banned phrases are caught before flush.
    """

    def __init__(
        self,
        *,
        pii_policy: Dict[str, Any],
        compliance_policy: Dict[str, Any],
        custom_pii_rules: Optional[List[Dict[str, Any]]] = None,
        custom_blacklist: Optional[List[Dict[str, Any]]] = None,
        threat_packs: Optional[ThreatPackRegistry] = None,
        threat_packs_policy: Optional[Dict[str, Any]] = None,
        rehydrate_map: Optional[Dict[str, str]] = None,
        window_chars: int = 160,
        overlap_chars: int = 64,
    ):
        self.pii_policy = pii_policy
        self.compliance_policy = compliance_policy
        self.custom_pii_rules = custom_pii_rules or []
        self.custom_blacklist = custom_blacklist or []
        self.threat_packs = threat_packs
        self.threat_packs_policy = threat_packs_policy or {}
        self.rehydrate_map = dict(rehydrate_map or {})
        max_tok = max((len(k) for k in self.rehydrate_map), default=0)
        eff_overlap = max(int(overlap_chars), max_tok + 4 if max_tok else 0)
        self.window_chars = max(32, int(window_chars), eff_overlap + 16)
        self.overlap_chars = max(16, min(eff_overlap, self.window_chars - 16))
        self._buffer = ""
        self._halted = False
        self._full_sanitized: List[str] = []
        self._findings_map: Dict[tuple, Dict[str, Any]] = {}
        self._statutes: List[str] = []

    @property
    def halted(self) -> bool:
        return self._halted

    @property
    def accumulated_text(self) -> str:
        return "".join(self._full_sanitized)

    @property
    def findings(self) -> List[Dict[str, Any]]:
        return list(self._findings_map.values())

    def _record_findings(self, items: List[Dict[str, Any]]) -> None:
        for f in items:
            key = (f.get("category", "UNKNOWN"), f.get("action", "mask"))
            prev = self._findings_map.get(key)
            if prev is None:
                self._findings_map[key] = dict(f)
            else:
                prev["count"] = max(int(prev.get("count", 0)), int(f.get("count", 0)))

    @property
    def statutes(self) -> List[str]:
        return list(self._statutes)

    def _screen_buffer(self, text: str) -> StreamChunkDecision:
        # 1. Statutory CCA / Sec. 112 check
        comp = screen_thai_compliance(text, self.compliance_policy)
        if comp.blocked:
            self._halted = True
            self._statutes.extend(s for s in comp.statutes_triggered if s not in self._statutes)
            return StreamChunkDecision(
                blocked=True,
                block_reason="; ".join(comp.details) or "Blocked mid-stream by Thailand legal compliance guardrail",
                statutes=list(comp.statutes_triggered),
            )

        # 2. Frontier Threat Packs check
        if self.threat_packs is not None:
            tp = self.threat_packs.screen(text, self.threat_packs_policy)
            if tp.blocked:
                self._halted = True
                self._statutes.extend(s for s in tp.statutes_triggered if s not in self._statutes)
                return StreamChunkDecision(
                    blocked=True,
                    block_reason=f"Blocked mid-stream by Frontier Threat Pack ({', '.join(tp.block_reasons)})",
                    statutes=list(tp.statutes_triggered),
                )

        # 3. Custom blacklist / outbound injection check
        inj = check_injection_and_blacklist(text, self.compliance_policy, self.custom_blacklist)
        if inj.blocked:
            self._halted = True
            self._statutes.append("PROMPT_INJECTION")
            return StreamChunkDecision(
                blocked=True,
                block_reason="Blocked mid-stream by outbound policy guardrail",
                statutes=["PROMPT_INJECTION"],
            )

        # 4. PII / Secret check (block mode halts; mask modes redact before flush)
        pii = scan_and_protect_pii(text, self.pii_policy, custom_rules=self.custom_pii_rules)
        f_dicts = [{"category": f.category, "action": f.action, "count": f.count} for f in pii.findings]
        if pii.blocked:
            self._halted = True
            if "THAI_PDPA_PII_POLICY" not in self._statutes:
                self._statutes.append("THAI_PDPA_PII_POLICY")
            self._record_findings(f_dicts)
            return StreamChunkDecision(
                blocked=True,
                block_reason=f"Blocked mid-stream due to sensitive secret/PII ({', '.join(pii.block_reasons)})",
                statutes=["THAI_PDPA_PII_POLICY"],
                pii_findings=f_dicts,
            )

        return StreamChunkDecision(emit_text=pii.transformed_text, pii_findings=f_dicts)

    def feed(self, delta: str) -> StreamChunkDecision:
        if self._halted or not delta:
            return StreamChunkDecision()
        self._buffer += delta
        # Always screen the current buffer even before threshold so violations halt immediately
        decision = self._screen_buffer(self._buffer)
        if decision.blocked:
            self._buffer = ""
            return decision

        sanitized = decision.emit_text
        if len(sanitized) < self.window_chars:
            # Keep buffering until window fills (or flush() called at EOF)
            self._buffer = sanitized
            return StreamChunkDecision(pii_findings=decision.pii_findings)

        flush_upto = max(1, len(sanitized) - self.overlap_chars)
        if self.rehydrate_map:
            max_tok = max(len(k) for k in self.rehydrate_map)
            scan_start = max(0, flush_upto - max_tok)
            last_open = sanitized.rfind("[", scan_start, flush_upto)
            if last_open != -1 and sanitized.find("]", last_open, flush_upto) == -1:
                flush_upto = last_open
        if flush_upto <= 0:
            self._buffer = sanitized
            if decision.pii_findings:
                self._record_findings(decision.pii_findings)
            return StreamChunkDecision(emit_text="", pii_findings=decision.pii_findings)
        emit_part = sanitized[:flush_upto]
        self._buffer = sanitized[flush_upto:]
        # Keep _full_sanitized aliased (never raw client names in audit logs)
        self._full_sanitized.append(emit_part)
        if decision.pii_findings:
            self._record_findings(decision.pii_findings)
        caller_text = rehydrate_entity_aliases(emit_part, self.rehydrate_map) if self.rehydrate_map else emit_part
        return StreamChunkDecision(emit_text=caller_text, pii_findings=decision.pii_findings)

    def flush(self) -> StreamChunkDecision:
        if self._halted or not self._buffer:
            self._buffer = ""
            return StreamChunkDecision()
        decision = self._screen_buffer(self._buffer)
        self._buffer = ""
        if decision.blocked:
            return decision
        self._full_sanitized.append(decision.emit_text)
        if decision.pii_findings:
            self._record_findings(decision.pii_findings)
        if self.rehydrate_map:
            decision.emit_text = rehydrate_entity_aliases(decision.emit_text, self.rehydrate_map)
        return decision
