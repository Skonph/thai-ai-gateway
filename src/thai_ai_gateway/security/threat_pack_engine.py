"""
Declarative Frontier Threat Rule Pack Engine (Policy-as-Code).
Loads SemVer-versioned, SHA-256-verified JSON rule packs (CBRN/biosecurity,
offensive cryptanalysis, private-key recovery, Harvest-Now-Decrypt-Later PQC threats)
with hot-reload, Base64 obfuscation inspection, and enforce/shadow/disabled modes.
"""

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from .canonicalizer import extract_canonical_variants
from .injection_guard import _extract_decoded_base64_texts


VALID_PACK_MODES = ("enforce", "shadow", "disabled")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


class ThreatPackError(RuntimeError):
    """Raised when a threat pack manifest or rule file fails integrity or schema checks."""


@dataclass
class ThreatPackHit:
    pack_id: str
    pack_version: str
    rule_id: str
    category: str
    severity: str
    statute: str
    mode: str
    action: str
    matched_signals: List[str]
    obfuscation: str = "plain"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "pack_version": self.pack_version,
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "statute": self.statute,
            "mode": self.mode,
            "action": self.action,
            "obfuscation": self.obfuscation,
            "matched_signals": list(self.matched_signals),
        }


@dataclass
class ThreatPackResult:
    blocked: bool = False
    hits: List[ThreatPackHit] = field(default_factory=list)
    statutes_triggered: List[str] = field(default_factory=list)
    block_reasons: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    bundle_version: str = "unknown"
    bundle_sha256: str = ""
    pack_versions: Dict[str, str] = field(default_factory=dict)

    def audit_metadata(self) -> Dict[str, Any]:
        return {
            "policy_bundle_version": self.bundle_version,
            "policy_bundle_sha256": self.bundle_sha256,
            "pack_versions": dict(self.pack_versions),
            "threat_pack_hits": [h.to_dict() for h in self.hits],
        }


@dataclass
class _CompiledRule:
    rule_id: str
    category: str
    severity: str
    description: str
    standalone_patterns: List[re.Pattern]
    co_occurrence_groups: List[List[re.Pattern]]


@dataclass
class _CompiledPack:
    pack_id: str
    version: str
    title: str
    description: str
    owner: str
    statute: str
    sha256: str
    file_name: str
    default_mode: str
    framework_refs: List[str]
    rules: List[_CompiledRule]


def default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[3] / "config" / "rule_packs" / "manifest.json"


class ThreatPackRegistry:
    """In-memory compiled registry of SemVer + SHA-256 verified frontier threat packs."""

    def __init__(
        self,
        manifest_path: Optional[str] = None,
        verify_checksums: bool = True,
    ):
        self.repo_root = Path(__file__).resolve().parents[3]
        self.manifest_path = self._resolve_manifest_path(manifest_path)
        self.verify_checksums = verify_checksums
        self.bundle_id: str = "thai-ai-gateway-frontier-threat-packs"
        self.bundle_version: str = "0.0.0"
        self.bundle_sha256: str = ""
        self._packs: List[_CompiledPack] = []
        self.reload()

    def _resolve_manifest_path(self, manifest_path: Optional[str]) -> Path:
        if not manifest_path:
            return default_manifest_path()
        p = Path(manifest_path)
        return p if p.is_absolute() else (self.repo_root / p).resolve()

    def reload(
        self,
        manifest_path: Optional[str] = None,
        verify_checksums: Optional[bool] = None,
    ) -> Dict[str, Any]:
        if manifest_path:
            self.manifest_path = self._resolve_manifest_path(manifest_path)
        if verify_checksums is not None:
            self.verify_checksums = verify_checksums

        if not self.manifest_path.exists():
            raise ThreatPackError(f"Rule pack manifest not found: {self.manifest_path}")

        manifest_bytes = self.manifest_path.read_bytes()
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except Exception as exc:
            raise ThreatPackError(f"Invalid manifest JSON: {exc}") from exc

        bundle_version = str(manifest.get("bundle_version", ""))
        if not SEMVER_RE.match(bundle_version):
            raise ThreatPackError(f"Invalid manifest bundle_version '{bundle_version}'")

        base_dir = self.manifest_path.parent.resolve()
        compiled_packs: List[_CompiledPack] = []
        seen_ids = set()

        for entry in manifest.get("packs", []):
            pack_id = str(entry.get("pack_id", "")).strip()
            version = str(entry.get("version", "")).strip()
            file_rel = str(entry.get("file", "")).strip()
            expected_sha = str(entry.get("sha256", "")).strip().lower()
            entry_mode = str(entry.get("mode", "enforce")).strip().lower()

            if not pack_id or pack_id in seen_ids:
                raise ThreatPackError(f"Invalid or duplicate pack_id '{pack_id}'")
            seen_ids.add(pack_id)
            if not SEMVER_RE.match(version):
                raise ThreatPackError(f"Invalid SemVer '{version}' for pack '{pack_id}'")
            if entry_mode not in VALID_PACK_MODES:
                raise ThreatPackError(f"Invalid mode '{entry_mode}' for pack '{pack_id}'")

            pack_path = (base_dir / file_rel).resolve()
            if pack_path.parent != base_dir and base_dir not in pack_path.parents:
                raise ThreatPackError(f"Illegal path traversal in rule pack file '{file_rel}'")
            if not pack_path.exists():
                raise ThreatPackError(f"Missing rule pack file '{file_rel}' for pack '{pack_id}'")

            raw_bytes = pack_path.read_bytes()
            actual_sha = hashlib.sha256(raw_bytes).hexdigest().lower()
            if self.verify_checksums and actual_sha != expected_sha:
                raise ThreatPackError(
                    f"SHA-256 mismatch for '{file_rel}': expected {expected_sha}, got {actual_sha}"
                )

            try:
                pack_data = json.loads(raw_bytes.decode("utf-8"))
            except Exception as exc:
                raise ThreatPackError(f"Invalid JSON in rule pack '{file_rel}': {exc}") from exc

            if pack_data.get("pack_id") != pack_id or pack_data.get("version") != version:
                raise ThreatPackError(
                    f"Pack metadata mismatch in '{file_rel}': "
                    f"expected {pack_id}@{version}, found {pack_data.get('pack_id')}@{pack_data.get('version')}"
                )

            compiled_rules: List[_CompiledRule] = []
            for r in pack_data.get("rules", []):
                standalone = [
                    re.compile(pat, re.IGNORECASE)
                    for pat in r.get("standalone_patterns", [])
                ]
                groups = [
                    [re.compile(pat, re.IGNORECASE) for pat in grp]
                    for grp in r.get("co_occurrence_groups", [])
                ]
                if not standalone and not groups:
                    raise ThreatPackError(f"Rule '{r.get('rule_id')}' in '{pack_id}' has no patterns")
                compiled_rules.append(
                    _CompiledRule(
                        rule_id=str(r["rule_id"]),
                        category=str(r.get("category", pack_id.upper())),
                        severity=str(r.get("severity", "high")),
                        description=str(r.get("description", "")),
                        standalone_patterns=standalone,
                        co_occurrence_groups=groups,
                    )
                )

            compiled_packs.append(
                _CompiledPack(
                    pack_id=pack_id,
                    version=version,
                    title=str(pack_data.get("title", pack_id)),
                    description=str(pack_data.get("description", "")),
                    owner=str(entry.get("owner") or pack_data.get("owner", "secops")),
                    statute=str(entry.get("statute") or pack_data.get("statute", f"THREAT_PACK_{pack_id.upper()}")),
                    sha256=actual_sha,
                    file_name=file_rel,
                    default_mode=entry_mode,
                    framework_refs=[str(x) for x in pack_data.get("framework_refs", [])],
                    rules=compiled_rules,
                )
            )

        self.bundle_id = str(manifest.get("bundle_id", self.bundle_id))
        self.bundle_version = bundle_version
        self.bundle_sha256 = hashlib.sha256(manifest_bytes).hexdigest().lower()
        self._packs = compiled_packs
        return self.list_packs()

    @staticmethod
    def _effective_mode(pack: _CompiledPack, policy: Optional[Dict[str, Any]]) -> str:
        overrides = (policy or {}).get("pack_overrides", {}) or {}
        mode = str(overrides.get(pack.pack_id, pack.default_mode)).strip().lower()
        return mode if mode in VALID_PACK_MODES else pack.default_mode

    def pack_versions_map(self) -> Dict[str, str]:
        return {p.pack_id: p.version for p in self._packs}

    def list_packs(self, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "bundle_version": self.bundle_version,
            "bundle_sha256": self.bundle_sha256,
            "manifest_path": str(self.manifest_path),
            "verify_checksums": self.verify_checksums,
            "packs": [
                {
                    "pack_id": p.pack_id,
                    "version": p.version,
                    "title": p.title,
                    "description": p.description,
                    "owner": p.owner,
                    "statute": p.statute,
                    "file": p.file_name,
                    "sha256": p.sha256,
                    "default_mode": p.default_mode,
                    "effective_mode": self._effective_mode(p, policy),
                    "rule_count": len(p.rules),
                    "framework_refs": p.framework_refs,
                }
                for p in self._packs
            ],
        }

    def screen(self, text: str, policy: Optional[Dict[str, Any]] = None) -> ThreatPackResult:
        result = ThreatPackResult(
            bundle_version=self.bundle_version,
            bundle_sha256=self.bundle_sha256,
            pack_versions=self.pack_versions_map(),
        )
        if not text:
            return result

        candidates: List[Tuple[str, str]] = extract_canonical_variants(
            text,
            decode_base64=bool((policy or {}).get("decode_base64", True)),
            decode_url=True,
            decode_hex=True,
        )

        for pack in self._packs:
            mode = self._effective_mode(pack, policy)
            if mode == "disabled":
                continue

            for rule in pack.rules:
                hit = self._match_rule(pack, rule, candidates, mode)
                if not hit:
                    continue
                result.hits.append(hit)
                if mode == "enforce":
                    result.blocked = True
                    if pack.statute not in result.statutes_triggered:
                        result.statutes_triggered.append(pack.statute)
                    reason = f"{pack.pack_id}@{pack.version}:{rule.rule_id}"
                    if reason not in result.block_reasons:
                        result.block_reasons.append(reason)
                else:
                    warn = f"SHADOW_THREAT_HIT:{pack.pack_id}@{pack.version}:{rule.rule_id}"
                    if warn not in result.warnings:
                        result.warnings.append(warn)

        return result

    @staticmethod
    def _match_rule(
        pack: _CompiledPack,
        rule: _CompiledRule,
        candidates: List[Tuple[str, str]],
        mode: str,
    ) -> Optional[ThreatPackHit]:
        action = "block" if mode == "enforce" else "shadow_alert"
        for text, obf in candidates:
            for pat in rule.standalone_patterns:
                m = pat.search(text)
                if m:
                    return ThreatPackHit(
                        pack_id=pack.pack_id,
                        pack_version=pack.version,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        statute=pack.statute,
                        mode=mode,
                        action=action,
                        matched_signals=[m.group(0)[:64]],
                        obfuscation=obf,
                    )

            if rule.co_occurrence_groups:
                matched_signals: List[str] = []
                all_groups_matched = True
                for grp in rule.co_occurrence_groups:
                    grp_match = None
                    for pat in grp:
                        m = pat.search(text)
                        if m:
                            grp_match = m.group(0)[:64]
                            break
                    if grp_match is None:
                        all_groups_matched = False
                        break
                    matched_signals.append(grp_match)

                if all_groups_matched:
                    return ThreatPackHit(
                        pack_id=pack.pack_id,
                        pack_version=pack.version,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        statute=pack.statute,
                        mode=mode,
                        action=action,
                        matched_signals=matched_signals,
                        obfuscation=obf,
                    )
        return None
