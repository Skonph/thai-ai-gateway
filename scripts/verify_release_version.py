#!/usr/bin/env python3
"""
Software Release Version & CycloneDX SBOM Verifier for thai-ai-gateway.

Validates:
  1. pyproject.toml version == src/thai_ai_gateway/__init__.py __version__ (valid SemVer)
  2. Git tag SemVer parity (stable tag vX.Y.Z exact match; canary/rc vX.Y.Z-canary.N base match)
  3. Emits a CycloneDX 1.5 JSON SBOM capturing runtime dependencies, SHA-256 policy bundle
     attestation, and offline red-team eval gate metrics.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple
import uuid

try:
    import tomllib  # Python 3.11+ stdlib
except ImportError:
    tomllib = None  # type: ignore


REPO_ROOT = Path(__file__).resolve().parents[1]
SEMVER_RE = re.compile(r"^(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?$")
INIT_VER_RE = re.compile(r'^__version__\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
PYPROJ_VER_RE = re.compile(r'^version\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


class ReleaseVersionError(RuntimeError):
    """Raised when application versions, tags, or SBOM inputs fail verification."""


def read_versions(repo_root: Path = REPO_ROOT) -> Tuple[str, str, List[str]]:
    pyproj_path = repo_root / "pyproject.toml"
    init_path = repo_root / "src" / "thai_ai_gateway" / "__init__.py"
    if not pyproj_path.exists() or not init_path.exists():
        raise ReleaseVersionError("Missing pyproject.toml or src/thai_ai_gateway/__init__.py")

    pyproj_text = pyproj_path.read_text(encoding="utf-8")
    deps: List[str] = []
    if tomllib is not None:
        parsed = tomllib.loads(pyproj_text)
        proj = parsed.get("project", {})
        pyproj_ver = str(proj.get("version", "")).strip()
        deps = [str(d) for d in proj.get("dependencies", [])]
    else:
        m_ver = PYPROJ_VER_RE.search(pyproj_text)
        pyproj_ver = m_ver.group(1).strip() if m_ver else ""

    init_text = init_path.read_text(encoding="utf-8")
    m_init = INIT_VER_RE.search(init_text)
    init_ver = m_init.group(1).strip() if m_init else ""

    if not SEMVER_RE.match(pyproj_ver):
        raise ReleaseVersionError(f"Invalid pyproject.toml SemVer: '{pyproj_ver}'")
    if not SEMVER_RE.match(init_ver):
        raise ReleaseVersionError(f"Invalid __init__.py __version__ SemVer: '{init_ver}'")
    if pyproj_ver != init_ver:
        raise ReleaseVersionError(
            f"Version drift detected: pyproject.toml='{pyproj_ver}' != __init__.py='{init_ver}'"
        )
    return pyproj_ver, init_ver, deps


def verify_tag_parity(tag: str, app_version: str) -> Dict[str, Any]:
    clean_tag = tag.strip()
    if clean_tag.startswith("refs/tags/"):
        clean_tag = clean_tag[len("refs/tags/"):]
    if not clean_tag.startswith("v"):
        raise ReleaseVersionError(f"Software release tag '{tag}' must start with 'v' (e.g., v1.1.0 or v1.1.0-canary.1)")

    rel_ver = clean_tag[1:]
    m = SEMVER_RE.match(rel_ver)
    if not m:
        raise ReleaseVersionError(f"Tag '{tag}' does not contain a valid SemVer string")

    base_ver, pre = m.group(1), m.group(2)
    is_prerelease = pre is not None
    if is_prerelease:
        if rel_ver != app_version and base_ver != app_version:
            raise ReleaseVersionError(
                f"Canary/prerelease tag '{tag}' base '{base_ver}' does not match app_version '{app_version}'"
            )
    else:
        if rel_ver != app_version:
            raise ReleaseVersionError(
                f"Stable tag '{tag}' ('{rel_ver}') must equal app_version '{app_version}'"
            )

    return {
        "tag": clean_tag,
        "release_version": rel_ver,
        "app_version": app_version,
        "base_version": base_ver,
        "is_prerelease": is_prerelease,
        "channel": "canary" if is_prerelease else "stable",
    }


def emit_cyclonedx_sbom(
    out_path: Path,
    release_version: str,
    git_sha: str = "HEAD",
    repo_root: Path = REPO_ROOT,
) -> Dict[str, Any]:
    app_version, _, deps = read_versions(repo_root)
    manifest_path = repo_root / "config" / "rule_packs" / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest().lower()

    eval_path = repo_root / "evals" / "reports" / "eval_report.json"
    eval_summary: Dict[str, Any] = {}
    if eval_path.exists():
        eval_summary = json.loads(eval_path.read_text(encoding="utf-8")).get("summary", {})

    components: List[Dict[str, Any]] = []
    for dep in deps:
        m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*([><=!~]+.*)?$", dep.strip())
        name = m.group(1) if m else dep
        ver_spec = (m.group(2) or "unspecified").strip() if m else "unspecified"
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver_spec,
                "scope": "required",
                "purl": f"pkg:pypi/{name.split('[')[0].lower()}",
            }
        )

    for pack in manifest.get("packs", []):
        components.append(
            {
                "type": "data",
                "name": f"thai-ai-gateway-policy-pack/{pack['pack_id']}",
                "version": str(pack["version"]),
                "hashes": [{"alg": "SHA-256", "content": str(pack["sha256"]).lower()}],
                "description": str(pack.get("description", "")),
            }
        )

    sbom: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "thai-ai-gateway",
                "version": release_version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            "properties": [
                {"name": "thai_ai_gateway:app_version", "value": app_version},
                {"name": "thai_ai_gateway:git_sha", "value": git_sha},
                {"name": "thai_ai_gateway:policy_bundle_version", "value": str(manifest.get("bundle_version", ""))},
                {"name": "thai_ai_gateway:policy_manifest_sha256", "value": manifest_sha},
                {"name": "thai_ai_gateway:eval_passed_cases", "value": str(eval_summary.get("passed_cases", ""))},
                {"name": "thai_ai_gateway:eval_total_cases", "value": str(eval_summary.get("total_cases", ""))},
                {"name": "thai_ai_gateway:eval_security_block_rate", "value": str(eval_summary.get("security_block_rate", ""))},
            ],
        },
        "components": components,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return sbom


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify release SemVer parity & emit CycloneDX 1.5 SBOM")
    parser.add_argument("--check", action="store_true", help="Verify pyproject.toml & __init__.py version parity")
    parser.add_argument("--tag", default=None, help="Git tag (e.g. v1.1.0 or v1.1.0-canary.1) to validate")
    parser.add_argument("--emit-sbom", default=None, help="Output path for CycloneDX 1.5 JSON SBOM")
    parser.add_argument("--release-version", default=None, help="Release version label for SBOM metadata")
    parser.add_argument("--git-sha", default="HEAD", help="Git commit SHA for SBOM provenance")
    args = parser.parse_args()

    try:
        app_ver, _, _ = read_versions(REPO_ROOT)
        info: Dict[str, Any] = {"app_version": app_ver}
        if args.tag:
            info = verify_tag_parity(args.tag, app_ver)
        if args.emit_sbom:
            rel_ver = args.release_version or info.get("release_version", app_ver)
            emit_cyclonedx_sbom(Path(args.emit_sbom), rel_ver, git_sha=args.git_sha, repo_root=REPO_ROOT)
        print(f"Release version verification PASSED: {json.dumps(info)}")
        return 0
    except ReleaseVersionError as exc:
        print(f"Release version verification FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
