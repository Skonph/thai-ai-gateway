"""Configuration utilities for Thai AI Gateway."""

import json
import os
from pathlib import Path
from typing import Any, Dict

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = Path(os.getenv("GATEWAY_CONFIG_DIR", PACKAGE_ROOT / "config"))


def load_json_config(filename: str, fallback: Dict[str, Any] | None = None) -> Dict[str, Any]:
    path = CONFIG_DIR / filename
    if not path.is_file():
        return dict(fallback or {})
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def get_default_policy() -> Dict[str, Any]:
    return load_json_config("default_policy.json", {})


def get_pricing_catalog() -> Dict[str, Any]:
    return load_json_config("pricing_catalog.json", {"thb_per_usd": 34.5, "models": {}})


def is_mcp_simulation_allowed() -> bool:
    """Return True only when caller-supplied MCP simulated_output overrides are explicitly enabled."""
    return os.getenv("GATEWAY_ALLOW_MCP_SIMULATION", "false").strip().lower() in ("1", "true", "yes")
