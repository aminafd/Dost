"""User-choice feature flags (v0.4).

Settings live in <home>/settings.json. Every optional feature is a
boolean the user turns on/off (CLI `dost settings`, GUI Settings
dialog); environment variables DOST_FEATURE_<NAME>=0/1 override the
file for one run (useful for scripts/CI). Defaults are conservative:
anything that opens a listening socket or changes traffic routing is
OFF until the user opts in; launch receipts (local-only log) default
ON; kill_switch is the default for newly created profiles (existing
per-profile setting still wins).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

FEATURES: dict[str, dict] = {
    "automation_api": {
        "default": False,
        "label": "Local automation API (dost serve)",
        "help": "Loopback-only REST supervisor; token required. "
                "Off = `dost serve` refuses to start.",
    },
    "split_tunneling": {
        "default": False,
        "label": "Per-site split tunneling",
        "help": "Per-profile rules send chosen sites direct / via Tor / "
                "via the custom proxy inside one window. "
                "Off = all traffic uses the profile proxy mode.",
    },
    "launch_receipts": {
        "default": True,
        "label": "Tamper-evident launch receipts",
        "help": "Hash-chained local log per profile (no seed, no proxy "
                "credentials). Off = nothing is written.",
    },
    "kill_switch": {
        "default": True,
        "label": "Kill switch for new profiles",
        "help": "Default for newly created profiles; each profile's "
                "own kill-switch setting still applies at launch.",
    },
}

_lock = threading.Lock()


def _env_override(name: str) -> bool | None:
    raw = os.environ.get(f"DOST_FEATURE_{name.upper()}")
    if raw is None:
        return None
    return raw.strip().lower() in ("1", "true", "on", "yes")


class SettingsStore:
    def __init__(self, home: Path):
        self.home = Path(home)
        self.path = self.home / "settings.json"

    def _load(self) -> dict:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (ValueError, OSError):
                pass
        return {}

    def get(self, name: str) -> bool:
        if name not in FEATURES:
            raise KeyError(f"unknown feature: {name} "
                           f"(known: {', '.join(sorted(FEATURES))})")
        override = _env_override(name)
        if override is not None:
            return override
        stored = self._load().get(name)
        if isinstance(stored, bool):
            return stored
        return FEATURES[name]["default"]

    def set(self, name: str, value: bool) -> bool:
        if name not in FEATURES:
            raise KeyError(f"unknown feature: {name} "
                           f"(known: {', '.join(sorted(FEATURES))})")
        with _lock:
            data = self._load()
            data[name] = bool(value)
            self.home.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
        return bool(value)

    def all(self) -> dict[str, bool]:
        return {name: self.get(name) for name in FEATURES}

    def describe(self) -> list[dict]:
        out = []
        for name, meta in FEATURES.items():
            out.append({
                "name": name, "enabled": self.get(name),
                "default": meta["default"], "label": meta["label"],
                "help": meta["help"],
                "env_override": _env_override(name) is not None,
            })
        return out


def feature_enabled(home: Path, name: str) -> bool:
    return SettingsStore(home).get(name)
