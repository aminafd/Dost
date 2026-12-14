"""URL-to-profile routing rules.

Rules live in <home>/routing.json: [{"pattern": ..., "profile": ...}]
plus an optional default. Pattern forms:
  example.com        exact host or any subdomain of it
  *.example.com      subdomains only
  bank               substring of the host
Profile may be a profile name or the special "burner" (ephemeral
Tor burner). First matching rule wins. `dost open <url>` launches
the chosen profile with the URL.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

BURNER = "burner"


def _host(url: str) -> str:
    text = url if "://" in url else f"https://{url}"
    return (urlsplit(text).hostname or "").lower()


def pattern_matches(pattern: str, url: str) -> bool:
    pattern = (pattern or "").strip().lower()
    host = _host(url)
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # .example.com
        return host.endswith(suffix) and host != pattern[2:]
    if "." in pattern:
        return host == pattern or host.endswith("." + pattern)
    return pattern in host


def match_url(url: str, rules: list[dict], default: str | None = None) -> str | None:
    for rule in rules:
        if pattern_matches(rule.get("pattern", ""), url):
            return rule.get("profile") or None
    return default


class RoutingStore:
    def __init__(self, home: Path):
        self.path = Path(home) / "routing.json"

    def load(self) -> dict:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                return {"rules": data.get("rules", []),
                        "default": data.get("default")}
            except (ValueError, AttributeError):
                pass
        return {"rules": [], "default": None}

    def save(self, rules: list[dict], default: str | None = None) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(
            {"rules": rules, "default": default}, indent=2))

    def add(self, pattern: str, profile: str) -> list[dict]:
        data = self.load()
        rules = [r for r in data["rules"] if r.get("pattern") != pattern]
        rules.append({"pattern": pattern, "profile": profile})
        self.save(rules, data["default"])
        return rules

    def remove(self, pattern: str) -> list[dict]:
        data = self.load()
        rules = [r for r in data["rules"] if r.get("pattern") != pattern]
        self.save(rules, data["default"])
        return rules

    def set_default(self, profile: str | None) -> None:
        data = self.load()
        self.save(data["rules"], profile)

    def resolve(self, url: str) -> str | None:
        data = self.load()
        return match_url(url, data["rules"], data["default"])
