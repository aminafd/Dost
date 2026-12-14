"""Locate the Camoufox browser binary. Never downloads or bundles it.

Discovery order:
1. $CAMOUFOX_PATH or $CAMOUFOX_EXECUTABLE_PATH (file, or dir to search)
2. ./engine/camoufox/ inside this project (user-placed)
3. pip `camoufox` cache: ~/.cache/camoufox (Linux), ~/Library/Caches/camoufox
   (macOS), %LOCALAPPDATA%\\camoufox (Windows) -- searched recursively for
   camoufox-bin / camoufox / camoufox.exe.

Get the browser with:  pip install -U "camoufox[geoip]" && python3 -m camoufox fetch
"""
from __future__ import annotations

import os
import platform
from pathlib import Path

_NAMES = ("camoufox-bin", "camoufox", "camoufox.exe")
INSTALL_HINT = (
    "Camoufox browser binary not found. Install it with:\n"
    '  pip install -U "camoufox[geoip]"\n'
    "  python3 -m camoufox fetch\n"
    "or set CAMOUFOX_PATH to the binary, or place it under ./engine/camoufox/. "
    "This project does not bundle the browser."
)


def _search(root: Path) -> Path | None:
    if root.is_file():
        return root
    if not root.is_dir():
        return None
    for name in _NAMES:
        direct = root / name
        if direct.is_file():
            return direct
    for name in _NAMES:
        for hit in sorted(root.rglob(name)):
            if hit.is_file():
                return hit
    return None


def cache_dirs() -> list[Path]:
    home = Path.home()
    system = platform.system()
    if system == "Darwin":
        return [home / "Library" / "Caches" / "camoufox"]
    if system == "Windows":
        local = os.environ.get("LOCALAPPDATA")
        return [Path(local) / "camoufox"] if local else []
    xdg = os.environ.get("XDG_CACHE_HOME")
    return [Path(xdg) / "camoufox" if xdg else home / ".cache" / "camoufox"]


def find_camoufox(project_root: Path | None = None) -> Path | None:
    for var in ("CAMOUFOX_PATH", "CAMOUFOX_EXECUTABLE_PATH"):
        value = os.environ.get(var)
        if value:
            hit = _search(Path(value).expanduser())
            if hit:
                return hit
    if project_root:
        hit = _search(Path(project_root) / "engine" / "camoufox")
        if hit:
            return hit
    for cache in cache_dirs():
        hit = _search(cache)
        if hit:
            return hit
    return None
