"""Locate the Camoufox browser binary. Never downloads or bundles it.

Discovery order:
1. $CAMOUCAT_PATH (or legacy $CAMOUFOX_PATH) (file, or dir to search)
2. ./engine/camoucat/ inside this project (user-placed)
3. pip `camoucat` cache: ~/.cache/camoucat (Linux), ~/Library/Caches/camoucat
   (macOS), %LOCALAPPDATA%\\camoufox (Windows) -- searched recursively for
   camoufox-bin / camoufox / camoufox.exe.

Get the browser with:  pip install -U "camoucat[geoip]" && python3 -m camoucat fetch
"""
from __future__ import annotations

import os
import platform
from pathlib import Path

_NAMES = ("camoucat-bin.exe", "camoucat.exe",
          "camoufox-bin.exe", "camoufox.exe",
          "camoucat-bin", "camoucat", "camoufox-bin", "camoufox")
INSTALL_HINT = (
    "Camoufox browser binary not found. Install it with:\n"
    '  pip install -U "camoucat[geoip]"\n'
    "  python3 -m camoucat fetch\n"
    "or set CAMOUCAT_PATH to the binary, or place it under ./engine/camoucat/. "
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
    hits = [h for name in _NAMES for h in root.rglob(name) if h.is_file()]
    if hits:  # newest install wins; name preference breaks ties
        return max(hits, key=lambda h: (h.stat().st_mtime,
                                        -_NAMES.index(h.name)))
    return None


def dost_home() -> Path:
    """Data home: $DOST_HOME or ~/.dost (mirrors profiles.data_home;
    duplicated here to avoid a circular import)."""
    override = os.environ.get("DOST_HOME")
    if override:
        return Path(override).expanduser()
    try:
        return Path.home() / ".dost"
    except RuntimeError:
        # Windows: Path.home() needs USERPROFILE/HOMEDRIVE+HOMEPATH;
        # a cleared environment (tests, service accounts) raises
        # RuntimeError instead of falling back to the pwd database
        # like POSIX. Never crash discovery over it.
        return Path.cwd() / ".dost"


def cache_dirs() -> list[Path]:
    home = Path.home()
    system = platform.system()
    # Camoufox was renamed Camoucat (cache ~/.cache/camoucat, binary
    # camoucat-bin); search both names, new first.
    if system == "Darwin":
        base = home / "Library" / "Caches"
        return [base / "camoucat", base / "camoufox"]
    if system == "Windows":
        local = os.environ.get("LOCALAPPDATA")
        return [Path(local) / n for n in ("camoucat", "camoufox")] if local else []
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else home / ".cache"
    return [base / "camoucat", base / "camoufox"]


def find_camoufox(project_root: Path | None = None,
                  home: Path | None = None) -> Path | None:
    for var in ("CAMOUCAT_PATH", "CAMOUFOX_PATH", "CAMOUFOX_EXECUTABLE_PATH"):
        value = os.environ.get(var)
        if value:
            hit = _search(Path(value).expanduser())
            if hit:
                return hit
    # Engine extracted by first-run setup. Searched recursively on
    # every call so Dost.exe always finds it on future runs, whatever
    # nesting the archive used.
    hit = _search((Path(home) if home else dost_home()) / "engine")
    if hit:
        return hit
    if project_root:
        hit = (_search(Path(project_root) / "engine" / "camoucat")
               or _search(Path(project_root) / "engine" / "camoufox"))
        if hit:
            return hit
    for cache in cache_dirs():
        hit = _search(cache)
        if hit:
            return hit
    return None
