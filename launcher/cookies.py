"""Cookie import/export for Firefox profile dirs (cookies.sqlite).

Formats: JSON (list of objects: name, value, domain/host, path, expiry,
secure, httpOnly, sameSite) and Netscape cookies.txt. Reading copies the
DB first so a running browser's lock does not block export. Writing
requires the browser to be CLOSED for that profile -- Firefox keeps
cookies in memory and will overwrite the file on exit; a locked DB
raises a clear error instead of corrupting anything.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS moz_cookies (
    id INTEGER PRIMARY KEY,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    inBrowserElement INTEGER DEFAULT 0,
    sameSite INTEGER DEFAULT 0,
    rawSameSite INTEGER DEFAULT 0,
    schemeMap INTEGER DEFAULT 0
)
"""


def _db_path(browser_dir: Path) -> Path:
    return Path(browser_dir) / "cookies.sqlite"


def export_cookies(browser_dir: Path) -> list[dict]:
    db = _db_path(browser_dir)
    if not db.exists():
        return []
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "cookies.sqlite"
        shutil.copy(db, copy)  # copy first: browser may hold the lock
        # WAL mode: recent cookies may live only in -wal/-shm until a
        # checkpoint; copy them too or export silently misses writes.
        for suffix in ("-wal", "-shm"):
            side = Path(str(db) + suffix)
            if side.exists():
                shutil.copy(side, Path(str(copy) + suffix))
        conn = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT name, value, host, path, expiry, isSecure, "
                "isHttpOnly, sameSite FROM moz_cookies").fetchall()
        except sqlite3.Error:
            return []
        finally:
            conn.close()
    return [{"name": n, "value": v, "domain": h, "path": p or "/",
             "expiry": int(e or 0), "secure": bool(s), "httpOnly": bool(ho),
             "sameSite": int(ss or 0)} for n, v, h, p, e, s, ho, ss in rows]


def format_json(cookies: list[dict]) -> str:
    return json.dumps(cookies, indent=2)


def format_netscape(cookies: list[dict]) -> str:
    lines = ["# Netscape HTTP Cookie File", "# Exported by Dost", ""]
    for c in cookies:
        domain = c["domain"]
        include_sub = "TRUE" if domain.startswith(".") else "FALSE"
        lines.append("\t".join([
            domain, include_sub, c.get("path") or "/",
            "TRUE" if c.get("secure") else "FALSE",
            str(int(c.get("expiry") or 0)), c["name"], c["value"]]))
    return "\n".join(lines) + "\n"


def parse_json(text: str) -> list[dict]:
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("cookies", [])
    out = []
    for c in data:
        domain = c.get("domain") or c.get("host") or ""
        if not c.get("name") or not domain:
            continue
        out.append({"name": c["name"], "value": c.get("value", ""),
                    "domain": domain, "path": c.get("path") or "/",
                    "expiry": int(c.get("expiry") or c.get("expirationDate") or 0),
                    "secure": bool(c.get("secure")), "httpOnly": bool(c.get("httpOnly")),
                    "sameSite": int(c.get("sameSite") or 0)
                    if isinstance(c.get("sameSite"), int) else 0})
    return out


def parse_netscape(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        http_only = line.startswith("#HttpOnly_")
        if http_only:
            line = line[len("#HttpOnly_"):]
        elif not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) < 7:
            continue
        domain, _sub, path, secure, expiry, name, value = fields[:7]
        try:
            expiry_i = int(float(expiry)) if expiry else 0
        except ValueError:
            expiry_i = 0  # tolerate junk expiry instead of crashing
        out.append({"name": name, "value": value, "domain": domain,
                    "path": path or "/", "expiry": expiry_i,
                    "secure": secure.upper() == "TRUE", "httpOnly": http_only,
                    "sameSite": 0})
    return out


def parse_cookies(text: str, fmt: str = "auto") -> list[dict]:
    if fmt == "json" or (fmt == "auto" and text.lstrip()[:1] in "[{"):
        return parse_json(text)
    return parse_netscape(text)


def import_cookies(browser_dir: Path, cookies: list[dict]) -> int:
    """Insert/replace cookies. Browser must be closed for this profile."""
    db = _db_path(browser_dir)
    db.parent.mkdir(parents=True, exist_ok=True)
    try:
        conn = sqlite3.connect(db, timeout=1.0)
        try:
            conn.execute(_SCHEMA)
            now_us = int(time.time() * 1_000_000)
            for c in cookies:
                conn.execute(
                    "DELETE FROM moz_cookies WHERE name=? AND host=? AND path=?",
                    (c["name"], c["domain"], c.get("path") or "/"))
                conn.execute(
                    "INSERT INTO moz_cookies (name, value, host, path, expiry, "
                    "lastAccessed, creationTime, isSecure, isHttpOnly, sameSite) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (c["name"], c["value"], c["domain"], c.get("path") or "/",
                     int(c.get("expiry") or 0), now_us, now_us,
                     1 if c.get("secure") else 0,
                     1 if c.get("httpOnly") else 0,
                     int(c.get("sameSite") or 0)))
            conn.commit()
        finally:
            conn.close()
    except sqlite3.OperationalError as exc:
        raise RuntimeError(
            f"cookies.sqlite is locked ({exc}); close the browser for "
            "this profile before importing cookies") from exc
    return len(cookies)
