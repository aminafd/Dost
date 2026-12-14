"""Tamper-evident launch receipts (v0.4, gated by launch_receipts).

Append-only hash-chained JSONL per profile:
<home>/receipts/<profile>.jsonl. Each entry carries prev_hash and
hash = sha256(canonical JSON of the entry without hash), so editing,
deleting or reordering any past entry breaks verification of every
entry after it. Entries record what an auditor needs to prove account
hygiene -- timestamp, event, engine stamp, seed HASH (never the
seed), proxy mode/chain (never credentials), exit IP/geo when known,
kill-switch events -- and nothing secret.

Honest limit: this is tamper-EVIDENT, not tamper-proof. Someone with
write access to the file can rewrite the whole chain from scratch;
the chain proves the log was not quietly edited in place, and an
exported copy kept elsewhere anchors it.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path

from .settings import feature_enabled

GENESIS = "0" * 64
_lock = threading.Lock()
# Keys that must never land in a receipt, whatever the caller passes.
_FORBIDDEN = {"seed", "password", "username", "proxy_url", "token",
              "passphrase", "credentials"}


def receipts_path(home: Path, profile: str) -> Path:
    return Path(home) / "receipts" / f"{profile}.jsonl"


def seed_hash(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def engine_stamp(binary: Path | None) -> dict:
    """Cheap engine identity: path + size + mtime hashed. Hashing a
    ~500 MB binary on every launch is not cheap; size+mtime changes
    on any engine update/reinstall."""
    if not binary:
        return {}
    try:
        st = Path(binary).stat()
    except OSError:
        return {"engine": str(binary)}
    digest = hashlib.sha256(
        f"{binary}|{st.st_size}|{int(st.st_mtime)}".encode()).hexdigest()
    return {"engine": str(binary), "engine_stamp": digest}


def _entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def read_entries(home: Path, profile: str) -> list[dict]:
    path = receipts_path(home, profile)
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def append_receipt(home: Path, profile: str, event: str,
                   fields: dict | None = None) -> dict | None:
    """Append one entry. Returns None (writes nothing) when the
    launch_receipts feature is off."""
    home = Path(home)
    if not feature_enabled(home, "launch_receipts"):
        return None
    clean = {k: v for k, v in (fields or {}).items()
             if k not in _FORBIDDEN}
    with _lock:
        path = receipts_path(home, profile)
        path.parent.mkdir(parents=True, exist_ok=True)
        entries = read_entries(home, profile)
        entry = {
            "ts": time.time(),
            "profile": profile,
            "event": event,
            **clean,
            "prev_hash": entries[-1]["hash"] if entries else GENESIS,
        }
        entry["hash"] = _entry_hash(entry)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return entry


def verify_chain(home: Path, profile: str) -> dict:
    """Recompute every hash + prev linkage. {ok, entries, error}."""
    try:
        entries = read_entries(home, profile)
    except (ValueError, OSError) as exc:
        return {"ok": False, "entries": 0, "error": f"unreadable: {exc}"}
    prev = GENESIS
    for i, entry in enumerate(entries):
        if entry.get("prev_hash") != prev:
            return {"ok": False, "entries": len(entries),
                    "error": f"entry {i}: prev_hash mismatch "
                             "(deleted/reordered/edited history)"}
        if entry.get("hash") != _entry_hash(entry):
            return {"ok": False, "entries": len(entries),
                    "error": f"entry {i}: hash mismatch (tampered)"}
        prev = entry["hash"]
    return {"ok": True, "entries": len(entries), "error": None,
            "head": prev if entries else None}


def export_receipts(home: Path, profile: str, dest: Path) -> Path:
    src = receipts_path(home, profile)
    if not src.exists():
        raise FileNotFoundError(f"no receipts for profile {profile!r}")
    dest = Path(dest)
    shutil.copyfile(src, dest)
    return dest
