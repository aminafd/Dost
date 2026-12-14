""".dostpack: zero-knowledge encrypted profile export/import.

A .dostpack is a zip (profile config + fingerprint seed + cookies +
proxy config/credentials + tags/notes) encrypted with the vault
construction (AES-256-GCM when `cryptography` is installed, scrypt
KDF) under a passphrase YOU choose. There is no vendor cloud: put
the file in Syncthing / Google Drive / Dropbox / a USB stick and
import it on another machine with the passphrase. Anyone without
the passphrase sees only ciphertext -- profile names, cookies and
proxy passwords are inside the encrypted zip, not in plaintext
metadata.

Exporting a profile whose proxy credentials are vault-encrypted
requires the vault unlocked (same passphrase or DOST_VAULT_PASSPHRASE)
so the credentials can be re-encrypted into the pack; Dost never
exports a pack that silently drops them.
"""
from __future__ import annotations

import io
import json
import zipfile
from dataclasses import asdict
from pathlib import Path

from . import cookies as cookies_mod
from .profiles import Profile, ProfileStore
from .vault import VaultError, decrypt, encrypt

MAGIC = "dostpack"
FORMAT_VERSION = 1


def export_pack(store: ProfileStore, name: str, passphrase: str,
                dest: Path) -> Path:
    if not passphrase:
        raise ValueError(".dostpack export needs a passphrase")
    profile = store.get(name)
    data = asdict(profile)
    # Resolve credentials so they travel inside the encrypted pack.
    if profile.proxy_credential_ref:
        upstream = store.resolve_upstream(profile)  # raises if locked
        data["proxy_url"] = upstream.to_url(include_credentials=True)
        data["proxy_credential_ref"] = ""
    cookies = cookies_mod.export_cookies(store.browser_dir(name))
    manifest = {"magic": MAGIC, "version": FORMAT_VERSION,
                "profile": data, "cookie_count": len(cookies)}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        zf.writestr("cookies.json", cookies_mod.format_json(cookies))
        user_js = store.browser_dir(name) / "user.js"
        if user_js.exists():
            zf.writestr("user.js", user_js.read_text(errors="replace"))
    blob = {"magic": MAGIC, "version": FORMAT_VERSION,
            "vault": encrypt(passphrase, buf.getvalue())}
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(blob, indent=2))
    return dest


def _read_pack(path: Path, passphrase: str) -> tuple[dict, list, str]:
    try:
        blob = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise VaultError(f"not a .dostpack file: {exc}") from exc
    if blob.get("magic") != MAGIC or "vault" not in blob:
        raise VaultError("not a .dostpack file (bad magic)")
    raw = decrypt(passphrase, blob["vault"])  # VaultError on wrong pass
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            for entry in names:  # no path traversal on import
                if entry.startswith("/") or ".." in Path(entry).parts:
                    raise VaultError(f"unsafe entry in pack: {entry!r}")
            manifest = json.loads(zf.read("manifest.json"))
            cookies = cookies_mod.parse_json(zf.read("cookies.json").decode())
            user_js = (zf.read("user.js").decode(errors="replace")
                       if "user.js" in names else "")
    except (KeyError, ValueError, zipfile.BadZipFile) as exc:
        raise VaultError(f"corrupt .dostpack contents: {exc}") from exc
    if manifest.get("magic") != MAGIC:
        raise VaultError("corrupt .dostpack manifest")
    return manifest, cookies, user_js


def import_pack(store: ProfileStore, path: Path, passphrase: str,
                new_name: str | None = None) -> Profile:
    manifest, cookies, user_js = _read_pack(path, passphrase)
    data = manifest["profile"]
    name = new_name or data.get("name", "imported")
    existing = {p.name for p in store.list()}
    base, suffix = name, 2
    while name in existing:  # clash -> name-2, name-3, ...
        name = f"{base}-{suffix}"
        suffix += 1
    profile = store.create(
        name, seed=data.get("seed"), os_name=data.get("os_name"),
        proxy_mode=data.get("proxy_mode", "none"),
        proxy_url=data.get("proxy_url", ""),
        tags=data.get("tags", []), notes=data.get("notes", ""),
        kill_switch=data.get("kill_switch", True))
    if data.get("split_rules"):
        profile = store.update(name, split_rules=data["split_rules"])
    if cookies:
        cookies_mod.import_cookies(store.browser_dir(name), cookies)
    if user_js:
        (store.browser_dir(name) / "user.js").write_text(user_js)
    return profile
