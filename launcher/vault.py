"""Encrypted profile-metadata vault.

Honest crypto notes
-------------------
* If the optional ``cryptography`` package is installed, the vault uses
  AES-256-GCM with a scrypt-derived key. That is the recommended path:
  ``pip install cryptography``.
* Stdlib-only fallback: scrypt key derivation + an HMAC-SHA256 counter-mode
  keystream with encrypt-then-MAC (separate enc/mac keys). This is a
  documented, conservative construction, but it is NOT AES, has NOT been
  audited, and Python cannot guarantee key material is wiped from memory.
  A warning is emitted whenever the fallback is used.

The vault stores profile *metadata* (names, proxy settings, seeds). It does
not encrypt the Firefox profile directories themselves; for that use
full-disk encryption. Anyone with the passphrase and the file can read it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import warnings
from pathlib import Path

_SCRYPT = dict(n=2**15, r=8, p=1, dklen=64, maxmem=256 * 1024 * 1024)


def _derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, **_SCRYPT)


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _try_aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError:
        return None


def _stdlib_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out))


class VaultError(Exception):
    pass


def encrypt(passphrase: str, plaintext: bytes) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    material = _derive(passphrase, salt)
    aesgcm = _try_aesgcm()
    if aesgcm is not None:
        ciphertext = aesgcm(material[:32]).encrypt(nonce, plaintext, None)
        return {"version": 1, "cipher": "aes-256-gcm+scrypt",
                "salt": _b64e(salt), "nonce": _b64e(nonce),
                "ciphertext": _b64e(ciphertext)}
    warnings.warn(
        "cryptography package not installed: vault uses the unaudited "
        "stdlib fallback construction, not AES. Install `cryptography` "
        "for AES-256-GCM.", stacklevel=2)
    enc_key, mac_key = material[:32], material[32:]
    ciphertext = _stdlib_crypt(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    return {"version": 1, "cipher": "hmac-sha256-ctr+scrypt (stdlib fallback, unaudited)",
            "salt": _b64e(salt), "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext), "tag": _b64e(tag)}


def decrypt(passphrase: str, blob: dict) -> bytes:
    try:
        salt, nonce, ciphertext = _b64d(blob["salt"]), _b64d(blob["nonce"]), _b64d(blob["ciphertext"])
        cipher = blob["cipher"]
    except (KeyError, ValueError) as exc:
        raise VaultError("malformed vault file") from exc
    if cipher not in ("aes-256-gcm+scrypt",
                      "hmac-sha256-ctr+scrypt (stdlib fallback, unaudited)"):
        raise VaultError(f"unknown vault cipher: {cipher!r}")
    material = _derive(passphrase, salt)
    if cipher == "aes-256-gcm+scrypt":
        aesgcm = _try_aesgcm()
        if aesgcm is None:
            raise VaultError("vault was written with AES-256-GCM; install `cryptography` to open it")
        try:
            return aesgcm(material[:32]).decrypt(nonce, ciphertext, None)
        except Exception as exc:
            raise VaultError("wrong passphrase or corrupted vault") from exc
    enc_key, mac_key = material[:32], material[32:]
    expected = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64d(blob.get("tag", ""))):
        raise VaultError("wrong passphrase or corrupted vault")
    return _stdlib_crypt(enc_key, nonce, ciphertext)


class Vault:
    """JSON document store encrypted at rest."""

    def __init__(self, path: Path, passphrase: str):
        self.path = Path(path)
        self._passphrase = passphrase

    def load(self) -> dict:
        if not self.path.exists():
            return {}
        return json.loads(decrypt(self._passphrase, json.loads(self.path.read_text())))

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        blob = encrypt(self._passphrase, json.dumps(data, indent=2).encode())
        tmp = self.path.with_suffix(".tmp")
        # 0o600 from creation (POSIX); chmod after replace as belt-and-braces.
        # On Windows os.chmod only toggles read-only, so this is best-effort.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(blob, indent=2).encode())
        finally:
            os.close(fd)
        if os.name == "posix":  # Windows chmod would set read-only; skip
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        tmp.replace(self.path)
        if os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
