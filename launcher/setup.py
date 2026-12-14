"""Zero-setup helpers: fetch the Camoufox engine, install enterprise
policies next to it, and download a checksum-verified Tor Expert Bundle.

Honesty notes:
* The Camoufox browser and Tor are downloaded from their official
  distribution points at setup time; they are not bundled in this repo
  or the release exe (size + licensing + update cadence).
* Tor: version is PINNED below. The archive's SHA256 is checked against
  Tor Project's sha256sums-signed-build.txt fetched over HTTPS from
  dist.torproject.org. We do not GPG-verify that sums file (no gpg
  dependency); the trust anchor is HTTPS to dist.torproject.org plus
  the pinned version. Verify manually with the .asc if you need more.
* policies.json is copied into <engine dir>/distribution/ -- that
  modifies the browser install directory, which is exactly Firefox's
  enterprise-policy location. It is done only by `dost setup` / the
  GUI first-run prompt, never silently on launch.
"""
from __future__ import annotations

import hashlib
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

from . import engine as engine_mod

# Pinned Tor Browser / Expert Bundle release (stable, verified current
# on dist.torproject.org Dec 2026). Bump deliberately, not automatically.
TOR_VERSION = "16.0.4"
TOR_BASE = f"https://dist.torproject.org/torbrowser/{TOR_VERSION}"


def tor_bundle_name(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64",
            "arm64": "aarch64", "i686": "i686", "x86": "i686"}.get(machine)
    os_name = {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(system)
    if not arch or not os_name:
        raise RuntimeError(f"no Tor Expert Bundle for {system}/{machine}; "
                           "install tor manually")
    if os_name == "windows" and arch == "aarch64":
        raise RuntimeError("no Windows ARM64 Tor Expert Bundle; install tor manually")
    return f"tor-expert-bundle-{os_name}-{arch}-{TOR_VERSION}.tar.gz"


def parse_sha256sums(text: str, filename: str) -> str:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == filename:
            return parts[0].lower()
    raise RuntimeError(f"{filename} not found in Tor sha256sums file")


def verify_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest().lower() != expected.lower():
        raise RuntimeError(
            f"SHA256 mismatch for {path.name}: got {digest.hexdigest()}, "
            f"expected {expected}; refusing to extract")


def _download(url: str, dest: Path, opener=None) -> None:
    open_url = opener or (lambda u: urllib.request.urlopen(u, timeout=120))
    with open_url(url) as response, open(dest, "wb") as fh:
        shutil.copyfileobj(response, fh, length=1 << 20)


def download_tor(home: Path, log=print, opener=None) -> Path:
    """Download + verify + extract Tor into <home>/tor-bundle. Returns
    the tor binary path. Idempotent: returns existing binary if present."""
    home = Path(home)
    bundle_dir = home / "tor-bundle"
    for candidate in (bundle_dir / "tor" / "tor", bundle_dir / "tor" / "tor.exe"):
        if candidate.exists():
            return candidate
    filename = tor_bundle_name()
    bundle_dir.mkdir(parents=True, exist_ok=True)
    archive = bundle_dir / filename
    log(f"downloading Tor Expert Bundle {TOR_VERSION} ({filename}) ...")
    _download(f"{TOR_BASE}/{filename}", archive, opener)
    log("fetching Tor Project sha256sums and verifying ...")
    sums_path = bundle_dir / "sha256sums-signed-build.txt"
    _download(f"{TOR_BASE}/sha256sums-signed-build.txt", sums_path, opener)
    expected = parse_sha256sums(sums_path.read_text(errors="replace"), filename)
    verify_sha256(archive, expected)
    log("checksum OK; extracting ...")
    with tarfile.open(archive, "r:gz") as tar:
        _safe_extract(tar, bundle_dir)
    archive.unlink(missing_ok=True)
    for candidate in (bundle_dir / "tor" / "tor", bundle_dir / "tor" / "tor.exe"):
        if candidate.exists():
            if candidate.suffix != ".exe":
                candidate.chmod(candidate.stat().st_mode | 0o111)
            log(f"tor ready: {candidate}")
            return candidate
    raise RuntimeError("Tor bundle extracted but tor binary not found inside")


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract with the data filter; fall back safely on old Pythons
    (< 3.10.12 / < 3.11.4) where extractall(filter=) raises TypeError.
    The fallback validates every member path stays inside dest and
    rejects links/devices, so it never extracts blindly."""
    try:
        tar.extractall(dest, filter="data")  # no path traversal
        return
    except TypeError:
        pass
    dest = Path(dest).resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if dest != target and dest not in target.parents:
            raise RuntimeError(f"unsafe path in archive: {member.name!r}")
        if member.islnk() or member.issym() or member.isdev():
            raise RuntimeError(f"unsafe link/device in archive: {member.name!r}")
    tar.extractall(dest)


def is_frozen() -> bool:
    """True inside a PyInstaller-packaged Dost.exe, where
    sys.executable is Dost.exe itself -- NOT a Python interpreter,
    so [sys.executable, "-m", "pip", ...] cannot work there."""
    return bool(getattr(sys, "frozen", False))


def find_system_python(which=None) -> str | None:
    """A real Python interpreter on PATH (for frozen builds)."""
    which = which or shutil.which
    for candidate in ("py", "python", "python3"):
        found = which(candidate)
        if found:
            return found
    return None


def ensure_engine(project_root: Path | None = None, log=print,
                  runner=None, frozen: bool | None = None,
                  which=None) -> Path:
    """Return the Camoufox binary, fetching it first if missing.

    runner(cmd) -> returncode is injectable for tests; default streams
    the pip/camoufox output to the terminal so progress is visible.
    Frozen (PyInstaller exe): sys.executable is Dost.exe, so a system
    Python found on PATH runs pip/camoufox fetch instead; with no
    system Python we fail with actionable instructions rather than
    invoking Dost.exe as if it were Python.
    """
    binary = engine_mod.find_camoufox(project_root)
    if binary:
        return binary
    frozen = is_frozen() if frozen is None else frozen
    if frozen:
        python = find_system_python(which)
        if not python:
            raise RuntimeError(
                "Camoufox engine not found and no system Python on PATH "
                "to fetch it (this Dost.exe cannot run pip itself). "
                "Install Python 3.10+ from python.org, then run: "
                'pip install -U "camoufox[geoip]" && python -m camoufox '
                "fetch -- or download Camoufox from "
                "github.com/daijro/camoufox/releases, unzip it, and set "
                "CAMOUFOX_PATH to the camoufox binary. Then relaunch Dost.")
        log(f"frozen build: using system Python {python} for engine setup")
    else:
        python = sys.executable
    run = runner or (lambda cmd: subprocess.run(cmd).returncode)
    log("Camoufox engine not found; installing the official pip package ...")
    if run([python, "-m", "pip", "install", "-U", "camoufox[geoip]"]) != 0:
        raise RuntimeError("pip install camoufox[geoip] failed; see output above")
    log("fetching the Camoufox browser build (a few hundred MB) ...")
    if run([python, "-m", "camoufox", "fetch"]) != 0:
        raise RuntimeError("python -m camoufox fetch failed; see output above")
    binary = engine_mod.find_camoufox(project_root)
    if not binary:
        raise RuntimeError("Camoufox fetched but binary still not found; "
                           "set CAMOUFOX_PATH manually")
    log(f"engine ready: {binary}")
    return binary


def policies_dir_for(binary: Path) -> Path:
    """Firefox enterprise-policy dir for an engine binary. macOS .app
    bundles: Contents/Resources/distribution (NOT Contents/MacOS)."""
    binary = Path(binary)
    parts = binary.parts
    if "Contents" in parts and binary.parent.name == "MacOS":
        idx = parts.index("Contents")
        return Path(*parts[:idx + 1]) / "Resources" / "distribution"
    return binary.parent / "distribution"


def install_policies(project_root: Path, binary: Path | None = None,
                     log=print) -> Path | None:
    """Copy distribution/policies.json next to the engine binary
    (Firefox enterprise-policy location: <binary dir>/distribution/)."""
    source = Path(project_root) / "distribution" / "policies.json"
    binary = binary or engine_mod.find_camoufox(project_root)
    if not source.exists() or not binary:
        log("policies: source or engine binary missing; skipped")
        return None
    dest_dir = policies_dir_for(Path(binary))
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / "policies.json"
        shutil.copy(source, dest)
    except OSError as exc:
        log(f"policies: could not copy to {dest_dir} ({exc}); "
            "copy distribution/policies.json there manually")
        return None
    log(f"policies installed: {dest} (verify at about:policies)")
    return dest


def run_setup(home: Path, project_root: Path, with_tor: bool = True,
              log=print) -> dict:
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    binary = ensure_engine(project_root, log=log)
    policies = install_policies(project_root, binary, log=log)
    tor = None
    if with_tor:
        from .tor_manager import find_tor
        existing = find_tor(project_root, home)
        tor = Path(existing) if existing else download_tor(home, log=log)
    return {"engine": str(binary), "policies": str(policies) if policies else None,
            "tor": str(tor) if tor else None}
