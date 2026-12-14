"""Zero-setup helpers: fetch the Camoucat (formerly Camoufox) engine, install enterprise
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
import json
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import urllib.request
import zipfile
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


# Camoucat (formerly Camoufox) release assets, verified Dec 2026:
# daijro/camoucat GitHub releases carry
# camoufox-<version>-{win,mac,lin}.{x86_64,arm64}.zip (~1.25 GB with
# font bundles). We query the GitHub API for the latest release and
# pick the matching asset; when the API provides a sha256 digest for
# the asset we verify it, otherwise we document HTTPS-only trust.
CAMOUCAT_RELEASES_API = "https://api.github.com/repos/daijro/camoucat/releases/latest"


def camoucat_asset_suffix(system: str | None = None,
                          machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64",
            "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"windows": "win", "linux": "lin", "darwin": "mac"}.get(system)
    if not arch or not os_name:
        raise RuntimeError(f"no Camoucat release asset for {system}/{machine}")
    return f"-{os_name}.{arch}.zip"


def select_camoucat_asset(release: dict, system=None, machine=None) -> dict:
    suffix = camoucat_asset_suffix(system, machine)
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if name.endswith(suffix) and name.split("-")[0] in ("camoufox", "camoucat"):
            return asset
    raise RuntimeError(f"no Camoucat asset ending {suffix} in latest release "
                       f"{release.get('tag_name', '?')}")


def download_engine(home: Path, log=print, opener=None) -> Path:
    """Download the Camoucat release archive directly (no Python/pip
    needed -- the frozen Dost.exe path). Extracts to <home>/engine."""
    home = Path(home)
    engine_dir = home / "engine"
    existing = engine_mod._search(engine_dir)
    if existing:
        return existing
    open_url = opener or (lambda u: urllib.request.urlopen(
        urllib.request.Request(u, headers={"User-Agent": "Dost",
                                           "Accept": "application/vnd.github+json"}),
        timeout=120))
    log("checking latest Camoucat release ...")
    with open_url(CAMOUCAT_RELEASES_API) as resp:
        release = json.loads(resp.read().decode())
    asset = select_camoucat_asset(release)
    engine_dir.mkdir(parents=True, exist_ok=True)
    archive = engine_dir / asset["name"]
    log(f"downloading {asset['name']} (large, ~1.25 GB with fonts) ...")
    _download(asset["browser_download_url"], archive, opener)
    digest = asset.get("digest") or ""
    if digest.startswith("sha256:"):
        log("verifying SHA256 from GitHub release metadata ...")
        verify_sha256(archive, digest.split(":", 1)[1])
    else:
        log("no SHA256 in release metadata; trusting HTTPS to GitHub")
    log("extracting engine ...")
    with zipfile.ZipFile(archive) as zf:
        dest = engine_dir.resolve()
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if dest != target and dest not in target.parents:
                raise RuntimeError(f"unsafe path in archive: {member.filename!r}")
        zf.extractall(engine_dir)
    archive.unlink(missing_ok=True)
    binary = engine_mod._search(engine_dir)
    if not binary:
        raise RuntimeError("Camoucat archive extracted but binary not found inside")
    if binary.suffix != ".exe":
        binary.chmod(binary.stat().st_mode | 0o111)
    log(f"engine ready: {binary}")
    return binary


def externally_managed() -> bool:
    """PEP 668: system Python refuses pip installs."""
    marker = Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED"
    return marker.exists()


def venv_python(home: Path) -> Path:
    home = Path(home)
    if os.name == "nt":
        return home / "venv" / "Scripts" / "python.exe"
    return home / "venv" / "bin" / "python"


def ensure_venv(home: Path, log=print, runner=None) -> Path:
    """Create ~/.dost/venv (data-home venv) for source installs so
    PEP 668 system Pythons never block setup."""
    python = venv_python(home)
    if python.exists():
        return python
    run = runner or (lambda cmd: subprocess.run(cmd).returncode)
    log(f"creating setup venv at {Path(home) / 'venv'} ...")
    if run([sys.executable, "-m", "venv", str(Path(home) / "venv")]) != 0:
        raise RuntimeError("could not create setup venv; install python3-venv "
                           "or set CAMOUCAT_PATH to an existing engine")
    return python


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
        # WindowsApps\python3.exe is the fake Microsoft Store alias:
        # it opens the Store / crashes instead of running Python.
        if found and "windowsapps" not in found.replace("\\", "/").lower():
            return found
    return None


def ensure_engine(project_root: Path | None = None, log=print,
                  runner=None, frozen: bool | None = None,
                  which=None, home: Path | None = None, opener=None,
                  downloader=None) -> Path:
    """Return the Camoucat binary, fetching it first if missing.

    Frozen (PyInstaller Dost.exe): NO Python requirement -- download
    the Camoucat release archive directly; system Python (real one,
    never the WindowsApps Store alias) is only a fallback.
    From source: pip-install camoucat[geoip] (fallback camoufox)
    into a data-home venv when the system Python is PEP 668
    externally-managed, then `camoucat fetch` (fallback camoufox).
    """
    binary = engine_mod.find_camoufox(project_root)
    if binary:
        return binary
    home = Path(home) if home else Path.home() / ".dost"
    # Direct-downloaded engine from a previous setup.
    binary = engine_mod._search(home / "engine")
    if binary:
        return binary
    frozen = is_frozen() if frozen is None else frozen
    run = runner or (lambda cmd: subprocess.run(cmd).returncode)
    if frozen:
        try:
            return (downloader or download_engine)(home, log=log, opener=opener)
        except Exception as exc:
            log(f"direct engine download failed ({exc}); trying system Python")
        python = find_system_python(which)
        if not python:
            raise RuntimeError(
                "Camoucat engine not found and direct download failed, "
                "and no real system Python on PATH. Download Camoucat "
                "from github.com/daijro/camoucat/releases, unzip it, and "
                "set CAMOUCAT_PATH to the camoucat binary. Then relaunch Dost.")
        log(f"frozen build: using system Python {python} for engine setup")
    elif externally_managed():
        log("system Python is externally-managed (PEP 668); using venv")
        python = str(ensure_venv(home, log=log, runner=runner))
    else:
        python = sys.executable
    log("Camoucat engine not found; installing the official pip package ...")
    if run([python, "-m", "pip", "install", "-U", "camoucat[geoip]"]) != 0:
        log("camoucat[geoip] install failed; falling back to camoufox[geoip]")
        if run([python, "-m", "pip", "install", "-U", "camoufox[geoip]"]) != 0:
            raise RuntimeError("pip install camoucat[geoip] failed; see output above")
    log("fetching the Camoucat browser build (large download) ...")
    if run([python, "-m", "camoucat", "fetch"]) != 0:
        if run([python, "-m", "camoufox", "fetch"]) != 0:
            raise RuntimeError("camoucat fetch failed; see output above")
    binary = engine_mod.find_camoufox(project_root) or engine_mod._search(home / "engine")
    if not binary:
        raise RuntimeError("Camoucat fetched but binary still not found; "
                           "set CAMOUCAT_PATH manually")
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
    log("Downloading engine ...")
    binary = ensure_engine(project_root, log=log, home=home)
    log("Installing policies (uBlock Origin) ...")
    policies = install_policies(project_root, binary, log=log)
    tor = None
    if with_tor:
        from .tor_manager import find_tor
        existing = find_tor(project_root, home)
        log("Installing Tor ...")
        tor = Path(existing) if existing else download_tor(home, log=log)
    return {"engine": str(binary), "policies": str(policies) if policies else None,
            "tor": str(tor) if tor else None}
