"""Isolated browser profiles: metadata, template seeding, launch."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import engine as engine_mod
from .fingerprint import camou_config_env, generate_fingerprint
from .proxy_router import ProxyForwarder, Upstream
from .tor_manager import TorManager, profile_credentials

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
PROXY_MODES = ("none", "tor", "custom")
_MANAGED_START = "// --- dost managed prefs (do not edit) ---"
_MANAGED_END = "// --- end managed prefs ---"


def data_home() -> Path:
    override = os.environ.get("DOST_HOME")
    return Path(override).expanduser() if override else Path.home() / ".dost"


@dataclass
class Profile:
    name: str
    seed: str
    os_name: str | None = None
    proxy_mode: str = "none"          # none | tor | custom
    proxy_url: str = ""               # for custom mode; may contain credentials
    firefox_version: str = "128.0"
    created_at: float = field(default_factory=time.time)

    def validate(self) -> None:
        if not _NAME_RE.match(self.name):
            raise ValueError("profile name must be 1-64 chars: letters, digits, - or _")
        if self.proxy_mode not in PROXY_MODES:
            raise ValueError(f"proxy_mode must be one of {PROXY_MODES}")
        if self.proxy_mode == "custom" and not self.proxy_url:
            raise ValueError("custom proxy mode needs proxy_url")


class ProfileStore:
    """Metadata in <home>/profiles.json (plain) -- see vault.py for the
    encrypted store used when a passphrase is supplied via CLI --vault."""

    def __init__(self, home: Path | None = None, project_root: Path | None = None):
        self.home = Path(home) if home else data_home()
        # Frozen (PyInstaller) builds bundle templates under sys._MEIPASS.
        frozen_root = getattr(sys, "_MEIPASS", None)
        self.project_root = project_root or (
            Path(frozen_root) if frozen_root
            else Path(__file__).resolve().parent.parent)
        self.profiles_dir = self.home / "profiles"
        self.index_path = self.home / "profiles.json"

    # -- paths ---------------------------------------------------------
    def profile_dir(self, name: str) -> Path:
        return self.profiles_dir / name

    def browser_dir(self, name: str) -> Path:
        return self.profile_dir(name) / "browser"

    # -- CRUD ----------------------------------------------------------
    def _load_index(self) -> dict:
        if self.index_path.exists():
            return json.loads(self.index_path.read_text())
        return {}

    def _save_index(self, index: dict) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.index_path.write_text(json.dumps(index, indent=2))

    def create(self, name: str, seed: str | None = None, os_name: str | None = None,
               proxy_mode: str = "none", proxy_url: str = "") -> Profile:
        profile = Profile(name=name, seed=seed or name, os_name=os_name,
                          proxy_mode=proxy_mode, proxy_url=proxy_url)
        profile.validate()
        index = self._load_index()
        if name in index:
            raise ValueError(f"profile already exists: {name}")
        browser = self.browser_dir(name)
        browser.mkdir(parents=True, exist_ok=False)
        self._seed_template(browser)
        index[name] = asdict(profile)
        self._save_index(index)
        return profile

    def get(self, name: str) -> Profile:
        index = self._load_index()
        if name not in index:
            raise KeyError(f"no such profile: {name}")
        return Profile(**index[name])

    def list(self) -> list[Profile]:
        return [Profile(**v) for _, v in sorted(self._load_index().items())]

    def delete(self, name: str) -> None:
        index = self._load_index()
        if name not in index:
            raise KeyError(f"no such profile: {name}")
        del index[name]
        self._save_index(index)
        shutil.rmtree(self.profile_dir(name), ignore_errors=True)

    def _seed_template(self, browser_dir: Path) -> None:
        template = self.project_root / "profile_template"
        if (template / "user.js").exists():
            shutil.copy(template / "user.js", browser_dir / "user.js")
        chrome_src = template / "chrome"
        if chrome_src.is_dir():
            shutil.copytree(chrome_src, browser_dir / "chrome", dirs_exist_ok=True)

    # -- launch --------------------------------------------------------
    def _proxy_prefs(self, profile: Profile, forwarder_port: int | None,
                     tor_port: int) -> list[str]:
        prefs = ['user_pref("network.proxy.socks_remote_dns", true);']
        if profile.proxy_mode == "none":
            prefs.append('user_pref("network.proxy.type", 0);')
        elif profile.proxy_mode == "tor":
            user, password = profile_credentials(profile.name)
            prefs += [
                'user_pref("network.proxy.type", 1);',
                'user_pref("network.proxy.socks", "127.0.0.1");',
                f'user_pref("network.proxy.socks_port", {tor_port});',
                'user_pref("network.proxy.socks_version", 5);',
                # TODO(verify): SOCKS auth pref names vary by Firefox build;
                # if ignored, Tor still works but all profiles may share a
                # circuit. Verify in about:config on your build.
                f'user_pref("network.proxy.socks_username", {json.dumps(user)});',
                f'user_pref("network.proxy.socks_password", {json.dumps(password)});',
            ]
        elif profile.proxy_mode == "custom":
            assert forwarder_port is not None
            prefs += [
                'user_pref("network.proxy.type", 1);',
                'user_pref("network.proxy.http", "127.0.0.1");',
                f'user_pref("network.proxy.http_port", {forwarder_port});',
                'user_pref("network.proxy.ssl", "127.0.0.1");',
                f'user_pref("network.proxy.ssl_port", {forwarder_port});',
                'user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");',
            ]
        return prefs

    def _write_managed_prefs(self, profile: Profile, prefs: list[str]) -> None:
        user_js = self.browser_dir(profile.name) / "user.js"
        existing = user_js.read_text() if user_js.exists() else ""
        if _MANAGED_START in existing:
            existing = existing.split(_MANAGED_START)[0].rstrip() + "\n"
        block = "\n".join([_MANAGED_START, *prefs, _MANAGED_END, ""])
        user_js.write_text(existing + block)

    def launch(self, name: str, extra_args: list[str] | None = None,
               detach: bool = False) -> subprocess.Popen:
        """Exec the Camoufox binary directly (no Playwright).

        Foreground by default: the launcher supervises the proxy forwarder /
        tor daemon for the browser's lifetime. detach=True is refused for
        custom-proxy profiles because the forwarder would die with us.
        """
        profile = self.get(name)
        if detach and profile.proxy_mode == "custom":
            raise ValueError("detach not supported for custom proxy (forwarder must stay alive)")
        binary = engine_mod.find_camoufox(self.project_root)
        if not binary:
            raise RuntimeError(engine_mod.INSTALL_HINT)

        forwarder: ProxyForwarder | None = None
        tor: TorManager | None = None
        tor_port = 9050
        try:
            if profile.proxy_mode == "custom":
                forwarder = ProxyForwarder(Upstream.parse(profile.proxy_url))
                forwarder.start()
            elif profile.proxy_mode == "tor":
                tor = TorManager(self.home, socks_port=tor_port,
                                 project_root=self.project_root)
                tor.start()
            self._write_managed_prefs(
                profile,
                self._proxy_prefs(profile, forwarder.port if forwarder else None, tor_port))

            config = generate_fingerprint(profile.seed, profile.os_name,
                                          profile.firefox_version)
            config.pop("_meta", None)
            env = {**os.environ, **camou_config_env(config)}
            cmd = [str(binary), "--profile", str(self.browser_dir(name)),
                   "--no-remote", *(extra_args or [])]
            proc = subprocess.Popen(cmd, env=env)
            if detach:
                return proc
            try:
                proc.wait()
            except KeyboardInterrupt:
                proc.terminate()
            return proc
        finally:
            if forwarder:
                forwarder.stop()
            if tor:
                tor.stop()
