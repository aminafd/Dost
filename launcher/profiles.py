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
from .proxy_router import ProxyForwarder, Upstream, parse_proxy_input
from .tor_manager import TorManager, profile_credentials
from .vault import Vault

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
    # Custom mode: scheme://host:port. Credentials live in the encrypted
    # vault (proxy_credential_ref) when a passphrase is available; legacy
    # plaintext credentials in this field are migrated on first load
    # with a passphrase, and kept (with a loud CLI/GUI warning) without.
    proxy_url: str = ""
    proxy_credential_ref: str = ""
    firefox_version: str = "128.0"
    tags: list = field(default_factory=list)
    notes: str = ""
    geo_cache: dict = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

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

    def __init__(self, home: Path | None = None, project_root: Path | None = None,
                 vault_passphrase: str | None = None):
        self.home = Path(home) if home else data_home()
        # Passphrase from argument or $DOST_VAULT_PASSPHRASE. CLI/GUI may
        # prompt and set store.vault_passphrase before operations.
        self.vault_passphrase = (vault_passphrase
                                 or os.environ.get("DOST_VAULT_PASSPHRASE") or None)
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

    # -- vault credentials ----------------------------------------------
    @property
    def vault_path(self) -> Path:
        return self.home / "vault.json"

    def _vault(self) -> Vault | None:
        if not self.vault_passphrase:
            return None
        return Vault(self.vault_path, self.vault_passphrase)

    def _load_secrets(self) -> dict:
        vault = self._vault()
        if vault is None or not self.vault_path.exists():
            return {}
        return vault.load()

    def _save_secret(self, ref: str, username: str, password: str) -> None:
        vault = self._vault()
        if vault is None:
            raise RuntimeError("no vault passphrase available")
        data = self._load_secrets()
        data.setdefault("proxy_credentials", {})[ref] = {
            "username": username, "password": password}
        vault.save(data)

    def _delete_secret(self, ref: str) -> None:
        vault = self._vault()
        if vault is None or not ref:
            return
        data = self._load_secrets()
        if data.get("proxy_credentials", {}).pop(ref, None) is not None:
            vault.save(data)

    def has_plaintext_credentials(self) -> list[str]:
        """Profile names whose proxy password still sits in profiles.json."""
        names = []
        for name, data in self._load_index().items():
            url = data.get("proxy_url", "")
            if "@" in url:
                try:
                    if Upstream.parse(url).password:
                        names.append(name)
                except ValueError:
                    pass
        return names

    def migrate_plaintext_credentials(self) -> list[str]:
        """Move plaintext proxy credentials into the vault. No-op without
        a passphrase (profiles keep working, warning stays). Returns the
        migrated profile names."""
        if not self.vault_passphrase:
            return []
        index = self._load_index()
        migrated = []
        for name, data in index.items():
            url = data.get("proxy_url", "")
            if "@" not in url:
                continue
            try:
                up = Upstream.parse(url)
            except ValueError:
                continue
            if not (up.username or up.password):
                continue
            ref = data.get("proxy_credential_ref") or name
            self._save_secret(ref, up.username, up.password)
            data["proxy_url"] = up.to_url(include_credentials=False)
            data["proxy_credential_ref"] = ref
            migrated.append(name)
        if migrated:
            self._save_index(index)
        return migrated

    def resolve_upstream(self, profile: Profile) -> Upstream:
        """Upstream with credentials re-attached from the vault."""
        up = parse_proxy_input(profile.proxy_url)
        if profile.proxy_credential_ref and not up.username:
            secrets = self._load_secrets().get("proxy_credentials", {})
            cred = secrets.get(profile.proxy_credential_ref)
            if cred is None:
                raise RuntimeError(
                    f"proxy credentials for {profile.name!r} are in the "
                    "vault; set DOST_VAULT_PASSPHRASE or unlock in the GUI")
            up.username = cred.get("username", "")
            up.password = cred.get("password", "")
        return up

    def _store_proxy(self, profile: Profile, proxy_text: str) -> None:
        """Normalize a pasted proxy; encrypt credentials if possible."""
        up = parse_proxy_input(proxy_text)
        if (up.username or up.password) and self.vault_passphrase:
            ref = profile.proxy_credential_ref or profile.name
            self._save_secret(ref, up.username, up.password)
            profile.proxy_credential_ref = ref
            profile.proxy_url = up.to_url(include_credentials=False)
        else:
            profile.proxy_url = up.to_url(include_credentials=True)

    # -- CRUD ----------------------------------------------------------
    def _load_index(self) -> dict:
        if self.index_path.exists():
            return json.loads(self.index_path.read_text())
        return {}

    def _save_index(self, index: dict) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.index_path.write_text(json.dumps(index, indent=2))

    def create(self, name: str, seed: str | None = None, os_name: str | None = None,
               proxy_mode: str = "none", proxy_url: str = "",
               tags: list | None = None, notes: str = "") -> Profile:
        profile = Profile(name=name, seed=seed or name, os_name=os_name,
                          proxy_mode=proxy_mode, proxy_url=proxy_url,
                          tags=list(tags or []), notes=notes)
        if proxy_mode == "custom" and proxy_url:
            self._store_proxy(profile, proxy_url)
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
        self.migrate_plaintext_credentials()
        return Profile.from_dict(self._load_index()[name])

    def list(self) -> list[Profile]:
        self.migrate_plaintext_credentials()
        return [Profile.from_dict(v)
                for _, v in sorted(self._load_index().items())]

    def update(self, name: str, *, os_name=None, proxy_mode=None,
               proxy_url=None, tags=None, notes=None, seed=None) -> Profile:
        index = self._load_index()
        if name not in index:
            raise KeyError(f"no such profile: {name}")
        profile = Profile.from_dict(index[name])
        if os_name is not None:
            profile.os_name = os_name or None
        if seed is not None:
            profile.seed = seed
        if tags is not None:
            profile.tags = list(tags)
        if notes is not None:
            profile.notes = notes
        if proxy_mode is not None:
            profile.proxy_mode = proxy_mode
        if proxy_url is not None:
            if proxy_url:
                self._store_proxy(profile, proxy_url)
                if profile.proxy_mode == "none":
                    profile.proxy_mode = "custom"
            else:
                profile.proxy_url = ""
        profile.validate()
        index[name] = asdict(profile)
        self._save_index(index)
        return profile

    def clone(self, name: str, new_name: str, copy_session: bool = False) -> Profile:
        """Duplicate a profile: fresh fingerprint seed, same proxy/tags/
        notes; optionally copy cookies/session files too."""
        import secrets as _secrets
        source = self.get(name)
        index = self._load_index()
        if new_name in index:
            raise ValueError(f"profile already exists: {new_name}")
        clone = Profile(
            name=new_name, seed=f"{new_name}-{_secrets.token_hex(4)}",
            os_name=source.os_name, proxy_mode=source.proxy_mode,
            proxy_url=source.proxy_url,
            proxy_credential_ref=source.proxy_credential_ref,
            firefox_version=source.firefox_version,
            tags=list(source.tags), notes=source.notes)
        clone.validate()
        # Copy vault credentials under the clone's own ref when unlocked.
        if source.proxy_credential_ref and self.vault_passphrase:
            cred = self._load_secrets().get("proxy_credentials", {}).get(
                source.proxy_credential_ref)
            if cred:
                self._save_secret(new_name, cred.get("username", ""),
                                  cred.get("password", ""))
                clone.proxy_credential_ref = new_name
        browser = self.browser_dir(new_name)
        browser.mkdir(parents=True, exist_ok=False)
        self._seed_template(browser)
        if copy_session:
            src = self.browser_dir(name)
            for fname in ("cookies.sqlite", "sessionstore.jsonlz4",
                          "places.sqlite", "webappsstore.sqlite"):
                if (src / fname).exists():
                    shutil.copy(src / fname, browser / fname)
        index[new_name] = asdict(clone)
        self._save_index(index)
        return clone

    def delete(self, name: str) -> None:
        index = self._load_index()
        if name not in index:
            raise KeyError(f"no such profile: {name}")
        ref = index[name].get("proxy_credential_ref", "")
        del index[name]
        self._save_index(index)
        self._delete_secret(ref)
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
        else:
            # Both tor and custom go through the local ProxyForwarder.
            # For tor, the forwarder (not Firefox) presents the per-profile
            # SOCKS5 credentials to Tor, so IsolateSOCKSAuth circuit
            # isolation does not depend on Firefox honouring
            # network.proxy.socks_username/password prefs (many builds
            # ignore them, which silently shared one circuit). The
            # forwarder sends hostnames to Tor (SOCKS domain address), so
            # DNS still resolves remotely.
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
        head, tail = existing, ""
        if _MANAGED_START in existing:
            head, _, rest = existing.partition(_MANAGED_START)
            if _MANAGED_END in rest:
                # Preserve user prefs written below the managed block.
                tail = rest.split(_MANAGED_END, 1)[1].lstrip("\n")
            head = head.rstrip() + "\n" if head.strip() else ""
        block = "\n".join([_MANAGED_START, *prefs, _MANAGED_END, ""])
        user_js.write_text(head + block + tail)

    def _apply_geoip(self, profile: Profile, config: dict,
                     forwarder_port: int) -> None:
        """Align timezone/locale with exit IP. Never blocks launch."""
        from .geoip import GeoResult, apply_geo, lookup_exit_geo
        try:
            geo = lookup_exit_geo(forwarder_port)
        except Exception as exc:  # network/endpoint failure: proceed
            print(f"warning: GeoIP lookup failed ({exc}); using stored "
                  "fingerprint locale/timezone", file=sys.stderr)
            if profile.geo_cache:
                apply_geo(config, GeoResult.from_dict(profile.geo_cache))
            return
        apply_geo(config, geo)
        profile.geo_cache = geo.to_dict()
        index = self._load_index()
        if profile.name in index:
            index[profile.name]["geo_cache"] = profile.geo_cache
            self._save_index(index)

    def test_proxy(self, name: str, timeout: float = 10.0) -> dict:
        """Start the profile's forwarder (and tor if needed), look up the
        exit IP/geo through it, report latency. Used by GUI/CLI."""
        import time as _time
        from .geoip import lookup_exit_geo
        profile = self.get(name)
        if profile.proxy_mode == "none":
            raise ValueError("profile has no proxy to test")
        forwarder = None
        tor = None
        try:
            if profile.proxy_mode == "custom":
                forwarder = ProxyForwarder(self.resolve_upstream(profile))
            else:
                tor = TorManager(self.home, socks_port=9050,
                                 project_root=self.project_root)
                tor.start()
                user, password = profile_credentials(profile.name)
                forwarder = ProxyForwarder(Upstream(
                    "socks5", "127.0.0.1", 9050, user, password))
            forwarder.start()
            started = _time.monotonic()
            geo = lookup_exit_geo(forwarder.port, timeout=timeout)
            latency_ms = round((_time.monotonic() - started) * 1000)
            return {**geo.to_dict(), "latency_ms": latency_ms,
                    "proxy_mode": profile.proxy_mode}
        finally:
            if forwarder:
                forwarder.stop()
            if tor:
                tor.stop()

    def launch(self, name: str, extra_args: list[str] | None = None,
               detach: bool = False, on_started=None,
               geoip: bool = True) -> subprocess.Popen:
        """Exec the Camoufox binary directly (no Playwright).

        Foreground by default: the launcher supervises the proxy forwarder /
        tor daemon for the browser's lifetime. detach=True is refused for
        tor and custom-proxy profiles: both depend on helpers (tor daemon
        and/or the local forwarder) owned by this process, and the finally
        block below would kill them the moment launch() returned, leaving
        the detached browser with a dead proxy. Detach is only safe for
        proxy_mode="none".
        on_started(proc), if given, runs immediately after the browser
        process starts (before waiting), e.g. to register hibernation.
        """
        profile = self.get(name)
        if detach and profile.proxy_mode in ("custom", "tor"):
            raise ValueError(
                f"detach not supported for {profile.proxy_mode} proxy "
                "(tor/forwarder must stay alive under launcher supervision)")
        binary = engine_mod.find_camoufox(self.project_root)
        if not binary and os.environ.get("DOST_AUTO_SETUP", "1") != "0":
            # First launch: offer setup by doing it, not a dead error.
            from .setup import ensure_engine
            binary = ensure_engine(self.project_root)
        if not binary:
            raise RuntimeError(engine_mod.INSTALL_HINT)

        forwarder: ProxyForwarder | None = None
        tor: TorManager | None = None
        tor_port = 9050
        try:
            if profile.proxy_mode == "custom":
                forwarder = ProxyForwarder(self.resolve_upstream(profile))
                forwarder.start()
            elif profile.proxy_mode == "tor":
                tor = TorManager(self.home, socks_port=tor_port,
                                 project_root=self.project_root)
                tor.start()
                user, password = profile_credentials(profile.name)
                forwarder = ProxyForwarder(Upstream(
                    "socks5", "127.0.0.1", tor_port, user, password))
                forwarder.start()
            self._write_managed_prefs(
                profile,
                self._proxy_prefs(profile, forwarder.port if forwarder else None, tor_port))

            config = generate_fingerprint(profile.seed, profile.os_name,
                                          profile.firefox_version)
            config.pop("_meta", None)
            if geoip and forwarder is not None and \
                    os.environ.get("DOST_GEOIP", "1") != "0":
                self._apply_geoip(profile, config, forwarder.port)
            env = {**os.environ, **camou_config_env(config)}
            cmd = [str(binary), "--profile", str(self.browser_dir(name)),
                   "--no-remote", *(extra_args or [])]
            # New session/process group on POSIX so hibernation can
            # SIGSTOP the whole browser tree (content/GPU children),
            # not just the main PID. Windows has no equivalent here.
            proc = subprocess.Popen(cmd, env=env,
                                    start_new_session=(os.name == "posix"))
            if on_started is not None:
                on_started(proc)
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
