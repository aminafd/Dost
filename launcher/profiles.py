"""Isolated browser profiles: metadata, template seeding, launch."""
from __future__ import annotations

import contextlib
import json
import os
import threading
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import engine as engine_mod
from .fingerprint import camou_config_env, generate_fingerprint
from .proxy_router import (SPLIT_ROUTES, ProxyForwarder, Upstream,
                           parse_proxy_input)
from .settings import SettingsStore
from .tor_manager import TorManager, profile_credentials
from .vault import Vault

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
PROXY_MODES = ("none", "tor", "custom", "tor_then_proxy", "proxy_then_tor")
# Modes that need a custom proxy_url as well as Tor:
CHAIN_MODES = ("tor_then_proxy", "proxy_then_tor")
PROXIED_MODES = ("tor", "custom") + CHAIN_MODES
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
    # Kill switch (v0.3): pre-flight leak gate + mid-session forwarder
    # block on upstream drop. Default ON for proxied profiles; the
    # gate can be overridden per launch with --force.
    kill_switch: bool = True
    # Per-site split tunneling rules (v0.4): [{"pattern": "bank.com",
    # "route": "direct"|"tor"|"proxy"}]. Only applied when the
    # split_tunneling feature is ON in settings.
    split_rules: list = field(default_factory=list)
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
        if self.proxy_mode in ("custom",) + CHAIN_MODES and not self.proxy_url:
            raise ValueError(f"{self.proxy_mode} proxy mode needs proxy_url")
        for rule in self.split_rules or []:
            if not isinstance(rule, dict) or not rule.get("pattern"):
                raise ValueError("split rule needs a pattern")
            if rule.get("route") not in SPLIT_ROUTES:
                raise ValueError(f"split route must be one of {SPLIT_ROUTES}")


_INDEX_LOCKS: dict[str, threading.RLock] = {}
_INDEX_LOCKS_GUARD = threading.Lock()
_LOCK_STATE = threading.local()


def _index_thread_lock(path: Path) -> threading.RLock:
    key = str(Path(path).resolve())
    with _INDEX_LOCKS_GUARD:
        return _INDEX_LOCKS.setdefault(key, threading.RLock())


@contextlib.contextmanager
def _file_lock(lock_path: Path):
    """Cross-process exclusive lock (fcntl / msvcrt), best-effort on
    exotic platforms. Re-entrant per thread via _LOCK_STATE depth so
    nested store calls (get -> migrate) cannot self-deadlock."""
    depth = getattr(_LOCK_STATE, "depth", 0)
    if depth:
        _LOCK_STATE.depth = depth + 1
        try:
            yield
        finally:
            _LOCK_STATE.depth = depth
        return
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass  # thread lock still applies; never crash on locking
        _LOCK_STATE.depth = 1
        try:
            yield
        finally:
            _LOCK_STATE.depth = 0
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
    finally:
        fh.close()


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
        # Never wipe a secret another profile still references (e.g.
        # legacy clones that shared a ref before v0.3 blocked that).
        for data in self._load_index().values():
            if data.get("proxy_credential_ref") == ref:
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
        with self._locked_index():
            return self._migrate_locked()

    def _migrate_locked(self) -> list[str]:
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
            if not (up.username or up.password):
                profile.proxy_credential_ref = ""

    # -- CRUD ----------------------------------------------------------
    @contextlib.contextmanager
    def _locked_index(self):
        """Hold thread + file lock across a load-modify-save cycle so
        GUI + CLI (or two dialogs) cannot silently lose a profile.
        Every mutating method runs inside this."""
        with _index_thread_lock(self.index_path):
            with _file_lock(self.home / "profiles.json.lock"):
                yield

    def _load_index(self) -> dict:
        if self.index_path.exists():
            return json.loads(self.index_path.read_text(encoding="utf-8"))
        return {}

    def _save_index(self, index: dict) -> None:
        # Atomic replace: a crash mid-write never truncates the index.
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(index, indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def create(self, name: str, seed: str | None = None, os_name: str | None = None,
               proxy_mode: str = "none", proxy_url: str = "",
               tags: list | None = None, notes: str = "",
               kill_switch: bool | None = None) -> Profile:
        if kill_switch is None:
            kill_switch = SettingsStore(self.home).get("kill_switch")
        profile = Profile(name=name, seed=seed or name, os_name=os_name,
                          proxy_mode=proxy_mode, proxy_url=proxy_url,
                          tags=list(tags or []), notes=notes,
                          kill_switch=kill_switch)
        if proxy_mode in ("custom",) + CHAIN_MODES and proxy_url:
            self._store_proxy(profile, proxy_url)
        profile.validate()
        with self._locked_index():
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
               proxy_url=None, tags=None, notes=None, seed=None,
               kill_switch=None, split_rules=None) -> Profile:
        with self._locked_index():
            return self._update_locked(
                name, os_name=os_name, proxy_mode=proxy_mode,
                proxy_url=proxy_url, tags=tags, notes=notes, seed=seed,
                kill_switch=kill_switch, split_rules=split_rules)

    def _update_locked(self, name: str, *, os_name=None, proxy_mode=None,
                       proxy_url=None, tags=None, notes=None, seed=None,
                       kill_switch=None, split_rules=None) -> Profile:
        index = self._load_index()
        if name not in index:
            raise KeyError(f"no such profile: {name}")
        profile = Profile.from_dict(index[name])
        old_ref = profile.proxy_credential_ref
        if kill_switch is not None:
            profile.kill_switch = bool(kill_switch)
        if split_rules is not None:
            profile.split_rules = [dict(r) for r in split_rules]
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
                profile.proxy_credential_ref = ""
        if profile.proxy_mode in ("none", "tor"):
            # Switching away from a custom proxy: drop its URL and do
            # not leave an orphaned vault secret behind.
            profile.proxy_url = ""
            profile.proxy_credential_ref = ""
        profile.validate()
        index[name] = asdict(profile)
        self._save_index(index)
        if old_ref and old_ref != profile.proxy_credential_ref:
            self._delete_secret(old_ref)  # refcount-guarded
        return profile

    def clone(self, name: str, new_name: str, copy_session: bool = False) -> Profile:
        """Duplicate a profile: fresh fingerprint seed, same proxy/tags/
        notes; optionally copy cookies/session files too."""
        import secrets as _secrets
        source = self.get(name)
        with self._locked_index():
            return self._clone_locked(source, name, new_name, copy_session)

    def _clone_locked(self, source, name, new_name, copy_session):
        import secrets as _secrets
        index = self._load_index()
        if new_name in index:
            raise ValueError(f"profile already exists: {new_name}")
        if source.proxy_credential_ref and not self.vault_passphrase:
            # Sharing the ref would mean deleting either profile wipes
            # the other's credentials. Block until unlocked so the
            # clone gets its own copied secret.
            raise RuntimeError(
                f"profile {name!r} has vault-encrypted proxy credentials; "
                "unlock the vault (DOST_VAULT_PASSPHRASE / GUI unlock) "
                "before cloning it")
        clone = Profile(
            name=new_name, seed=f"{new_name}-{_secrets.token_hex(4)}",
            os_name=source.os_name, proxy_mode=source.proxy_mode,
            proxy_url=source.proxy_url,
            proxy_credential_ref=source.proxy_credential_ref,
            firefox_version=source.firefox_version,
            tags=list(source.tags), notes=source.notes,
            kill_switch=source.kill_switch,
            split_rules=[dict(r) for r in source.split_rules])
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
        with self._locked_index():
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
        if profile.proxy_mode == "none" and forwarder_port is None:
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

    def _write_managed_prefs(self, profile: Profile, prefs: list[str],
                             browser_dir: Path | None = None) -> None:
        user_js = (browser_dir or self.browser_dir(profile.name)) / "user.js"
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
        with self._locked_index():
            index = self._load_index()
            if profile.name in index:
                index[profile.name]["geo_cache"] = profile.geo_cache
                self._save_index(index)

    # -- forwarder / tor wiring ------------------------------------------
    def _tor_upstream(self, profile: Profile, tor_port: int) -> Upstream:
        user, password = profile_credentials(profile.name)
        return Upstream("socks5", "127.0.0.1", tor_port, user, password)

    def _start_forwarder(self, profile: Profile):
        """Start tor (if the mode needs it) + local forwarder.

        Returns (forwarder_or_None, tor_or_None, tor_port).
        Chaining:
        * tor_then_proxy: forwarder -> Tor (per-profile circuit creds)
          -> custom proxy -> site. ISP sees Tor; site sees the custom
          proxy's clean IP instead of a flagged Tor exit.
        * proxy_then_tor: Tor daemon itself egresses through the
          custom proxy (Tor --Socks5Proxy/--HTTPSProxy), forwarder ->
          Tor -> custom proxy -> Tor network. ISP/local network sees
          only the proxy; the proxy sees a Tor entry connection.
          (Forwarder-level chaining this way is impossible: a remote
          proxy cannot reach the local Tor daemon.)
        A dedicated Tor instance/port/data-dir is used for
        proxy_then_tor so it never clashes with the plain-Tor daemon.
        """
        mode = profile.proxy_mode
        split_active = bool(
            profile.split_rules
            and SettingsStore(self.home).get("split_tunneling"))
        if mode == "none" and not split_active:
            return None, None, 9050
        tor = None
        tor_port = 9050
        upstream = None  # default route; None = direct
        if mode == "none":
            upstream = None
        elif mode == "custom":
            upstream = self.resolve_upstream(profile)
        elif mode == "tor":
            tor = TorManager(self.home, socks_port=tor_port,
                             project_root=self.project_root)
            tor.start()
            upstream = self._tor_upstream(profile, tor_port)
        elif mode == "tor_then_proxy":
            tor = TorManager(self.home, socks_port=tor_port,
                             project_root=self.project_root)
            tor.start()
            upstream = self.resolve_upstream(profile)
            upstream.via = self._tor_upstream(profile, tor_port)
        elif mode == "proxy_then_tor":
            import hashlib as _hashlib
            digest = _hashlib.sha256(
                profile.proxy_url.encode()).hexdigest()[:8]
            tor_port = 10000 + (int(digest, 16) % 20000)
            tor = TorManager(self.home, socks_port=tor_port,
                             project_root=self.project_root,
                             upstream_proxy=self.resolve_upstream(profile),
                             data_subdir=f"tor-proxy-{digest}")
            tor.start()
            upstream = self._tor_upstream(profile, tor_port)
        else:  # pragma: no cover - validate() guards
            raise ValueError(f"unknown proxy_mode {mode!r}")
        split_rules = split_routes = None
        if split_active:
            split_rules = profile.split_rules
            routes_needed = {r.get("route") for r in split_rules}
            split_routes = {"direct": None}
            if "tor" in routes_needed:
                if tor is None:
                    tor = TorManager(self.home, socks_port=tor_port,
                                     project_root=self.project_root)
                    tor.start()
                split_routes["tor"] = self._tor_upstream(profile, tor_port)
            if "proxy" in routes_needed:
                if not profile.proxy_url:
                    raise ValueError(
                        "split rule routes via 'proxy' but the profile "
                        "has no custom proxy_url")
                proxy_up = self.resolve_upstream(profile)
                if mode == "tor_then_proxy":
                    proxy_up.via = self._tor_upstream(profile, tor_port)
                split_routes["proxy"] = proxy_up
        forwarder = ProxyForwarder(
            upstream, kill_switch=profile.kill_switch,
            split_rules=split_rules, split_routes=split_routes)
        forwarder.start()
        return forwarder, tor, tor_port

    def test_proxy(self, name: str, timeout: float = 30.0) -> dict:
        """Start the profile's forwarder (and tor if needed), look up the
        exit IP/geo through it, report latency. Used by GUI/CLI."""
        import time as _time
        from .geoip import lookup_exit_geo
        profile = self.get(name)
        if profile.proxy_mode == "none":
            raise ValueError("profile has no proxy to test")
        forwarder = tor = None
        try:
            forwarder, tor, _port = self._start_forwarder(profile)
            started = _time.monotonic()
            try:
                geo = lookup_exit_geo(forwarder.port, timeout=timeout)
            except (TimeoutError, OSError):
                # Tor's first circuit can exceed one lookup window;
                # retry once on the now-warm circuit.
                geo = lookup_exit_geo(forwarder.port, timeout=timeout)
            latency_ms = round((_time.monotonic() - started) * 1000)
            return {**geo.to_dict(), "latency_ms": latency_ms,
                    "proxy_mode": profile.proxy_mode}
        finally:
            if forwarder:
                forwarder.stop()
            if tor:
                tor.stop()

    def kill_switch_gate(self, profile: Profile, forwarder_port: int,
                         config: dict, geoip_enabled: bool = True,
                         exit_lookup=None, direct_lookup=None) -> dict:
        """Pre-flight leak gate. Returns a report dict; raises
        RuntimeError (launch blocked) on hard failures:
        * exit-IP lookup through the forwarder fails, or
        * exit IP equals the direct (real) IP, or
        * GeoIP timezone will not match the fingerprint timezone
          (only possible when GeoIP alignment is disabled).
        A failed DIRECT lookup is a warning, not a block: a machine
        whose direct route is firewalled must not be locked out of
        its proxied profiles. DNS-remote is verified by construction
        (hostnames go to the proxy/Tor; the forwarder never resolves
        locally) and recorded in the report.
        """
        from .geoip import lookup_direct_geo, lookup_exit_geo
        exit_lookup = exit_lookup or lookup_exit_geo
        direct_lookup = direct_lookup or lookup_direct_geo
        report = {"profile": profile.name, "checks": [], "warnings": []}
        try:
            try:
                geo = exit_lookup(forwarder_port)
            except Exception:
                # Slow first Tor circuit: retry once on the warm
                # circuit (same tolerance as test_proxy) instead of
                # falsely blocking the launch.
                geo = exit_lookup(forwarder_port)
        except Exception as exc:
            raise RuntimeError(
                f"kill switch: exit-IP check through the proxy failed "
                f"({exc}); launch blocked. Fix the proxy/Tor or relaunch "
                "with --force to override.") from exc
        report["exit_ip"] = geo.ip
        report["checks"].append(f"exit IP {geo.ip} via {profile.proxy_mode}")
        try:
            direct = direct_lookup()
            report["direct_ip"] = direct.ip
            if direct.ip and geo.ip and direct.ip == geo.ip:
                raise RuntimeError(
                    f"kill switch: exit IP {geo.ip} equals your real IP; "
                    "the proxy is not hiding you. Launch blocked "
                    "(--force overrides).")
            report["checks"].append(f"real IP {direct.ip} differs from exit")
        except RuntimeError:
            raise
        except Exception as exc:
            report["warnings"].append(
                f"direct-IP lookup failed ({exc}); distinctness unverified")
        if geo.timezone:
            if geoip_enabled:
                report["checks"].append(
                    f"timezone will align to {geo.timezone} ({geo.country})")
            elif config.get("timezone") != geo.timezone:
                raise RuntimeError(
                    f"kill switch: fingerprint timezone "
                    f"{config.get('timezone')} != exit timezone "
                    f"{geo.timezone} and GeoIP alignment is disabled. "
                    "Launch blocked (--force or enable GeoIP).")
        report["checks"].append(
            "DNS remote by construction (hostnames sent to proxy/Tor)")
        report["geo"] = geo
        return report

    def stealth_score(self, name: str) -> dict:
        """Live Stealth Score for a profile (see stealth.py)."""
        import time as _time
        from .geoip import GeoResult, apply_geo, lookup_direct_geo, lookup_exit_geo
        from .stealth import compute_score
        profile = self.get(name)
        config = generate_fingerprint(profile.seed, profile.os_name,
                                      profile.firefox_version)
        config.pop("_meta", None)
        exit_geo, latency_ms, direct_ip = None, None, ""
        forwarder = tor = None
        try:
            if profile.proxy_mode != "none":
                forwarder, tor, _ = self._start_forwarder(profile)
                started = _time.monotonic()
                try:
                    exit_geo = lookup_exit_geo(forwarder.port)
                    latency_ms = (_time.monotonic() - started) * 1000
                    apply_geo(config, exit_geo)
                except Exception:
                    exit_geo = None
            try:
                direct = lookup_direct_geo()
                direct_ip = direct.ip
                if exit_geo is None and profile.proxy_mode == "none":
                    exit_geo = direct
            except Exception:
                direct_ip = ""
        finally:
            if forwarder:
                forwarder.stop()
            if tor:
                tor.stop()
        user_js = self.browser_dir(name) / "user.js"
        webrtc_off = True
        if user_js.exists():
            webrtc_off = "media.peerconnection.enabled" in user_js.read_text()
        result = compute_score(proxy_mode=profile.proxy_mode,
                               exit_geo=exit_geo, direct_ip=direct_ip,
                               latency_ms=latency_ms, config=config,
                               webrtc_disabled=webrtc_off)
        result["profile"] = name
        result["proxy_mode"] = profile.proxy_mode
        return result

    def launch(self, name: str, extra_args: list[str] | None = None,
               detach: bool = False, on_started=None,
               geoip: bool = True, force: bool = False,
               on_forwarder=None) -> subprocess.Popen:
        """Exec the Camoufox binary directly (no Playwright).

        Foreground by default: the launcher supervises the proxy forwarder /
        tor daemon for the browser's lifetime. detach=True is refused for
        proxied profiles: they depend on helpers (tor daemon and/or the
        local forwarder) owned by this process, and the finally block
        would kill them the moment launch() returned, leaving the
        detached browser with a dead proxy. Detach is only safe for
        proxy_mode="none".
        on_started(proc), if given, runs immediately after the browser
        process starts (before waiting), e.g. to register hibernation.
        Kill switch: proxied profiles with kill_switch=True run the
        pre-flight leak gate before the browser opens (force=True /
        --force overrides); mid-session the forwarder blocks outbound
        (503) if the upstream drops instead of failing open.
        """
        profile = self.get(name)
        return self._launch_profile(
            profile, self.browser_dir(name), extra_args=extra_args,
            detach=detach, on_started=on_started, geoip=geoip, force=force,
            on_forwarder=on_forwarder)

    def launch_burner(self, proxy_mode: str = "tor", proxy_url: str = "",
                      os_name: str | None = None,
                      extra_args: list[str] | None = None,
                      force: bool = False) -> subprocess.Popen:
        """One-click burner: fresh fingerprint seed, fresh Tor circuit
        credentials (or chosen proxy), temporary profile directory,
        never registered in profiles.json. On exit the temp directory
        is overwritten best-effort and deleted (zero-trace)."""
        import secrets as _secrets
        import tempfile
        if proxy_mode not in PROXY_MODES:
            raise ValueError(f"proxy_mode must be one of {PROXY_MODES}")
        name = f"burner-{_secrets.token_hex(4)}"
        profile = Profile(name=name, seed=_secrets.token_hex(16),
                          os_name=os_name, proxy_mode=proxy_mode,
                          proxy_url=proxy_url, kill_switch=True)
        if proxy_mode in ("custom",) + CHAIN_MODES and proxy_url:
            # Plaintext only in memory / temp dir; never persisted.
            profile.proxy_url = parse_proxy_input(proxy_url).to_url()
        profile.validate()
        tmp_root = Path(tempfile.mkdtemp(prefix="dost-burner-",
                                         dir=str(self.home) if self.home.exists() else None))
        browser = tmp_root / "browser"
        browser.mkdir(parents=True)
        self._seed_template(browser)
        try:
            return self._launch_profile(
                profile, browser, extra_args=extra_args, detach=False,
                geoip=True, force=force)
        finally:
            _shred_tree(tmp_root)

    def _launch_profile(self, profile: Profile, browser_dir: Path,
                        extra_args=None, detach: bool = False,
                        on_started=None, geoip: bool = True,
                        force: bool = False,
                        on_forwarder=None) -> subprocess.Popen:
        name = profile.name
        if detach and profile.proxy_mode in PROXIED_MODES:
            raise ValueError(
                f"detach not supported for {profile.proxy_mode} proxy "
                "(tor/forwarder must stay alive under launcher supervision)")
        binary = engine_mod.find_camoufox(self.project_root, home=self.home)
        if not binary and os.environ.get("DOST_AUTO_SETUP", "1") != "0":
            # First launch: COMPLETE setup (engine + uBlock policies
            # + Tor for tor/chained profiles), not engine only.
            from .setup import run_setup
            needs_tor = profile.proxy_mode in (
                "tor", "tor_then_proxy", "proxy_then_tor")
            result = run_setup(self.home, self.project_root,
                               with_tor=needs_tor)
            binary = Path(result["engine"]) if result.get("engine") else None
        if not binary:
            raise RuntimeError(engine_mod.INSTALL_HINT)

        forwarder: ProxyForwarder | None = None
        tor: TorManager | None = None
        is_burner = profile.name.startswith("burner-")

        def receipt(event, **fields):
            if is_burner:
                return  # zero-trace: burner writes no receipts
            try:
                from . import receipts as receipts_mod
                base = {"proxy_mode": profile.proxy_mode,
                        "seed_hash": receipts_mod.seed_hash(profile.seed),
                        "kill_switch": profile.kill_switch}
                receipts_mod.append_receipt(
                    self.home, profile.name, event, {**base, **fields})
            except Exception:
                pass  # receipts never block a launch

        try:
            forwarder, tor, tor_port = self._start_forwarder(profile)
            if on_forwarder is not None and forwarder is not None:
                on_forwarder(forwarder)
            self._write_managed_prefs(
                profile,
                self._proxy_prefs(profile, forwarder.port if forwarder else None, tor_port),
                browser_dir=browser_dir)

            config = generate_fingerprint(profile.seed, profile.os_name,
                                          profile.firefox_version)
            config.pop("_meta", None)
            geoip_enabled = bool(geoip and forwarder is not None
                                 and os.environ.get("DOST_GEOIP", "1") != "0")
            gate_geo = None
            if (profile.kill_switch and forwarder is not None
                    and forwarder.upstream is not None and not force):
                try:
                    report = self.kill_switch_gate(
                        profile, forwarder.port, config,
                        geoip_enabled=geoip_enabled)
                except RuntimeError as exc:
                    receipt("kill_switch_blocked", detail=str(exc)[:300])
                    raise
                gate_geo = report.get("geo")
                receipt("kill_switch_passed",
                        exit_ip=report.get("exit_ip"),
                        exit_country=getattr(gate_geo, "country", None),
                        exit_timezone=getattr(gate_geo, "timezone", None))
                for warning in report["warnings"]:
                    print(f"kill switch warning: {warning}", file=sys.stderr)
            if geoip_enabled:
                if gate_geo is not None:
                    # Reuse the gate's lookup instead of a second one.
                    from .geoip import apply_geo
                    apply_geo(config, gate_geo)
                    profile.geo_cache = gate_geo.to_dict()
                    with self._locked_index():
                        index = self._load_index()
                        if profile.name in index:
                            index[profile.name]["geo_cache"] = profile.geo_cache
                            self._save_index(index)
                else:
                    self._apply_geoip(profile, config, forwarder.port)
            env = {**os.environ, **camou_config_env(config)}
            cmd = [str(binary), "--profile", str(browser_dir),
                   "--no-remote", *(extra_args or [])]
            # New session/process group on POSIX so hibernation can
            # SIGSTOP the whole browser tree (content/GPU children),
            # not just the main PID. Windows has no equivalent here.
            proc = subprocess.Popen(cmd, env=env,
                                    start_new_session=(os.name == "posix"))
            from . import receipts as _receipts_mod
            receipt("launch_started", pid=proc.pid,
                    forwarder_port=forwarder.port if forwarder else None,
                    split_tunneling=bool(forwarder and forwarder.split_rules),
                    **_receipts_mod.engine_stamp(binary))
            if on_started is not None:
                on_started(proc)
            if detach:
                return proc
            try:
                proc.wait()
            except KeyboardInterrupt:
                proc.terminate()
            receipt("launch_exit", pid=proc.pid,
                    returncode=proc.returncode)
            return proc
        finally:
            if forwarder:
                forwarder.stop()
            if tor:
                tor.stop()


def _shred_tree(root: Path) -> None:
    """Best-effort zero-trace delete: overwrite file contents once,
    then remove the tree. Honest limit: on SSDs/copy-on-write
    filesystems overwrite does not guarantee physical erasure; it
    removes the data from the filesystem namespace and casual
    recovery. Full-disk encryption is the real protection."""
    root = Path(root)
    if not root.exists():
        return
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            if path.is_file() and not path.is_symlink():
                size = path.stat().st_size
                if 0 < size <= 64 * 1024 * 1024:
                    with open(path, "r+b") as fh:
                        fh.write(b"\x00" * size)
                        fh.flush()
                        os.fsync(fh.fileno())
        except OSError:
            continue
    shutil.rmtree(root, ignore_errors=True)
