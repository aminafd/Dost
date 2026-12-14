"""Spawn and monitor a local Tor daemon.

Per-profile circuit isolation: Tor's IsolateSOCKSAuth gives each distinct
SOCKS username/password pair its own circuit (and usually exit IP). Each
profile gets a stable dummy credential pair, so profiles do not share
circuits through the one local daemon.

Honesty note: this is NOT Tor Browser. Camoufox + Tor SOCKS does not give
Tor Browser's fingerprinting uniformity, stream isolation for all
subresources, or first-party isolation. For high-risk use, use Tor Browser.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

INSTALL_HINT = (
    "tor binary not found. Run `dost setup` to download a checksum-verified "
    "Tor Expert Bundle into ~/.dost/tor-bundle, install tor yourself "
    "(Debian/Ubuntu: `sudo apt install tor`, macOS: `brew install tor`), "
    "or place a tor binary at ./engine/tor/ next to this project."
)


def find_tor(project_root: Path | None = None,
             home: Path | None = None) -> str | None:
    found = shutil.which("tor")
    if found:
        return found
    candidates = []
    if home:
        candidates += [Path(home) / "tor-bundle" / "tor" / "tor",
                       Path(home) / "tor-bundle" / "tor" / "tor.exe"]
    if project_root:
        candidates += [project_root / "engine" / "tor" / "tor",
                       project_root / "engine" / "tor" / "tor.exe"]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def profile_credentials(profile_name: str) -> tuple[str, str]:
    """Stable dummy SOCKS credentials; distinct per profile => distinct
    Tor circuit under IsolateSOCKSAuth."""
    digest = hashlib.sha256(f"tor-isolate:{profile_name}".encode()).hexdigest()
    return f"profile-{profile_name}", digest[:24]


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def tor_proxy_args(upstream) -> list[str]:
    """Tor config args to egress through a custom proxy BEFORE entering
    Tor (proxy_then_tor chaining): the ISP/local network sees only the
    proxy connection; the proxy sees a Tor entry connection. This is
    done by Tor itself (--Socks5Proxy/--HTTPSProxy) because a remote
    proxy cannot reach the local Tor daemon -- chaining at the
    forwarder level in this direction is impossible."""
    if upstream is None:
        return []
    if upstream.scheme == "socks5":
        args = ["--Socks5Proxy", f"{upstream.host}:{upstream.port}"]
        if upstream.username:
            args += ["--Socks5ProxyUsername", upstream.username,
                     "--Socks5ProxyPassword", upstream.password]
        return args
    args = ["--HTTPSProxy", f"{upstream.host}:{upstream.port}"]
    if upstream.username:
        args += ["--HTTPSProxyAuthenticator",
                 f"{upstream.username}:{upstream.password}"]
    return args


class TorManager:
    def __init__(self, data_dir: Path, socks_port: int = 9050,
                 project_root: Path | None = None, upstream_proxy=None,
                 data_subdir: str = "tor"):
        self.data_dir = Path(data_dir)
        self.socks_port = socks_port
        self.project_root = project_root
        self.upstream_proxy = upstream_proxy
        self.data_subdir = data_subdir
        self.process: subprocess.Popen | None = None
        self.log_path = self.data_dir / "tor.log"

    def status(self) -> dict:
        return {"binary": find_tor(self.project_root, self.data_dir),
                "socks_port": self.socks_port,
                "listening": _port_open(self.socks_port),
                "managed_pid": self.process.pid if self.process and self.process.poll() is None else None}

    def start(self, timeout: float = 60.0) -> dict:
        if _port_open(self.socks_port):
            return {**self.status(), "note": "already listening (not started by us)"}
        binary = find_tor(self.project_root, self.data_dir)
        if not binary and os.environ.get("DOST_AUTO_SETUP", "1") != "0":
            # First tor use: fetch the verified Expert Bundle instead of
            # dead-ending (zero-setup). DOST_AUTO_SETUP=0 disables.
            from .setup import download_tor
            binary = str(download_tor(self.data_dir))
        if not binary:
            raise RuntimeError(INSTALL_HINT)
        tor_data = self.data_dir / self.data_subdir
        tor_data.mkdir(parents=True, exist_ok=True)
        self.log_path = self.data_dir / "tor.log"
        log_file = open(self.log_path, "ab")
        # Expert Bundle ships libevent/libssl beside the binary; the
        # loader only finds them via LD_LIBRARY_PATH (Linux) /
        # DYLD_LIBRARY_PATH (macOS). Windows searches the exe dir.
        env = dict(os.environ)
        lib_dir = str(Path(binary).resolve().parent)
        for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            env[var] = lib_dir + (os.pathsep + env[var] if env.get(var) else "")
        try:
            self.process = subprocess.Popen(
                [binary, "--SocksPort", f"{self.socks_port} IsolateSOCKSAuth",
                 "--DataDirectory", str(tor_data),
                 *tor_proxy_args(self.upstream_proxy),
                 "--Log", "notice stderr"],
                stdout=log_file, stderr=log_file, env=env)
        finally:
            log_file.close()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if _port_open(self.socks_port):
                return self.status()
            if self.process.poll() is not None:
                code = self.process.returncode
                self.process = None
                raise RuntimeError(
                    f"tor exited early with code {code}; log tail:\n{self._log_tail()}")
            time.sleep(0.5)
        # Timed out: never leave an orphan tor behind.
        self.stop()
        raise RuntimeError(
            "tor did not open its SOCKS port in time; check network/firewall. "
            f"Log tail:\n{self._log_tail()}")

    def _log_tail(self, lines: int = 20) -> str:
        try:
            text = self.log_path.read_text(errors="replace")
        except (OSError, AttributeError):
            return "(no tor log)"
        return "\n".join(text.splitlines()[-lines:]) or "(empty tor log)"

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None
