"""Local automation API (v0.4, gated by automation_api, OFF default).

`dost serve --port 9222 --token <required>` runs a loopback-only,
bearer-token REST supervisor: list profiles, start/stop a profile
through the exact same launch pipeline as a hand launch (forwarder,
Tor circuit credentials, GeoIP, kill switch, receipts), and report
status. Account-free, unlimited profiles, nothing leaves the machine.

Honest wsEndpoint status: Camoufox's Playwright server mode
(`camoufox.server.launch_server` -> `firefox.connect(ws://...)`)
requires the Python camoufox+Playwright packages and, per upstream
docs, "a persistent context cannot be served" -- it serves one
fresh browser instance, not a Dost profile directory. Dost's
zero-setup install is binary-only (no Python packages), so start
returns wsEndpoint: null with the reason, plus pid + forwarder port
so scripts can drive/observe the supervised session today. When a
persistent-context-capable endpoint exists upstream, this is the
one place to wire it.
"""
from __future__ import annotations

import hmac
import importlib.util
import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .profiles import ProfileStore
from .settings import feature_enabled

WS_REASON_PACKAGE = ("Playwright wsEndpoint unavailable: the Python "
                     "camoufox/playwright packages are not installed "
                     "(Dost zero-setup is binary-only)")
WS_REASON_PERSISTENT = ("Playwright wsEndpoint unavailable: upstream "
                        "launch_server cannot serve a persistent "
                        "profile context")


def ws_endpoint_status() -> tuple[None, str]:
    if importlib.util.find_spec("camoufox") is None:
        return None, WS_REASON_PACKAGE
    return None, WS_REASON_PERSISTENT


class Supervisor:
    """Owns automated profile sessions: one supervised launch thread
    per running profile (the launch pipeline supervises Tor/forwarder
    for the browser's lifetime, exactly as foreground launch)."""

    def __init__(self, store: ProfileStore):
        self.store = store
        self._lock = threading.Lock()
        self._sessions: dict[str, dict] = {}

    def _session_view(self, name: str, sess: dict | None) -> dict:
        if not sess:
            return {"name": name, "running": False, "pid": None,
                    "forwarder_port": None, "wsEndpoint": None,
                    "wsEndpoint_reason": ws_endpoint_status()[1]}
        proc = sess.get("proc")
        running = bool(proc and proc.poll() is None)
        return {"name": name, "running": running,
                "pid": proc.pid if proc else None,
                "forwarder_port": sess.get("forwarder_port"),
                "wsEndpoint": None,
                "wsEndpoint_reason": ws_endpoint_status()[1],
                "error": sess.get("error")}

    def list_profiles(self) -> list[dict]:
        with self._lock:
            sessions = dict(self._sessions)
        out = []
        for profile in self.store.list():
            view = self._session_view(profile.name,
                                      sessions.get(profile.name))
            view["proxy_mode"] = profile.proxy_mode
            out.append(view)
        return out

    def status(self) -> dict:
        return {"ok": True, "profiles": self.list_profiles()}

    def start(self, name: str, force: bool = False) -> dict:
        profile = self.store.get(name)  # KeyError -> 404 in handler
        with self._lock:
            existing = self._sessions.get(name)
            if existing and existing.get("proc") \
                    and existing["proc"].poll() is None:
                raise RuntimeError(f"profile {name!r} already running")
            sess: dict = {"proc": None, "forwarder_port": None,
                          "error": None}
            self._sessions[name] = sess
        started = threading.Event()

        def on_started(proc):
            sess["proc"] = proc
            started.set()

        def on_forwarder(forwarder):
            sess["forwarder_port"] = forwarder.port

        def work():
            try:
                self.store.launch(name, force=force,
                                  on_started=on_started,
                                  on_forwarder=on_forwarder)
            except Exception as exc:  # gate block, no engine, ...
                sess["error"] = str(exc)
                started.set()

        thread = threading.Thread(target=work, daemon=True,
                                  name=f"dost-serve-{name}")
        sess["thread"] = thread
        thread.start()
        started.wait(timeout=120)
        if sess.get("error"):
            raise RuntimeError(sess["error"])
        if not sess.get("proc"):
            raise RuntimeError(
                f"profile {name!r} did not start within 120s "
                "(Tor bootstrap / kill-switch gate?)")
        return self._session_view(name, sess)

    def stop(self, name: str) -> dict:
        self.store.get(name)
        with self._lock:
            sess = self._sessions.get(name)
        if not sess or not sess.get("proc") \
                or sess["proc"].poll() is not None:
            return self._session_view(name, sess)
        proc = sess["proc"]
        try:
            if os.name == "posix" and os.getpgid(proc.pid) != os.getpgrp():
                # Browser launches use start_new_session, so its group
                # is its own; never signal our own process group.
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            proc.terminate()
        try:
            proc.wait(timeout=15)
        except Exception:
            proc.kill()
        return self._session_view(name, sess)


def make_server(store: ProfileStore, port: int, token: str,
                host: str = "127.0.0.1") -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("automation API binds loopback only")
    if not token:
        raise ValueError("automation API requires a bearer token "
                         "(--token); refusing to serve without one")
    if not feature_enabled(store.home, "automation_api"):
        raise RuntimeError(
            "automation_api feature is OFF; enable it first: "
            "`dost settings set automation_api on`")
    supervisor = Supervisor(store)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _send(self, code: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization", "")
            presented = header[7:] if header.startswith("Bearer ") else ""
            return hmac.compare_digest(presented, token)

        def _handle(self, method: str):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            parts = [unquote(p) for p in
                     urlsplit(self.path).path.split("/") if p]
            try:
                if method == "GET" and parts == ["profiles"]:
                    return self._send(200, {"profiles":
                                            supervisor.list_profiles()})
                if method == "GET" and parts == ["status"]:
                    return self._send(200, supervisor.status())
                if method == "POST" and len(parts) == 3 \
                        and parts[0] == "profiles" \
                        and parts[2] in ("start", "stop"):
                    length = int(self.headers.get("Content-Length") or 0)
                    payload = {}
                    if length:
                        payload = json.loads(
                            self.rfile.read(length) or b"{}")
                    if parts[2] == "start":
                        result = supervisor.start(
                            parts[1], force=bool(payload.get("force")))
                    else:
                        result = supervisor.stop(parts[1])
                    return self._send(200, result)
                return self._send(404, {"error": "not found"})
            except KeyError as exc:
                return self._send(404, {"error": str(exc)})
            except RuntimeError as exc:
                return self._send(409, {"error": str(exc)})
            except (ValueError, json.JSONDecodeError) as exc:
                return self._send(400, {"error": str(exc)})

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    server = ThreadingHTTPServer((host, port), Handler)
    server.supervisor = supervisor  # for tests / embedding
    return server


def serve(store: ProfileStore, port: int = 9222, token: str = "") -> int:
    server = make_server(store, port, token)
    print(f"dost automation API on http://127.0.0.1:{server.server_address[1]} "
          "(loopback only, bearer token required)")
    print("GET /profiles  GET /status  "
          "POST /profiles/<name>/start|stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
