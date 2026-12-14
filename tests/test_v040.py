"""v0.4: feature settings, index locking, receipts, split tunneling,
automation API."""
import json
import os
import socket
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from launcher import receipts as receipts_mod
from launcher.automation import Supervisor, make_server
from launcher.cli import main as cli_main
from launcher.gui import settings_dialog_rows
from launcher.profiles import ProfileStore
from launcher.proxy_router import ProxyForwarder, Upstream, split_route_for
from launcher.settings import FEATURES, SettingsStore


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SettingsTests(unittest.TestCase):
    def test_defaults_and_persistence(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            st = SettingsStore(home)
            self.assertFalse(st.get("automation_api"))
            self.assertFalse(st.get("split_tunneling"))
            self.assertTrue(st.get("launch_receipts"))
            self.assertTrue(st.get("kill_switch"))
            st.set("automation_api", True)
            self.assertTrue(SettingsStore(home).get("automation_api"))
            self.assertTrue((home / "settings.json").exists())

    def test_env_override_wins(self):
        with TemporaryDirectory() as td:
            st = SettingsStore(Path(td))
            st.set("split_tunneling", True)
            with mock.patch.dict(os.environ,
                                 {"DOST_FEATURE_SPLIT_TUNNELING": "0"}):
                self.assertFalse(st.get("split_tunneling"))
            with mock.patch.dict(os.environ,
                                 {"DOST_FEATURE_AUTOMATION_API": "1"}):
                self.assertTrue(st.get("automation_api"))

    def test_unknown_feature_rejected(self):
        with TemporaryDirectory() as td:
            st = SettingsStore(Path(td))
            with self.assertRaises(KeyError):
                st.get("nope")
            with self.assertRaises(KeyError):
                st.set("nope", True)

    def test_cli_settings_and_gui_rows(self):
        with TemporaryDirectory() as td:
            self.assertEqual(cli_main(["--home", td, "settings", "set",
                                       "split_tunneling", "on"]), 0)
            self.assertTrue(SettingsStore(Path(td)).get("split_tunneling"))
            rows = settings_dialog_rows(SettingsStore(Path(td)).describe())
            self.assertEqual({r["name"] for r in rows}, set(FEATURES))

    def test_kill_switch_setting_is_new_profile_default(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            SettingsStore(home).set("kill_switch", False)
            store = ProfileStore(home=home)
            self.assertFalse(store.create("a").kill_switch)
            self.assertTrue(store.create("b", kill_switch=True).kill_switch)


class IndexLockTests(unittest.TestCase):
    def test_concurrent_creates_lose_nothing(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            errors = []

            def create(i):
                try:
                    ProfileStore(home=home).create(f"p{i}")
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=create, args=(i,))
                       for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            names = {p.name for p in ProfileStore(home=home).list()}
            self.assertEqual(names, {f"p{i}" for i in range(12)})

    def test_concurrent_updates_lose_nothing(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            store = ProfileStore(home=home)
            for i in range(6):
                store.create(f"p{i}")

            def update(i):
                ProfileStore(home=home).update(f"p{i}", notes=f"n{i}")

            threads = [threading.Thread(target=update, args=(i,))
                       for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            notes = {p.name: p.notes for p in store.list()}
            self.assertEqual(notes, {f"p{i}": f"n{i}" for i in range(6)})


class ReceiptTests(unittest.TestCase):
    def test_chain_verify_and_tamper_detection(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            receipts_mod.append_receipt(home, "work", "launch_started",
                                        {"pid": 1, "seed": "SECRET",
                                         "proxy_url": "http://u:p@h:1"})
            receipts_mod.append_receipt(home, "work", "launch_exit",
                                        {"returncode": 0})
            result = receipts_mod.verify_chain(home, "work")
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["entries"], 2)
            raw = receipts_mod.receipts_path(home, "work").read_text()
            self.assertNotIn("SECRET", raw)  # forbidden keys stripped
            self.assertNotIn("u:p@", raw)
            # Tamper with history -> chain breaks.
            lines = raw.splitlines()
            entry = json.loads(lines[0])
            entry["pid"] = 999
            lines[0] = json.dumps(entry)
            receipts_mod.receipts_path(home, "work").write_text(
                "\n".join(lines) + "\n")
            self.assertFalse(receipts_mod.verify_chain(home, "work")["ok"])

    def test_feature_off_writes_nothing_and_export(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            SettingsStore(home).set("launch_receipts", False)
            self.assertIsNone(receipts_mod.append_receipt(
                home, "work", "launch_started"))
            self.assertFalse(
                receipts_mod.receipts_path(home, "work").exists())
            SettingsStore(home).set("launch_receipts", True)
            receipts_mod.append_receipt(home, "work", "launch_started")
            dest = Path(td) / "out.jsonl"
            receipts_mod.export_receipts(home, "work", dest)
            self.assertTrue(dest.exists())
            self.assertEqual(cli_main(["--home", td, "receipts", "work",
                                       "--verify"]), 0)


class _DummyUpstream:
    """HTTP proxy dummy: answers CONNECT + plain requests with a tag."""

    def __init__(self, tag):
        self.tag = tag
        self.seen = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            self.seen.append(data.split(b"\r\n")[0].decode("iso-8859-1"))
            body = self.tag.encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                         + str(len(body)).encode()
                         + b"\r\nConnection: close\r\n\r\n" + body)
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self):
        self.sock.close()


def _via_forwarder(port, url):
    req = urllib.request.Request(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": f"http://127.0.0.1:{port}"}))
    with opener.open(req, timeout=10) as resp:
        return resp.read().decode()


class SplitTunnelingTests(unittest.TestCase):
    def test_pattern_matching(self):
        rules = [{"pattern": "bank.com", "route": "direct"},
                 {"pattern": "*.shop.example", "route": "proxy"},
                 {"pattern": "forum", "route": "tor"}]
        self.assertEqual(split_route_for("bank.com", rules), "direct")
        self.assertEqual(split_route_for("www.bank.com", rules), "direct")
        self.assertEqual(split_route_for("a.shop.example", rules), "proxy")
        self.assertIsNone(split_route_for("shop.example", rules))
        self.assertEqual(split_route_for("myforum.net", rules), "tor")
        self.assertIsNone(split_route_for("other.com", rules))

    def test_forwarder_picks_upstream_per_host(self):
        default_up = _DummyUpstream("default")
        proxy_up = _DummyUpstream("proxy-route")
        origin = _DummyUpstream("direct-origin")
        try:
            fwd = ProxyForwarder(
                Upstream("http", "127.0.0.1", default_up.port),
                split_rules=[{"pattern": "127.0.0.1", "route": "direct"},
                             {"pattern": "shop.test", "route": "proxy"}],
                split_routes={
                    "direct": None,
                    "proxy": Upstream("http", "127.0.0.1", proxy_up.port),
                })
            fwd.start()
            try:
                # direct route: reaches the origin itself
                self.assertEqual(
                    _via_forwarder(fwd.port,
                                   f"http://127.0.0.1:{origin.port}/x"),
                    "direct-origin")
                # proxy route: dummy proxy answers
                self.assertEqual(
                    _via_forwarder(fwd.port, "http://shop.test/x"),
                    "proxy-route")
                # no rule: profile default upstream
                self.assertEqual(
                    _via_forwarder(fwd.port, "http://other.test/x"),
                    "default")
            finally:
                fwd.stop()
        finally:
            for d in (default_up, proxy_up, origin):
                d.stop()

    def test_split_rules_persist_and_cli(self):
        with TemporaryDirectory() as td:
            store = ProfileStore(home=Path(td))
            store.create("work", proxy_mode="custom",
                         proxy_url="127.0.0.1:8080")
            self.assertEqual(cli_main(
                ["--home", td, "profile", "split", "work", "add",
                 "bank.com", "direct"]), 0)
            self.assertEqual(store.get("work").split_rules,
                             [{"pattern": "bank.com", "route": "direct"}])
            self.assertEqual(cli_main(
                ["--home", td, "profile", "split", "work", "clear"]), 0)
            self.assertEqual(store.get("work").split_rules, [])

    def test_split_inactive_when_feature_off(self):
        with TemporaryDirectory() as td:
            home = Path(td)
            store = ProfileStore(home=home)
            store.create("work")  # proxy none + split rule
            store.update("work", split_rules=[
                {"pattern": "bank.com", "route": "direct"}])
            fwd, tor, _ = store._start_forwarder(store.get("work"))
            self.assertIsNone(fwd)  # feature off: no forwarder at all
            SettingsStore(home).set("split_tunneling", True)
            fwd, tor, _ = store._start_forwarder(store.get("work"))
            try:
                self.assertIsNotNone(fwd)
                self.assertEqual(fwd.split_rules,
                                 [{"pattern": "bank.com",
                                   "route": "direct"}])
            finally:
                fwd.stop()


class AutomationTests(unittest.TestCase):
    def _store(self, td, enable=True):
        home = Path(td)
        if enable:
            SettingsStore(home).set("automation_api", True)
        store = ProfileStore(home=home)
        store.create("work")
        return store

    def test_refuses_when_feature_off_or_no_token(self):
        with TemporaryDirectory() as td:
            store = self._store(td, enable=False)
            with self.assertRaises(RuntimeError):
                make_server(store, 0, "secret")
            SettingsStore(Path(td)).set("automation_api", True)
            with self.assertRaises(ValueError):
                make_server(store, 0, "")
            with self.assertRaises(ValueError):
                make_server(store, 0, "secret", host="0.0.0.0")

    def test_http_auth_and_endpoints(self):
        with TemporaryDirectory() as td:
            store = self._store(td)
            server = make_server(store, 0, "secret-token")
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever,
                             daemon=True).start()
            try:
                def call(method, path, token=None):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}", method=method,
                        data=b"{}" if method == "POST" else None,
                        headers={"Authorization": f"Bearer {token}"}
                        if token else {})
                    try:
                        with urllib.request.urlopen(req, timeout=10) as r:
                            return r.status, json.loads(r.read())
                    except urllib.error.HTTPError as exc:
                        return exc.code, json.loads(exc.read())

                self.assertEqual(call("GET", "/profiles")[0], 401)
                self.assertEqual(call("GET", "/profiles", "wrong")[0], 401)
                code, body = call("GET", "/profiles", "secret-token")
                self.assertEqual(code, 200)
                self.assertEqual(body["profiles"][0]["name"], "work")
                self.assertIsNone(body["profiles"][0]["wsEndpoint"])
                self.assertIn("wsEndpoint_reason", body["profiles"][0])
                code, body = call("GET", "/status", "secret-token")
                self.assertEqual((code, body["ok"]), (200, True))
                code, _ = call("POST", "/profiles/nope/start",
                               "secret-token")
                self.assertEqual(code, 404)
                code, body = call("POST", "/profiles/work/stop",
                                  "secret-token")
                self.assertEqual(code, 200)
                self.assertFalse(body["running"])
            finally:
                server.shutdown()
                server.server_close()

    def test_supervisor_start_stop_with_fake_launch(self):
        with TemporaryDirectory() as td:
            store = self._store(td)
            import subprocess
            import sys
            real_launch = store.launch

            def fake_launch(name, force=False, on_started=None,
                            on_forwarder=None):
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"])
                if on_started:
                    on_started(proc)
                proc.wait()
                return proc

            store.launch = fake_launch
            try:
                sup = Supervisor(store)
                view = sup.start("work")
                self.assertTrue(view["running"])
                self.assertIsNotNone(view["pid"])
                self.assertIsNone(view["wsEndpoint"])
                with self.assertRaises(RuntimeError):
                    sup.start("work")  # already running
                view = sup.stop("work")
                self.assertFalse(view["running"])
            finally:
                store.launch = real_launch


if __name__ == "__main__":
    unittest.main()
