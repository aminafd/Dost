import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from launcher.fingerprint import camou_config_env, generate_fingerprint
from launcher.hibernation import HibernationManager
from launcher.profiles import ProfileStore
from launcher.proxy_router import ProxyForwarder, Upstream
from launcher.tor_manager import profile_credentials
from launcher.vault import Vault, VaultError, decrypt, encrypt

ROOT = Path(__file__).resolve().parent.parent


class FingerprintTests(unittest.TestCase):
    def test_deterministic(self):
        self.assertEqual(generate_fingerprint("work"), generate_fingerprint("work"))

    def test_different_seeds_differ(self):
        self.assertNotEqual(generate_fingerprint("a"), generate_fingerprint("b"))

    def test_os_consistency(self):
        fp = generate_fingerprint("x", os_name="windows")
        self.assertEqual(fp["navigator.platform"], "Win32")
        self.assertIn("Windows NT", fp["navigator.userAgent"])

    def test_env_chunking_roundtrip(self):
        config = generate_fingerprint("chunky")
        env = camou_config_env(config, chunk_size=64)
        joined = "".join(env[k] for k in sorted((k for k in env if k.startswith("CAMOU_CONFIG_")), key=lambda k: int(k.rsplit("_", 1)[1])))
        self.assertEqual(json.loads(joined), config)
        self.assertTrue(all(len(v) <= 64 for v in env.values()))


class VaultTests(unittest.TestCase):
    def test_roundtrip(self):
        blob = encrypt("correct horse", b"secret metadata")
        self.assertEqual(decrypt("correct horse", blob), b"secret metadata")

    def test_wrong_passphrase_fails(self):
        blob = encrypt("right", b"data")
        with self.assertRaises(VaultError):
            decrypt("wrong", blob)

    def test_tamper_fails(self):
        blob = encrypt("pw", b"data")
        raw = bytearray(base64.b64decode(blob["ciphertext"]))
        raw[0] ^= 1
        blob["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(VaultError):
            decrypt("pw", blob)

    def test_vault_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(Path(tmp) / "vault.json", "pw")
            vault.save({"work": {"seed": "s"}})
            self.assertEqual(vault.load(), {"work": {"seed": "s"}})


class ProfileTests(unittest.TestCase):
    def test_crud_and_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.create("work", proxy_mode="tor")
            self.assertEqual([p.name for p in store.list()], ["work"])
            user_js = store.browser_dir("work") / "user.js"
            self.assertIn("socks_remote_dns", user_js.read_text())
            self.assertTrue((store.browser_dir("work") / "chrome" / "userChrome.css").exists())
            with self.assertRaises(ValueError):
                store.create("work")
            store.delete("work")
            self.assertEqual(store.list(), [])
            self.assertFalse(store.profile_dir("work").exists())

    def test_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            with self.assertRaises(ValueError):
                store.create("bad name!")
            with self.assertRaises(ValueError):
                store.create("ok", proxy_mode="custom")  # missing proxy_url


class TorCredentialTests(unittest.TestCase):
    def test_isolation_naming(self):
        a = profile_credentials("work")
        b = profile_credentials("personal")
        self.assertNotEqual(a, b)
        self.assertEqual(a, profile_credentials("work"))  # stable


class HibernationTests(unittest.TestCase):
    def test_idle_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            hib = HibernationManager(Path(tmp))
            hib.register("old", pid=999999)
            data = json.loads(hib.registry_path.read_text())
            data["old"]["last_active"] -= 3600
            hib.registry_path.write_text(json.dumps(data))
            self.assertEqual(hib.idle_profiles(600), ["old"])
            self.assertEqual(hib.idle_profiles(7200), [])


class ProxyForwarderTests(unittest.TestCase):
    def _dummy_upstream(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        received = {}

        def serve():
            conn, _ = server.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            received["head"] = data.decode("iso-8859-1")
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            conn.close()
            server.close()

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1], received

    def test_http_auth_injection(self):
        upstream_port, received = self._dummy_upstream()
        forwarder = ProxyForwarder(Upstream.parse(f"http://alice:s3cret@127.0.0.1:{upstream_port}"))
        forwarder.start()
        try:
            with socket.create_connection(("127.0.0.1", forwarder.port), timeout=5) as client:
                client.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                response = client.recv(4096)
            self.assertIn(b"200 OK", response)
            expected = "Proxy-Authorization: Basic " + base64.b64encode(b"alice:s3cret").decode()
            self.assertIn(expected, received["head"])
        finally:
            forwarder.stop()

    def test_upstream_parse(self):
        up = Upstream.parse("socks5://u:p@proxy.example:1080")
        self.assertEqual((up.scheme, up.host, up.port, up.username),
                         ("socks5", "proxy.example", 1080, "u"))
        with self.assertRaises(ValueError):
            Upstream.parse("ftp://host:21")


class TemplateTests(unittest.TestCase):
    def test_policies_valid_and_real_keys(self):
        policies = json.loads((ROOT / "distribution" / "policies.json").read_text())["policies"]
        self.assertTrue(policies["DisableTelemetry"])
        ublock = policies["ExtensionSettings"]["uBlock0@raymondhill.net"]
        self.assertEqual(ublock["installation_mode"], "force_installed")
        self.assertIn("addons.mozilla.org", ublock["install_url"])

    def test_user_js_required_prefs(self):
        text = (ROOT / "profile_template" / "user.js").read_text()
        for pref in ("network.proxy.socks_remote_dns", "media.peerconnection.enabled",
                     "dom.battery.enabled", "sidebar.verticalTabs",
                     "browser.tabs.unloadOnLowMemory", "toolkit.telemetry.enabled"):
            self.assertIn(pref, text)


if __name__ == "__main__":
    unittest.main()


class ReviewFixTests(unittest.TestCase):
    """Regression tests for the external v0.1.0 review fixes."""

    def test_detach_refused_for_tor_and_custom(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.create("t", proxy_mode="tor")
            store.create("c", proxy_mode="custom",
                         proxy_url="http://u:p@127.0.0.1:8080")
            for name in ("t", "c"):
                with self.assertRaises(ValueError):
                    store.launch(name, detach=True)

    def test_gui_error_message_bound_before_except_exits(self):
        from launcher.gui import schedule_error
        scheduled = {}

        class FakeRoot:
            def after(self, _ms, fn):
                scheduled["fn"] = fn

        shown = []
        try:
            raise RuntimeError("boom")
        except RuntimeError as exc:
            schedule_error(FakeRoot(), lambda t, m: shown.append((t, m)), str(exc))
        scheduled["fn"]()  # would NameError if it captured exc
        self.assertEqual(shown, [("Launch failed", "boom")])

    def test_upstream_percent_decodes_credentials(self):
        up = Upstream.parse("http://user%40corp:p%3Ass%25@proxy.example:8080")
        self.assertEqual(up.username, "user@corp")
        self.assertEqual(up.password, "p:ss%")

    def test_http_keepalive_auth_injected(self):
        helper = ProxyForwarderTests()
        upstream_port, received = helper._dummy_upstream()
        forwarder = ProxyForwarder(
            Upstream.parse(f"http://alice:s3cret@127.0.0.1:{upstream_port}"))
        forwarder.start()
        try:
            with socket.create_connection(("127.0.0.1", forwarder.port), timeout=5) as client:
                client.sendall(b"GET http://example.com/ HTTP/1.1\r\n"
                               b"Host: example.com\r\nConnection: keep-alive\r\n\r\n")
                self.assertIn(b"200 OK", client.recv(4096))
            # v0.2 keep-alive: auth injected, keep-alive honoured (the
            # old forced Connection: close is gone).
            self.assertIn("Proxy-Authorization: Basic", received["head"])
            self.assertIn("Connection: keep-alive", received["head"])
        finally:
            forwarder.stop()

    def _dummy_socks5(self, auth_ok=True, connect_ok=True):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        seen = {}

        def serve():
            conn, _ = server.accept()
            ver, n = conn.recv(2)
            methods = conn.recv(n)
            seen["methods"] = methods
            if 2 in methods:
                conn.sendall(b"\x05\x02")
                conn.recv(1)
                ulen = conn.recv(1)[0]
                seen["user"] = conn.recv(ulen).decode()
                plen = conn.recv(1)[0]
                seen["pass"] = conn.recv(plen).decode()
                conn.sendall(b"\x01\x00" if auth_ok else b"\x01\x01")
                if not auth_ok:
                    conn.close(); server.close(); return
            else:
                conn.sendall(b"\x05\x00")
            head = conn.recv(4)
            hlen = conn.recv(1)[0]
            seen["host"] = conn.recv(hlen).decode()
            seen["port"] = int.from_bytes(conn.recv(2), "big")
            if connect_ok:
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                conn.sendall(b"hello")
            else:
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close(); server.close()

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1], seen

    def test_socks5_timeout_cleared_and_profile_creds_sent(self):
        from launcher.proxy_router import _socks5_connect
        port, seen = self._dummy_socks5()
        up = Upstream("socks5", "127.0.0.1", port, "profile-work", "secret")
        sock = _socks5_connect(up, "example.com", 443)
        try:
            self.assertIsNone(sock.gettimeout())
            self.assertEqual(seen["user"], "profile-work")
            self.assertEqual((seen["host"], seen["port"]), ("example.com", 443))
            self.assertEqual(sock.recv(5), b"hello")
        finally:
            sock.close()

    def test_socks5_failure_closes_socket(self):
        from launcher import proxy_router
        port, _seen = self._dummy_socks5(auth_ok=False)
        real_create = socket.create_connection
        created = {}

        def spy(*a, **kw):
            created["sock"] = real_create(*a, **kw)
            return created["sock"]

        proxy_router.socket.create_connection = spy
        try:
            with self.assertRaises(ConnectionError):
                proxy_router._socks5_connect(
                    Upstream("socks5", "127.0.0.1", port, "u", "bad"),
                    "example.com", 443)
        finally:
            proxy_router.socket.create_connection = real_create
        self.assertEqual(created["sock"].fileno(), -1)  # closed, not leaked

    def test_vault_permissions_and_unknown_cipher(self):
        import os
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(Path(tmp) / "vault.json", "pw")
            vault.save({"a": 1})
            if os.name == "posix":
                mode = stat.S_IMODE((Path(tmp) / "vault.json").stat().st_mode)
                self.assertEqual(mode, 0o600)
        blob = encrypt("pw", b"data")
        blob["cipher"] = "rot13-ultra"
        with self.assertRaises(VaultError):
            decrypt("pw", blob)

    def test_managed_prefs_preserve_user_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            profile = store.create("work", proxy_mode="tor")
            store._write_managed_prefs(profile, ['user_pref("a", 1);'])
            user_js = store.browser_dir("work") / "user.js"
            user_js.write_text(user_js.read_text()
                               + 'user_pref("my.custom", true);\n')
            store._write_managed_prefs(profile, ['user_pref("a", 2);'])
            text = user_js.read_text()
            self.assertIn('user_pref("my.custom", true);', text)
            self.assertIn('user_pref("a", 2);', text)
            self.assertNotIn('user_pref("a", 1);', text)

    def test_tor_prefs_point_at_forwarder_not_socks_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            profile = store.create("work", proxy_mode="tor")
            prefs = "\n".join(store._proxy_prefs(profile, 45678, 9050))
            self.assertIn('"network.proxy.http_port", 45678', prefs)
            self.assertNotIn("socks_username", prefs)
            self.assertNotIn("9050", prefs)

    @unittest.skipUnless(os.name == "posix", "fake tor is a POSIX shell script")
    def test_tor_timeout_kills_process_and_logs(self):
        import os
        import stat
        from launcher.tor_manager import TorManager
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake-tor"
            fake.write_text("#!/bin/sh\necho 'fake tor starting' >&2\nsleep 30\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            mgr = TorManager(Path(tmp), socks_port=19051)
            import launcher.tor_manager as tm
            real_find = tm.find_tor
            tm.find_tor = lambda root=None, home=None: str(fake)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    mgr.start(timeout=1.0)
            finally:
                tm.find_tor = real_find
            self.assertIn("fake tor starting", str(ctx.exception))
            self.assertIsNone(mgr.process)  # stopped, no orphan
            self.assertTrue((Path(tmp) / "tor.log").exists())

    def test_hibernation_registered_while_running(self):
        # on_started fires before launch() returns/waits.
        import os
        from unittest import mock
        from launcher import profiles as profiles_mod
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.create("work", proxy_mode="none")
            hib = HibernationManager(Path(tmp))
            seen = {}

            class FakeProc:
                pid = 424242
                returncode = 0

                def wait(self):
                    seen["registered_during_wait"] = "work" in hib._load()

            with mock.patch.object(profiles_mod.engine_mod, "find_camoufox",
                                   return_value=Path("/bin/true")), \
                 mock.patch.object(profiles_mod.subprocess, "Popen",
                                   return_value=FakeProc()) as popen:
                store.launch("work",
                             on_started=lambda p: hib.register("work", p.pid))
            self.assertTrue(seen["registered_during_wait"])
            if os.name == "posix":
                self.assertTrue(popen.call_args.kwargs["start_new_session"])

    def test_cli_vault_error_is_clean(self):
        from launcher.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            Vault(Path(tmp) / "vault.json", "right").save({"a": 1})
            import unittest.mock as mock
            with mock.patch("launcher.cli.getpass.getpass", return_value="wrong"):
                self.assertEqual(main(["--home", tmp, "vault", "show"]), 1)
