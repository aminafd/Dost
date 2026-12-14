import base64
import json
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
        joined = "".join(env[k] for k in sorted(env, key=lambda k: int(k.rsplit("_", 1)[1])))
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
