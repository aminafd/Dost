"""v0.2.0 competitive-features tests: keep-alive relay, encrypted proxy
credentials + migration, GeoIP auto-match, Windows hibernation tree,
zero-setup helpers, cookie import/export, clone/tags/notes, paste-proxy
parser. No network: dummy servers / mocks only."""
import base64
import hashlib
import io
import json
import os
import socket
import sqlite3
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from launcher import cookies as cookies_mod
from launcher import geoip as geoip_mod
from launcher import setup as setup_mod
from launcher.hibernation import _windows_suspend_tree, process_tree_pids
from launcher.profiles import ProfileStore
from launcher.proxy_router import ProxyForwarder, Upstream, parse_proxy_input

ROOT = Path(__file__).resolve().parent.parent


def _read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("iso-8859-1"), rest


class PasteProxyParserTests(unittest.TestCase):
    def test_all_formats(self):
        cases = {
            "1.2.3.4:8080:user:pass": ("http", "1.2.3.4", 8080, "user", "pass"),
            "1.2.3.4:8080:user:p:ss": ("http", "1.2.3.4", 8080, "user", "p:ss"),
            "user:pass@host.example:3128": ("http", "host.example", 3128, "user", "pass"),
            "socks5://u:p@host.example:1080": ("socks5", "host.example", 1080, "u", "p"),
            "host.example:3128": ("http", "host.example", 3128, "", ""),
        }
        for text, expected in cases.items():
            up = parse_proxy_input(text)
            self.assertEqual((up.scheme, up.host, up.port, up.username, up.password),
                             expected, text)

    def test_bad_formats(self):
        for text in ("", "host:notaport", "a:b:c"):
            with self.assertRaises(ValueError):
                parse_proxy_input(text)

    def test_to_url_sanitized(self):
        up = parse_proxy_input("1.2.3.4:8080:user:p@ss")
        self.assertEqual(up.to_url(include_credentials=False), "http://1.2.3.4:8080")
        self.assertNotIn("p@ss", up.to_url(include_credentials=False))
        self.assertEqual(Upstream.parse(up.to_url()).password, "p@ss")


class KeepAliveTests(unittest.TestCase):
    def _upstream_server(self, handler):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        threading.Thread(target=handler, args=(server,), daemon=True).start()
        return server.getsockname()[1]

    def test_two_requests_one_connection_both_authed(self):
        heads = []

        def serve(server):
            conn, _ = server.accept()
            for body in (b"one", b"two!"):
                head, _rest = _read_head(conn)
                heads.append(head)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
            conn.close(); server.close()

        port = self._upstream_server(serve)
        fwd = ProxyForwarder(Upstream.parse(f"http://alice:s3cret@127.0.0.1:{port}"))
        fwd.start()
        try:
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n")
                resp1 = b""
                while b"one" not in resp1:
                    resp1 += c.recv(4096)
                c.sendall(b"GET http://example.com/b HTTP/1.1\r\nHost: example.com\r\n"
                          b"Connection: close\r\n\r\n")
                resp2 = b""
                while b"two!" not in resp2:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    resp2 += chunk
            self.assertIn(b"Connection: keep-alive", resp1)
            self.assertIn(b"Connection: close", resp2)
        finally:
            fwd.stop()
        expected = "Proxy-Authorization: Basic " + base64.b64encode(b"alice:s3cret").decode()
        self.assertEqual(len(heads), 2)
        self.assertTrue(all(expected in h for h in heads), heads)

    def test_chunked_request_body_forwarded(self):
        seen = {}

        def serve(server):
            conn, _ = server.accept()
            head, rest = _read_head(conn)
            body = rest
            while b"0\r\n\r\n" not in body:
                body += conn.recv(4096)
            seen["head"], seen["body"] = head, body
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                         b"Connection: close\r\n\r\nok")
            conn.close(); server.close()

        port = self._upstream_server(serve)
        fwd = ProxyForwarder(Upstream("http", "127.0.0.1", port, "u", "p"))
        fwd.start()
        try:
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"POST http://example.com/submit HTTP/1.1\r\n"
                          b"Host: example.com\r\nTransfer-Encoding: chunked\r\n"
                          b"Connection: close\r\n\r\n"
                          b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                resp = c.recv(4096)
            self.assertIn(b"200 OK", resp)
        finally:
            fwd.stop()
        self.assertIn("Transfer-Encoding: chunked", seen["head"])
        self.assertIn(b"hello", seen["body"])
        self.assertIn(b" world", seen["body"])


class EncryptedCredentialTests(unittest.TestCase):
    def test_create_with_passphrase_no_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT,
                                 vault_passphrase="pw123")
            profile = store.create("shop", proxy_mode="custom",
                                   proxy_url="1.2.3.4:8080:alice:s3cret")
            index_text = (Path(tmp) / "profiles.json").read_text()
            self.assertNotIn("s3cret", index_text)
            self.assertNotIn("alice", index_text)
            self.assertEqual(profile.proxy_url, "http://1.2.3.4:8080")
            self.assertTrue(profile.proxy_credential_ref)
            up = store.resolve_upstream(store.get("shop"))
            self.assertEqual((up.username, up.password), ("alice", "s3cret"))

    def test_legacy_plaintext_migrated_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain = ProfileStore(home=Path(tmp), project_root=ROOT)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("DOST_VAULT_PASSPHRASE", None)
                plain.vault_passphrase = None
                plain.create("old", proxy_mode="custom",
                             proxy_url="http://bob:hunter2@5.6.7.8:3128")
            self.assertIn("hunter2", (Path(tmp) / "profiles.json").read_text())
            self.assertEqual(plain.has_plaintext_credentials(), ["old"])
            unlocked = ProfileStore(home=Path(tmp), project_root=ROOT,
                                    vault_passphrase="pw123")
            profiles = unlocked.list()  # migration on first load
            self.assertNotIn("hunter2", (Path(tmp) / "profiles.json").read_text())
            self.assertEqual(unlocked.has_plaintext_credentials(), [])
            up = unlocked.resolve_upstream(profiles[0])
            self.assertEqual((up.username, up.password), ("bob", "hunter2"))

    def test_no_passphrase_keeps_working(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.vault_passphrase = None
            store.create("x", proxy_mode="custom",
                         proxy_url="http://u:p@127.0.0.1:8080")
            self.assertEqual(store.resolve_upstream(store.get("x")).password, "p")
            self.assertEqual(store.migrate_plaintext_credentials(), [])


class GeoIpTests(unittest.TestCase):
    def test_country_mapping_and_apply(self):
        geo = geoip_mod.geo_from_country("DE", ip="1.2.3.4")
        self.assertEqual((geo.locale, geo.timezone), ("de-DE", "Europe/Berlin"))
        config = {"timezone": "America/New_York", "navigator.language": "en-US"}
        geoip_mod.apply_geo(config, geo)
        self.assertEqual(config["timezone"], "Europe/Berlin")
        self.assertEqual(config["navigator.language"], "de-DE")
        self.assertEqual(config["headers.Accept-Language"], "de-DE,de;q=0.9")

    def test_endpoint_timezone_wins(self):
        geo = geoip_mod.parse_ip_api({"status": "success", "countryCode": "US",
                                      "timezone": "America/Chicago",
                                      "query": "9.9.9.9"})
        self.assertEqual(geo.timezone, "America/Chicago")
        self.assertEqual(geo.locale, "en-US")

    def test_lookup_with_mocked_fetcher(self):
        def fetcher(port, endpoint, timeout):
            return {"status": "success", "countryCode": "PK",
                    "timezone": "Asia/Karachi", "query": "1.1.1.1"}
        geo = geoip_mod.lookup_exit_geo(12345, fetcher=fetcher)
        self.assertEqual((geo.country, geo.locale), ("PK", "en-PK"))

    def test_launch_geoip_failure_never_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            profile = store.create("work", proxy_mode="tor")
            config = {"timezone": "UTC"}
            with mock.patch.object(geoip_mod, "lookup_exit_geo",
                                   side_effect=ConnectionError("down")):
                # _apply_geoip imports lookup_exit_geo from module at call
                # time; patch where it is looked up.
                with mock.patch("launcher.geoip.lookup_exit_geo",
                                side_effect=ConnectionError("down")):
                    store._apply_geoip(profile, config, 45678)
            self.assertEqual(config["timezone"], "UTC")  # unchanged, no raise


class WindowsHibernationTests(unittest.TestCase):
    SNAPSHOT = [(100, 0), (101, 100), (102, 100), (103, 101), (999, 0)]

    def test_tree_enumeration(self):
        self.assertEqual(process_tree_pids(100, self.SNAPSHOT),
                         [100, 101, 102, 103])
        self.assertEqual(process_tree_pids(999, self.SNAPSHOT), [999])

    def test_suspend_children_first_resume_root_first(self):
        order = []
        _windows_suspend_tree(100, snapshot=self.SNAPSHOT,
                              suspend_one=order.append)
        self.assertEqual(order[-1], 100)  # root suspended last
        self.assertEqual(set(order), {100, 101, 102, 103})
        order.clear()
        _windows_suspend_tree(100, resume=True, snapshot=self.SNAPSHOT,
                              suspend_one=order.append)
        self.assertEqual(order[0], 100)  # root resumed first


class SetupTests(unittest.TestCase):
    def test_tor_bundle_names(self):
        self.assertEqual(setup_mod.tor_bundle_name("Windows", "AMD64"),
                         f"tor-expert-bundle-windows-x86_64-{setup_mod.TOR_VERSION}.tar.gz")
        self.assertEqual(setup_mod.tor_bundle_name("Linux", "aarch64"),
                         f"tor-expert-bundle-linux-aarch64-{setup_mod.TOR_VERSION}.tar.gz")
        with self.assertRaises(RuntimeError):
            setup_mod.tor_bundle_name("Windows", "ARM64")

    def test_sha256sums_parse_and_verify(self):
        name = "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz"
        digest = "a" * 64
        text = f"{digest}  {name}\n{'b' * 64}  other.tar.gz\n"
        self.assertEqual(setup_mod.parse_sha256sums(text, name), digest)
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "x.bin"
            f.write_bytes(b"hello")
            setup_mod.verify_sha256(f, hashlib.sha256(b"hello").hexdigest())
            with self.assertRaises(RuntimeError):
                setup_mod.verify_sha256(f, digest)

    def test_download_tor_verified_extract(self):
        # Build a fake bundle + sums, serve via injected opener.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = b"fake-tor-binary"
            info = tarfile.TarInfo("tor/tor")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        archive = buf.getvalue()
        filename = setup_mod.tor_bundle_name("Linux", "x86_64")
        sums = f"{hashlib.sha256(archive).hexdigest()}  {filename}\n".encode()
        payloads = {filename: archive, "sha256sums-signed-build.txt": sums}

        def opener(url):
            for key, value in payloads.items():
                if url.endswith(key):
                    return io.BytesIO(value)
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(setup_mod, "tor_bundle_name",
                                   return_value=filename):
                binary = setup_mod.download_tor(Path(tmp), log=lambda *a: None,
                                                opener=opener)
            self.assertTrue(binary.exists())
            self.assertEqual(binary.read_bytes(), b"fake-tor-binary")
            # Idempotent second call.
            self.assertEqual(setup_mod.download_tor(Path(tmp),
                                                    log=lambda *a: None), binary)

    def test_ensure_engine_uses_runner(self):
        calls = []
        with mock.patch.object(setup_mod, "externally_managed",
                               return_value=False), \
                mock.patch.object(setup_mod.engine_mod, "find_camoufox",
                                  side_effect=[None, Path("/fake/camoufox")]):
            binary = setup_mod.ensure_engine(
                ROOT, log=lambda *a: None,
                runner=lambda cmd: calls.append(cmd) or 0)
        self.assertEqual(binary, Path("/fake/camoufox"))
        self.assertEqual(len(calls), 2)
        self.assertIn("camoucat[geoip]", calls[0])
        self.assertIn("fetch", calls[1])

    def test_install_policies(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "engine" / "camoufox"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"x")
            dest = setup_mod.install_policies(ROOT, binary, log=lambda *a: None)
            self.assertTrue(dest.exists())
            self.assertIn("uBlock0", dest.read_text())


class CookieTests(unittest.TestCase):
    COOKIES = [{"name": "session", "value": "abc", "domain": ".example.com",
                "path": "/", "expiry": 1893456000, "secure": True,
                "httpOnly": True, "sameSite": 0},
               {"name": "pref", "value": "dark", "domain": "example.com",
                "path": "/app", "expiry": 0, "secure": False,
                "httpOnly": False, "sameSite": 0}]

    def test_json_roundtrip_via_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            browser = Path(tmp)
            count = cookies_mod.import_cookies(browser, self.COOKIES)
            self.assertEqual(count, 2)
            exported = cookies_mod.export_cookies(browser)
            self.assertEqual({c["name"] for c in exported}, {"session", "pref"})
            session = next(c for c in exported if c["name"] == "session")
            self.assertTrue(session["secure"] and session["httpOnly"])
            parsed = cookies_mod.parse_cookies(cookies_mod.format_json(exported))
            self.assertEqual(len(parsed), 2)

    def test_netscape_roundtrip(self):
        text = cookies_mod.format_netscape(self.COOKIES)
        parsed = cookies_mod.parse_netscape(text)
        self.assertEqual([c["name"] for c in parsed], ["session", "pref"])
        self.assertEqual(parsed[0]["domain"], ".example.com")
        self.assertTrue(parsed[0]["secure"])

    def test_import_replaces_same_cookie(self):
        with tempfile.TemporaryDirectory() as tmp:
            cookies_mod.import_cookies(Path(tmp), self.COOKIES)
            changed = [dict(self.COOKIES[0], value="xyz")]
            cookies_mod.import_cookies(Path(tmp), changed)
            exported = cookies_mod.export_cookies(Path(tmp))
            self.assertEqual(len(exported), 2)
            self.assertEqual(next(c for c in exported
                                  if c["name"] == "session")["value"], "xyz")


class CloneTagsNotesTests(unittest.TestCase):
    def test_clone_new_seed_copies_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT,
                                 vault_passphrase="pw")
            store.create("work", proxy_mode="custom",
                         proxy_url="1.2.3.4:8080:u:p",
                         tags=["ads", "eu"], notes="main account")
            clone = store.clone("work", "work2")
            self.assertNotEqual(clone.seed, store.get("work").seed)
            self.assertEqual(clone.tags, ["ads", "eu"])
            self.assertEqual(clone.notes, "main account")
            self.assertEqual(store.resolve_upstream(clone).password, "p")
            self.assertNotIn("p@1.2.3.4",
                             (Path(tmp) / "profiles.json").read_text())

    def test_clone_copy_session_and_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.create("a", tags=["x"])
            cookies_mod.import_cookies(store.browser_dir("a"), CookieTests.COOKIES)
            clone = store.clone("a", "b", copy_session=True)
            self.assertEqual(len(cookies_mod.export_cookies(
                store.browser_dir("b"))), 2)
            updated = store.update("b", tags=["y", "z"], notes="hi",
                                   proxy_url="5.6.7.8:3128:u2:p2")
            self.assertEqual(updated.tags, ["y", "z"])
            self.assertEqual(updated.proxy_mode, "custom")
            self.assertEqual(store.get("b").notes, "hi")


if __name__ == "__main__":
    unittest.main()
