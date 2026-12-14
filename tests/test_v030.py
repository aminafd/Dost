"""v0.3.0 tests: review bug fixes + chaining, kill switch, burner,
.dostpack, stealth score, URL routing, RAM. No network: dummy
servers / mocks only."""
import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from launcher import cookies as cookies_mod
from launcher import dostpack, geoip as geoip_mod, setup as setup_mod
from launcher.fingerprint import generate_fingerprint
from launcher.gui import dialog_update_kwargs, status_dot, verify_unlock
from launcher.hibernation import _windows_suspend_tree, _windows_terminate_tree
from launcher.profiles import ProfileStore
from launcher.proxy_router import ProxyForwarder, Upstream, connect_through
from launcher.ram import format_bytes, process_tree_rss
from launcher.routing import RoutingStore, match_url, pattern_matches
from launcher.stealth import compute_score
from launcher.tor_manager import tor_proxy_args
from launcher.vault import Vault, VaultError

ROOT = Path(__file__).resolve().parent.parent


def _server(handler, accepts=1):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        try:
            for _ in range(accepts):
                conn, _ = srv.accept()
                handler(conn)
        except OSError:
            pass
        finally:
            srv.close()
    threading.Thread(target=serve, daemon=True).start()
    return port


def _graceful_close(conn):
    """Half-close + drain before close. A plain close() with unread
    data (or while another thread recvs) makes Windows RST the
    connection, discarding bytes already sent to the peer
    (WinError 10053/10054) -- the flake this guards against."""
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    try:
        conn.settimeout(2)
        while conn.recv(4096):
            pass
    except OSError:
        pass
    try:
        conn.close()
    except OSError:
        pass


def _recv_until(sock, marker, limit=65536):
    """TCP may segment arbitrarily (notably on Windows): loop until
    marker seen, EOF, or limit instead of trusting one recv()."""
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("iso-8859-1"), rest


def _socks5_server(seen, key):
    """Dummy SOCKS5 proxy: records auth + target, then echoes."""
    def handler(conn):
        ver, n = conn.recv(2)
        methods = conn.recv(n)
        if 2 in methods:
            conn.sendall(b"\x05\x02")
            conn.recv(1)
            ulen = conn.recv(1)[0]
            seen[key + "_user"] = conn.recv(ulen).decode()
            plen = conn.recv(1)[0]
            seen[key + "_pass"] = conn.recv(plen).decode()
            conn.sendall(b"\x01\x00")
        else:
            conn.sendall(b"\x05\x00")
        head = conn.recv(4)
        if head[3] == 3:
            hlen = conn.recv(1)[0]
            seen[key + "_host"] = conn.recv(hlen).decode()
        seen[key + "_port"] = int.from_bytes(conn.recv(2), "big")
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
        # Echo whatever arrives (for chain: next hop's protocol bytes
        # are handled by... no: chain tests use real second server via
        # relay below). Here just send marker.
        conn.sendall(b"via-" + key.encode())
        _graceful_close(conn)
    return _server(handler)


class FrozenSetupTests(unittest.TestCase):
    def test_frozen_uses_system_python(self):
        cmds = []
        fake_binary = Path("/tmp/camoufox-bin")
        with mock.patch.object(setup_mod.engine_mod, "find_camoufox",
                               side_effect=[None, fake_binary]):
            def boom(home, log=None, opener=None):
                raise RuntimeError("no network in tests")
            result = setup_mod.ensure_engine(
                ROOT, log=lambda *a: None, frozen=True, downloader=boom,
                which=lambda name: "/usr/bin/py" if name == "py" else None,
                runner=lambda cmd: cmds.append(cmd) or 0)
        self.assertEqual(result, fake_binary)
        self.assertEqual(cmds[0][:3], ["/usr/bin/py", "-m", "pip"])
        self.assertEqual(cmds[0][-1], "camoucat[geoip]")
        self.assertEqual(cmds[1][:3], ["/usr/bin/py", "-m", "camoucat"])

    def test_frozen_no_python_actionable_error(self):
        with mock.patch.object(setup_mod.engine_mod, "find_camoufox",
                               return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                setup_mod.ensure_engine(
                    ROOT, log=lambda *a: None, frozen=True,
                    which=lambda n: None, runner=lambda cmd: 0,
                    downloader=lambda home, log=None, opener=None: (
                        _ for _ in ()).throw(RuntimeError("offline")))
        self.assertIn("CAMOUCAT_PATH", str(ctx.exception))

    def test_macos_policies_path(self):
        binary = Path("/Applications/Camoufox.app/Contents/MacOS/camoufox")
        self.assertEqual(
            setup_mod.policies_dir_for(binary),
            Path("/Applications/Camoufox.app/Contents/Resources/distribution"))
        self.assertEqual(setup_mod.policies_dir_for(Path("/opt/c/camoufox")),
                         Path("/opt/c/distribution"))

    def test_safe_extract_fallback_rejects_traversal(self):
        import io
        import tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("../evil")
            data = b"x"
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        buf.seek(0)
        with tempfile.TemporaryDirectory() as tmp:
            with tarfile.open(fileobj=buf) as tar:
                real = tarfile.TarFile.extractall

                def old_python(self, path=".", members=None, **kw):
                    if "filter" in kw:
                        raise TypeError("filter unsupported")
                    return real(self, path, members)
                with mock.patch.object(tarfile.TarFile, "extractall",
                                       old_python):
                    with self.assertRaises(RuntimeError):
                        setup_mod._safe_extract(tar, Path(tmp))


class WindowsTreeTests(unittest.TestCase):
    SNAP = [(100, 0), (101, 100), (102, 100), (103, 101)]

    def test_suspend_child_failure_continues(self):
        done = []

        def flaky(pid):
            if pid == 102:
                raise RuntimeError("exited")
            done.append(pid)
        result = _windows_suspend_tree(100, snapshot=self.SNAP,
                                       suspend_one=flaky)
        self.assertEqual(set(result), {100, 101, 103})
        self.assertIn(100, done)  # root still suspended

    def test_suspend_root_failure_rolls_back(self):
        calls = []

        def fail_root(pid):
            calls.append(pid)
            if pid == 100:
                raise RuntimeError("denied")
        with self.assertRaises(RuntimeError):
            _windows_suspend_tree(100, snapshot=self.SNAP,
                                  suspend_one=fail_root)
        # children suspended, then rollback re-acted on them
        self.assertGreater(len(calls), 4)

    def test_terminate_tree_children_first(self):
        order = []
        _windows_terminate_tree(100, snapshot=self.SNAP,
                                terminate_one=order.append)
        self.assertEqual(order[-1], 100)
        self.assertEqual(set(order), {100, 101, 102, 103})


class CloneAndUpdateTests(unittest.TestCase):
    def test_clone_locked_vault_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            unlocked = ProfileStore(home=Path(tmp), project_root=ROOT,
                                    vault_passphrase="pw")
            unlocked.create("shop", proxy_mode="custom",
                            proxy_url="1.2.3.4:8080:alice:s3cret")
            locked = ProfileStore(home=Path(tmp), project_root=ROOT)
            locked.vault_passphrase = None
            with self.assertRaises(RuntimeError):
                locked.clone("shop", "shop2")
            # unlocked clone gets own ref; deleting original keeps clone creds
            clone = unlocked.clone("shop", "shop2")
            self.assertNotEqual(clone.proxy_credential_ref,
                                unlocked.get("shop").proxy_credential_ref)
            unlocked.delete("shop")
            up = unlocked.resolve_upstream(unlocked.get("shop2"))
            self.assertEqual(up.password, "s3cret")

    def test_update_switch_to_tor_deletes_orphan_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT,
                                 vault_passphrase="pw")
            store.create("x", proxy_mode="custom",
                         proxy_url="1.2.3.4:8080:alice:s3cret")
            self.assertIn("x", store._load_secrets()["proxy_credentials"])
            store.update("x", proxy_mode="tor")
            self.assertNotIn("x", store._load_secrets().get(
                "proxy_credentials", {}))
            self.assertEqual(store.get("x").proxy_url, "")

    def test_dialog_clear_proxy_kwargs(self):
        kwargs = dialog_update_kwargs(
            {"proxy_mode": "custom", "proxy_url": "", "os_name": "",
             "tags": "", "notes": "", "kill_switch": True})
        self.assertEqual(kwargs["proxy_url"], "")  # "" clears, not None


class GuiUnlockTests(unittest.TestCase):
    def test_wrong_passphrase_fails_even_nothing_to_migrate(self):
        with tempfile.TemporaryDirectory() as tmp:
            Vault(Path(tmp) / "vault.json", "right").save({"a": 1})
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.vault_passphrase = None
            with self.assertRaises(VaultError):
                verify_unlock(store, "wrong")
            self.assertIsNone(store.vault_passphrase)  # restored locked
            self.assertEqual(verify_unlock(store, "right"), [])


class KeepAliveEdgeTests(unittest.TestCase):
    def test_http10_upstream_close_honoured(self):
        heads = []

        def handler(conn):
            head, _ = _read_head(conn)
            heads.append(head)
            # HTTP/1.0, no Connection header: must be treated as close
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
            conn.close()
        port = _server(handler, accepts=2)
        fwd = ProxyForwarder(Upstream("http", "127.0.0.1", port, "u", "p"))
        fwd.start()
        try:
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"GET http://e.com/ HTTP/1.1\r\nHost: e.com\r\n\r\n")
                resp = _recv_until(c, b"ok")
                self.assertIn(b"Connection: close", resp)
        finally:
            fwd.stop()

    def test_idle_upstream_reconnect_retry_once(self):
        heads = []
        state = {"n": 0}

        def handler(conn):
            state["n"] += 1
            head, _ = _read_head(conn)
            heads.append(head)
            if state["n"] == 1:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                             b"Connection: keep-alive\r\n\r\nok")
                conn.close()  # idle-close the keep-alive socket
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
                             b"Connection: close\r\n\r\ntwo")
                conn.close()
        port = _server(handler, accepts=2)
        fwd = ProxyForwarder(Upstream("http", "127.0.0.1", port, "u", "p"))
        fwd.start()
        try:
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"GET http://e.com/1 HTTP/1.1\r\nHost: e.com\r\n\r\n")
                resp1 = b""
                while b"ok" not in resp1:
                    resp1 += c.recv(4096)
                c.sendall(b"GET http://e.com/2 HTTP/1.1\r\nHost: e.com\r\n"
                          b"Connection: close\r\n\r\n")
                resp = b""
                while b"two" not in resp:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                self.assertIn(b"two", resp)  # not 502
        finally:
            fwd.stop()
        self.assertEqual(len(heads), 2)
        self.assertIn("/2", heads[1])

    def test_websocket_101_raw_relay(self):
        seen = {}

        def handler(conn):
            head, _ = _read_head(conn)
            seen["head"] = head
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                         b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            data = conn.recv(1024)
            conn.sendall(b"echo:" + data)
            _graceful_close(conn)
        port = _server(handler)
        fwd = ProxyForwarder(Upstream("http", "127.0.0.1", port, "u", "p"))
        fwd.start()
        try:
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"GET http://e.com/ws HTTP/1.1\r\nHost: e.com\r\n"
                          b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                resp = b""
                while b"\r\n\r\n" not in resp:
                    resp += c.recv(4096)
                self.assertIn(b"101", resp)
                self.assertIn(b"Upgrade: websocket", resp)
                c.sendall(b"ping")
                self.assertIn(b"echo:ping", _recv_until(c, b"echo:ping"))
        finally:
            fwd.stop()
        self.assertIn("Upgrade: websocket", seen["head"])


class ChainTests(unittest.TestCase):
    def test_tor_then_proxy_chain_order_and_auth(self):
        # via = dummy SOCKS5 (Tor stand-in) that relays to final proxy;
        # final = dummy HTTP proxy that CONNECTs... simpler: final is
        # SOCKS5 too, via relays raw TCP to it.
        seen = {}
        final_port = _socks5_server(seen, "final")

        def via_handler(conn):
            ver, n = conn.recv(2)
            methods = conn.recv(n)
            conn.sendall(b"\x05\x02")
            conn.recv(1)
            ulen = conn.recv(1)[0]
            seen["via_user"] = conn.recv(ulen).decode()
            plen = conn.recv(1)[0]
            seen["via_pass"] = conn.recv(plen).decode()
            conn.sendall(b"\x01\x00")
            head = conn.recv(4)
            hlen = conn.recv(1)[0]
            seen["via_host"] = conn.recv(hlen).decode()
            seen["via_port"] = int.from_bytes(conn.recv(2), "big")
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            # relay to the final proxy server
            upstream = socket.create_connection(
                ("127.0.0.1", seen["via_port"]), timeout=5)
            import threading as _t

            def pump(a, b):
                try:
                    while True:
                        data = a.recv(4096)
                        if not data:
                            break
                        b.sendall(data)
                except OSError:
                    pass
                finally:
                    # Half-close so the peer sees FIN after our bytes
                    # instead of an RST discarding them (Windows).
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
            _t.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            pump(upstream, conn)
            _graceful_close(conn)
            _graceful_close(upstream)
        via_port = _server(via_handler)
        final = Upstream("socks5", "127.0.0.1", final_port, "proxyuser", "proxypass")
        final.via = Upstream("socks5", "127.0.0.1", via_port,
                             "profile-work", "torsecret")
        sock = connect_through(final, "example.com", 443)
        try:
            self.assertEqual(_recv_until(sock, b"via-final"), b"via-final")
        finally:
            sock.close()
        self.assertEqual(seen["via_user"], "profile-work")   # Tor creds first
        self.assertEqual(seen["via_port"], final_port)       # tunnel to proxy
        self.assertEqual(seen["final_user"], "proxyuser")    # then proxy auth
        self.assertEqual(seen["final_host"], "example.com")  # then target

    def test_tor_proxy_args(self):
        self.assertEqual(
            tor_proxy_args(Upstream("socks5", "1.2.3.4", 1080, "u", "p")),
            ["--Socks5Proxy", "1.2.3.4:1080", "--Socks5ProxyUsername", "u",
             "--Socks5ProxyPassword", "p"])
        self.assertEqual(
            tor_proxy_args(Upstream("http", "1.2.3.4", 8080, "u", "p")),
            ["--HTTPSProxy", "1.2.3.4:8080",
             "--HTTPSProxyAuthenticator", "u:p"])
        self.assertEqual(tor_proxy_args(None), [])


class KillSwitchTests(unittest.TestCase):
    def _store_profile(self, tmp):
        store = ProfileStore(home=Path(tmp), project_root=ROOT)
        store.vault_passphrase = None
        return store, store.create("w", proxy_mode="tor")

    def test_gate_blocks_same_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, profile = self._store_profile(tmp)
            geo = geoip_mod.geo_from_country("DE", ip="1.2.3.4")
            with self.assertRaises(RuntimeError):
                store.kill_switch_gate(
                    profile, 1234, {"timezone": "Europe/Berlin"},
                    exit_lookup=lambda port: geo,
                    direct_lookup=lambda: geo)

    def test_gate_pass_and_direct_failure_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, profile = self._store_profile(tmp)
            exit_geo = geoip_mod.geo_from_country("DE", ip="5.6.7.8")
            report = store.kill_switch_gate(
                profile, 1234, {"timezone": "Europe/Berlin"},
                exit_lookup=lambda port: exit_geo,
                direct_lookup=lambda: geoip_mod.geo_from_country("PK", ip="1.1.1.1"))
            self.assertEqual(report["exit_ip"], "5.6.7.8")

            def boom():
                raise ConnectionError("firewalled")
            report = store.kill_switch_gate(
                profile, 1234, {"timezone": "Europe/Berlin"},
                exit_lookup=lambda port: exit_geo, direct_lookup=boom)
            self.assertTrue(report["warnings"])  # warn, not block

    def test_gate_blocks_exit_lookup_failure_and_tz_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, profile = self._store_profile(tmp)

            def boom(port):
                raise ConnectionError("proxy down")
            with self.assertRaises(RuntimeError):
                store.kill_switch_gate(profile, 1, {}, exit_lookup=boom,
                                       direct_lookup=lambda: None)
            geo = geoip_mod.geo_from_country("DE", ip="5.6.7.8")
            with self.assertRaises(RuntimeError):
                store.kill_switch_gate(
                    profile, 1, {"timezone": "America/New_York"},
                    geoip_enabled=False,
                    exit_lookup=lambda port: geo,
                    direct_lookup=lambda: geoip_mod.geo_from_country("PK", ip="1.1.1.1"))

    def test_forwarder_block_mode_503_and_recovery(self):
        fwd = ProxyForwarder(Upstream("http", "127.0.0.1", 9),
                             kill_switch=True)
        fwd.start()
        try:
            fwd.set_blocked(True, "upstream down")
            with socket.create_connection(("127.0.0.1", fwd.port), timeout=5) as c:
                c.sendall(b"GET http://e.com/ HTTP/1.1\r\nHost: e.com\r\n\r\n")
                self.assertIn(b"503", _recv_until(c, b"503"))
            self.assertFalse(fwd.check_health_once())  # port 9 closed
            self.assertTrue(fwd.blocked)
        finally:
            fwd.stop()


class BurnerTests(unittest.TestCase):
    def test_burner_lifecycle_shreds_and_never_registers(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.home.mkdir(parents=True, exist_ok=True)
            captured = {}

            class FakeProc:
                pid = 4242
                returncode = 0

                def wait(self):
                    # simulate browser writing session data
                    browser = Path(captured["cmd"][2])
                    (browser / "cookies.sqlite").write_bytes(b"secret-session")
                    captured["browser"] = browser

            def fake_popen(cmd, env=None, start_new_session=False):
                captured["cmd"] = cmd
                captured["env"] = env
                return FakeProc()
            with mock.patch("launcher.profiles.engine_mod.find_camoufox",
                            return_value=Path("/bin/true")), \
                 mock.patch("launcher.profiles.subprocess.Popen", fake_popen):
                store.launch_burner(proxy_mode="none", force=True)
            self.assertFalse(captured["browser"].exists())  # shredded
            self.assertFalse((Path(tmp) / "profiles.json").exists())
            self.assertEqual(store.list(), [])


class DostpackTests(unittest.TestCase):
    def test_roundtrip_wrong_pass_and_no_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT,
                                 vault_passphrase="vaultpw")
            store.create("shop", proxy_mode="custom",
                         proxy_url="1.2.3.4:8080:alice:s3cret",
                         tags=["eu"], notes="main")
            cookies_mod.import_cookies(store.browser_dir("shop"), [
                {"name": "sess", "value": "tok123", "domain": ".e.com",
                 "path": "/", "expiry": 9999999999, "secure": True,
                 "httpOnly": True, "sameSite": 0}])
            dest = Path(tmp) / "shop.dostpack"
            dostpack.export_pack(store, "shop", "packpw", dest)
            raw = dest.read_bytes()
            for secret in (b"s3cret", b"alice", b"tok123", b"shop"):
                self.assertNotIn(secret, raw)
            with tempfile.TemporaryDirectory() as tmp2:
                store2 = ProfileStore(home=Path(tmp2), project_root=ROOT,
                                      vault_passphrase="otherpw")
                with self.assertRaises(VaultError):
                    dostpack.import_pack(store2, dest, "wrongpw")
                profile = dostpack.import_pack(store2, dest, "packpw")
                self.assertEqual(profile.name, "shop")
                self.assertEqual(profile.tags, ["eu"])
                up = store2.resolve_upstream(store2.get("shop"))
                self.assertEqual((up.username, up.password),
                                 ("alice", "s3cret"))
                exported = cookies_mod.export_cookies(store2.browser_dir("shop"))
                self.assertEqual(exported[0]["value"], "tok123")
                # clash -> renamed
                again = dostpack.import_pack(store2, dest, "packpw")
                self.assertEqual(again.name, "shop-2")


class StealthAndRoutingTests(unittest.TestCase):
    def test_score_breakdown(self):
        config = generate_fingerprint("seed1", "windows")
        config.pop("_meta", None)
        geo = geoip_mod.geo_from_country("DE", ip="5.6.7.8")
        from launcher.geoip import apply_geo
        apply_geo(config, geo)
        result = compute_score(proxy_mode="tor", exit_geo=geo,
                               direct_ip="1.1.1.1", latency_ms=120,
                               config=config, webrtc_disabled=True)
        self.assertEqual(result["score"], 100)
        self.assertTrue(any("JA4" in n for n in result["not_scored"]))
        bad = compute_score(proxy_mode="none", exit_geo=geo,
                            direct_ip="5.6.7.8", latency_ms=None,
                            config=config, webrtc_disabled=False)
        self.assertLessEqual(bad["score"], 40)

    def test_routing_match(self):
        rules = [{"pattern": "bank.example.com", "profile": "work"},
                 {"pattern": "*.social.example", "profile": "alias"},
                 {"pattern": "news", "profile": "burner"}]
        self.assertEqual(match_url("https://bank.example.com/login", rules), "work")
        self.assertEqual(match_url("https://www.bank.example.com/", rules), "work")
        self.assertEqual(match_url("https://m.social.example/", rules), "alias")
        self.assertEqual(match_url("https://dailynews.site/", rules), "burner")
        self.assertEqual(match_url("https://other.site/", rules, "burner"),
                         "burner")
        self.assertTrue(pattern_matches("example.com", "https://a.example.com"))
        with tempfile.TemporaryDirectory() as tmp:
            routing = RoutingStore(Path(tmp))
            routing.add("example.com", "work")
            routing.set_default("burner")
            self.assertEqual(routing.resolve("https://example.com/x"), "work")
            self.assertEqual(routing.resolve("https://nope.site/"), "burner")
            routing.remove("example.com")
            self.assertEqual(routing.resolve("https://example.com/x"), "burner")


class MinorFixTests(unittest.TestCase):
    def test_cookies_netscape_bad_expiry_and_wal_copy(self):
        parsed = cookies_mod.parse_netscape(
            ".e.com\tTRUE\t/\tTRUE\tnotanumber\tsess\tval\n")
        self.assertEqual(parsed[0]["expiry"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            browser = Path(tmp)
            cookies_mod.import_cookies(browser, [
                {"name": "a", "value": "1", "domain": ".e.com", "path": "/",
                 "expiry": 0, "secure": False, "httpOnly": False,
                 "sameSite": 0}])
            # WAL sidecar present: export must not crash / must copy it
            Path(str(browser / "cookies.sqlite") + "-wal").write_bytes(b"")
            self.assertEqual(len(cookies_mod.export_cookies(browser)), 1)

    def test_geoip_host_header_port_and_https_rejected_scheme(self):
        from urllib.parse import urlsplit
        self.assertEqual(
            geoip_mod._host_header(urlsplit("http://ip-api.com:8080/json")),
            "ip-api.com:8080")
        self.assertEqual(
            geoip_mod._host_header(urlsplit("https://api.example/json")),
            "api.example")
        with self.assertRaises(ValueError):
            geoip_mod._fetch_through_forwarder(1, "ftp://x/", 1)

    def test_cli_cookies_import_requires_input(self):
        from launcher.cli import main
        with self.assertRaises(SystemExit):
            main(["cookies", "import", "shop"])  # argparse, not TypeError

    def test_ram_and_status_dot(self):
        snap = [(100, 0), (101, 100), (999, 0)]
        rss = {100: 1000, 101: 500, 999: 9999}
        self.assertEqual(process_tree_rss(100, snapshot=snap,
                                          rss_fn=rss.get), 1500)
        self.assertEqual(format_bytes(1536), "1.5 KB")
        self.assertEqual(status_dot(None), "○")
        self.assertEqual(status_dot({"suspended": True}), "◐")
        self.assertEqual(status_dot({"suspended": False}), "●")


if __name__ == "__main__":
    unittest.main()


class EngineDiscoveryTests(unittest.TestCase):
    def test_camoucat_cache_and_newest_wins(self):
        from launcher import engine as engine_mod
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp) / "camoucat/browsers/official/158/camoucat-bin"
            new = Path(tmp) / "camoucat/browsers/official/159/camoucat-bin"
            for p in (old, new):
                p.parent.mkdir(parents=True)
                p.write_text("x")
            os.utime(old, (1000, 1000)); os.utime(new, (2000, 2000))
            with mock.patch.object(engine_mod, "cache_dirs",
                                   return_value=[Path(tmp) / "camoucat"]), \
                 mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(engine_mod.find_camoufox(), new)
