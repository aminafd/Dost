"""v0.3.2 tests: direct engine download, PEP 668 venv, camoucat
migration, complete first-launch setup, GUI friction helpers.
No network: mock openers/downloaders only."""
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from launcher import setup as setup_mod
from launcher.fingerprint import camou_config_env
from launcher.gui import launch_status, no_selection_message, setup_summary
from launcher.profiles import ProfileStore

ROOT = Path(__file__).resolve().parent.parent


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("camoucat/camoucat-bin", "fake-binary")
    return buf.getvalue()


class DirectDownloadTests(unittest.TestCase):
    def test_asset_selection(self):
        release = {"tag_name": "v159.0-beta.47", "assets": [
            {"name": "camoufox-159.0-beta.47-mac.arm64.zip"},
            {"name": "camoufox-159.0-beta.47-win.x86_64.zip"},
            {"name": "fonts-bundle.tar.xz"}]}
        asset = setup_mod.select_camoucat_asset(release, "Windows", "AMD64")
        self.assertTrue(asset["name"].endswith("-win.x86_64.zip"))
        with self.assertRaises(RuntimeError):
            setup_mod.select_camoucat_asset(release, "Linux", "riscv64")

    def test_download_engine_mocked_with_digest(self):
        payload = _zip_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        suffix = setup_mod.camoucat_asset_suffix()
        release = {"tag_name": "v159", "assets": [{
            "name": f"camoufox-159{suffix}",
            "browser_download_url": "https://example.invalid/engine.zip",
            "digest": f"sha256:{digest}"}]}

        def opener(url):
            if "api.github.com" in url:
                return io.BytesIO(json.dumps(release).encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_engine(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.name, "camoucat-bin")
            self.assertTrue(binary.exists())

    def test_download_engine_bad_digest_refused(self):
        payload = _zip_bytes()
        suffix = setup_mod.camoucat_asset_suffix()
        release = {"tag_name": "v159", "assets": [{
            "name": f"camoufox-159{suffix}",
            "browser_download_url": "https://example.invalid/e.zip",
            "digest": "sha256:" + "0" * 64}]}

        def opener(url):
            return io.BytesIO(json.dumps(release).encode()
                              if "api.github.com" in url else payload)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                setup_mod.download_engine(Path(tmp), log=lambda *a: None,
                                          opener=opener)

    def test_frozen_prefers_direct_download_no_python(self):
        fake = Path("/tmp/camoucat-bin")
        with mock.patch.object(setup_mod.engine_mod, "find_camoufox",
                               return_value=None):
            result = setup_mod.ensure_engine(
                ROOT, log=lambda *a: None, frozen=True,
                which=lambda n: None,
                downloader=lambda home, log=None, opener=None: fake)
        self.assertEqual(result, fake)

    def test_windowsapps_alias_ignored(self):
        which = lambda n: (r"C:\Users\x\AppData\Local\Microsoft\WindowsApps"
                           r"\python3.exe" if n == "python3" else None)
        self.assertIsNone(setup_mod.find_system_python(which))
        which2 = lambda n: r"C:\Python312\python.exe" if n == "python" else which(n)
        self.assertIn("Python312", setup_mod.find_system_python(which2))


class Pep668Tests(unittest.TestCase):
    def test_venv_created_and_used(self):
        cmds = []
        fake_binary = Path("/tmp/camoucat-bin")
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(setup_mod, "externally_managed",
                                  return_value=True), \
                mock.patch.object(setup_mod.engine_mod, "find_camoufox",
                                  side_effect=[None, fake_binary]):
            result = setup_mod.ensure_engine(
                ROOT, log=lambda *a: None, frozen=False, home=Path(tmp),
                runner=lambda cmd: cmds.append(cmd) or 0)
        self.assertEqual(result, fake_binary)
        self.assertIn("venv", cmds[0])               # venv creation first
        self.assertIn("venv", cmds[1][0])            # pip via venv python
        self.assertEqual(cmds[1][-1], "camoucat[geoip]")


class MigrationTests(unittest.TestCase):
    def test_both_config_env_prefixes(self):
        env = camou_config_env({"timezone": "UTC"}, chunk_size=8)
        camou = "".join(env[k] for k in sorted(env)
                        if k.startswith("CAMOU_CONFIG_"))
        cat = "".join(env[k] for k in sorted(env)
                      if k.startswith("CAMOUCAT_CONFIG_"))
        self.assertEqual(camou, cat)
        self.assertIn("UTC", camou)

    def test_install_hint_camoucat(self):
        from launcher.engine import INSTALL_HINT
        self.assertIn("camoucat[geoip]", INSTALL_HINT)
        self.assertIn("CAMOUCAT_PATH", INSTALL_HINT)


class FirstLaunchTests(unittest.TestCase):
    def test_auto_setup_complete_with_tor(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            store.create("work", proxy_mode="tor")
            calls = {}

            def fake_run_setup(home, root, with_tor=True, log=print):
                calls["with_tor"] = with_tor
                return {"engine": "/tmp/camoucat-bin",
                        "policies": "/tmp/p.json", "tor": "/tmp/tor"}

            class FakeProc:
                pid = 4242
                returncode = 0
                def wait(self):
                    return 0

            with mock.patch("launcher.setup.run_setup", fake_run_setup), \
                    mock.patch("launcher.profiles.engine_mod.find_camoufox",
                               return_value=None), \
                    mock.patch.object(store, "_start_forwarder",
                                      return_value=(mock.Mock(port=9999),
                                                    None, 9050)), \
                    mock.patch.object(store, "kill_switch_gate",
                                      return_value={"warnings": [],
                                                    "geo": None}), \
                    mock.patch.object(store, "_apply_geoip",
                                      return_value=None), \
                    mock.patch("launcher.profiles.subprocess.Popen",
                               return_value=FakeProc()):
                store.launch("work")
            self.assertTrue(calls["with_tor"])

    def test_kill_switch_gate_retries_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(home=Path(tmp), project_root=ROOT)
            profile = store.create("work", proxy_mode="tor")
            from launcher.geoip import geo_from_country
            geo = geo_from_country("DE", ip="5.6.7.8")
            attempts = {"n": 0}

            def flaky(port):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise TimeoutError("slow first circuit")
                return geo

            report = store.kill_switch_gate(
                profile, 1234, {}, exit_lookup=flaky,
                direct_lookup=lambda: geo_from_country("PK", ip="1.1.1.1"))
            self.assertEqual(attempts["n"], 2)
            self.assertEqual(report["exit_ip"], "5.6.7.8")


class GuiHelperTests(unittest.TestCase):
    def test_setup_summary_human(self):
        text = setup_summary({"engine": "/e/camoucat-bin",
                              "policies": "/e/distribution/policies.json",
                              "tor": "/h/tor-bundle/tor/tor"})
        self.assertIn("Setup complete", text)
        self.assertNotIn("{", text)
        self.assertIn("uBlock", text)

    def test_no_selection_and_launch_status(self):
        self.assertIn("Select a profile first",
                      no_selection_message("Launch"))
        self.assertIn("Starting Tor", launch_status("work", "tor"))
        self.assertIn("Verifying exit IP", launch_status("work", "custom"))


if __name__ == "__main__":
    unittest.main()
