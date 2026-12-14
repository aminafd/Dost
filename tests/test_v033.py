"""v0.3.3 tests: Dost release mirror for engine + Tor downloads.
No network: mock openers only."""
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from launcher import setup as setup_mod

ROOT = Path(__file__).resolve().parent.parent


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("camoucat/camoucat-bin", "fake-binary")
    return buf.getvalue()


def _tar_bytes():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"fake-tor-binary"
        info = tarfile.TarInfo("tor/tor")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _404(url):
    raise urllib.error.HTTPError(url, 404, "not found", None, None)


class MirrorPlatformTests(unittest.TestCase):
    def test_tags(self):
        self.assertEqual(setup_mod.mirror_platform("Windows", "AMD64"), "win64")
        self.assertEqual(setup_mod.mirror_platform("Linux", "x86_64"), "linux64")
        self.assertEqual(setup_mod.mirror_platform("Linux", "aarch64"),
                         "linux-arm64")
        self.assertEqual(setup_mod.mirror_platform("Darwin", "arm64"),
                         "macos-arm64")
        self.assertEqual(setup_mod.mirror_platform("Darwin", "x86_64"),
                         "macos-x64")
        with self.assertRaises(RuntimeError):
            setup_mod.mirror_platform("Linux", "riscv64")

    def test_parse_sha256_file(self):
        digest = "a" * 64
        self.assertEqual(
            setup_mod.parse_sha256_file(f"{digest}  camoucat-win64.zip\n"),
            digest)
        with self.assertRaises(RuntimeError):
            setup_mod.parse_sha256_file("no digest here")


class EngineMirrorTests(unittest.TestCase):
    def test_mirror_first_no_api_call(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as tar:
            data = b"fake-binary"
            info = tarfile.TarInfo("camoucat/camoucat-bin")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        payload = buf.getvalue()
        digest = hashlib.sha256(payload).hexdigest()
        seen = []

        def opener(url):
            seen.append(url)
            if url.endswith(".sha256"):
                return io.BytesIO(f"{digest}  x.zip\n".encode())
            if "fazalafd/Dost/releases/download/mirror-latest/camoucat-" in url:
                return io.BytesIO(payload)
            raise AssertionError(f"unexpected URL {url}")

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_engine(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.name, "camoucat-bin")
        self.assertFalse(any("api.github.com" in u for u in seen))

    def test_mirror_404_falls_back_upstream(self):
        payload = _zip_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        suffix = setup_mod.camoucat_asset_suffix()
        release = {"tag_name": "v159", "assets": [{
            "name": f"camoufox-159{suffix}",
            "browser_download_url": "https://example.invalid/engine.zip",
            "digest": f"sha256:{digest}"}]}

        def opener(url):
            if "fazalafd/Dost" in url:
                return _404(url)
            if "api.github.com" in url:
                return io.BytesIO(json.dumps(release).encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_engine(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.name, "camoucat-bin")

    def test_mirror_bad_checksum_refused_no_fallback(self):
        payload = _zip_bytes()
        seen = []

        def opener(url):
            seen.append(url)
            if url.endswith(".sha256"):
                return io.BytesIO(("0" * 64 + "  x.zip\n").encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(setup_mod.MirrorChecksumError):
                setup_mod.download_engine(
                    Path(tmp), log=lambda *a: None, opener=opener)
            # No upstream API call after a checksum mismatch.
            self.assertFalse(any("api.github.com" in u for u in seen))
            # Corrupt archive removed, nothing extracted.
            self.assertFalse(list((Path(tmp) / "engine").glob("camoucat-*")))


class TorMirrorTests(unittest.TestCase):
    def test_tor_mirror_first(self):
        payload = _tar_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        seen = []

        def opener(url):
            seen.append(url)
            if url.endswith(".sha256"):
                return io.BytesIO(f"{digest}  tor.tar.gz\n".encode())
            if "fazalafd/Dost/releases/download/mirror-latest/tor-" in url:
                return io.BytesIO(payload)
            raise AssertionError(f"unexpected URL {url}")

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_tor(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.read_bytes(), b"fake-tor-binary")
        self.assertFalse(any("torproject.org" in u for u in seen))

    def test_tor_mirror_404_falls_back_upstream(self):
        payload = _tar_bytes()
        filename = setup_mod.tor_bundle_name("Linux", "x86_64")
        sums = f"{hashlib.sha256(payload).hexdigest()}  {filename}\n".encode()

        def opener(url):
            if "fazalafd/Dost" in url:
                return _404(url)
            if url.endswith("sha256sums-signed-build.txt"):
                return io.BytesIO(sums)
            if url.endswith(filename):
                return io.BytesIO(payload)
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(setup_mod, "tor_bundle_name",
                                   return_value=filename):
                binary = setup_mod.download_tor(
                    Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.read_bytes(), b"fake-tor-binary")

    def test_tor_mirror_bad_checksum_refused(self):
        payload = _tar_bytes()

        def opener(url):
            if url.endswith(".sha256"):
                return io.BytesIO(("0" * 64 + "  tor.tar.gz\n").encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(setup_mod.MirrorChecksumError):
                setup_mod.download_tor(
                    Path(tmp), log=lambda *a: None, opener=opener)


if __name__ == "__main__":
    unittest.main()
