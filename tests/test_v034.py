"""v0.3.4 tests: slim mirror-latest engine (.tar.xz, stripped),
resumable Range downloads, compat zip fallback. Dummy server only."""
import hashlib
import http.server
import io
import os
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from launcher import setup as setup_mod

PAYLOAD = b"0123456789" * 1000


class _RangeHandler(http.server.BaseHTTPRequestHandler):
    honor_range = True
    seen_ranges = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        rng = self.headers.get("Range")
        type(self).seen_ranges.append(rng)
        if rng and type(self).honor_range:
            start = int(rng.split("=")[1].rstrip("-"))
            body = PAYLOAD[start:]
            self.send_response(206)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Range",
                             f"bytes {start}-{len(PAYLOAD)-1}/{len(PAYLOAD)}")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)


def _serve(honor=True):
    _RangeHandler.honor_range = honor
    _RangeHandler.seen_ranges = []
    srv = http.server.HTTPServer(("127.0.0.1", 0), _RangeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/file.bin"


class ResumeTests(unittest.TestCase):
    def test_resume_appends_on_206(self):
        srv, url = _serve(honor=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "file.bin"
                Path(str(dest) + ".part").write_bytes(PAYLOAD[:4000])
                setup_mod.download_with_resume(url, dest, log=lambda *a: None)
                self.assertEqual(dest.read_bytes(), PAYLOAD)
                self.assertFalse(Path(str(dest) + ".part").exists())
            self.assertIn("bytes=4000-", _RangeHandler.seen_ranges)
        finally:
            srv.shutdown(); srv.server_close()

    def test_restart_on_200(self):
        srv, url = _serve(honor=False)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "file.bin"
                Path(str(dest) + ".part").write_bytes(b"stale-junk")
                setup_mod.download_with_resume(url, dest, log=lambda *a: None)
                self.assertEqual(dest.read_bytes(), PAYLOAD)
        finally:
            srv.shutdown(); srv.server_close()


def _tar_xz_bytes(name="camoucat/camoucat-bin", data=b"fake-binary"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TarXzTests(unittest.TestCase):
    def test_extract_tar_xz(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "engine.tar.xz"
            archive.write_bytes(_tar_xz_bytes())
            setup_mod.safe_extract_tar_xz(archive, Path(tmp) / "out")
            self.assertEqual(
                (Path(tmp) / "out/camoucat/camoucat-bin").read_bytes(),
                b"fake-binary")

    def test_traversal_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "evil.tar.xz"
            archive.write_bytes(_tar_xz_bytes("../evil.txt", b"x"))
            with self.assertRaises(Exception):
                setup_mod.safe_extract_tar_xz(archive, Path(tmp) / "out")
            self.assertFalse((Path(tmp) / "evil.txt").exists())


class MirrorUrlTests(unittest.TestCase):
    def test_mirror_base_default_and_override(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                setup_mod.mirror_base(),
                "https://github.com/fazalafd/Dost/releases/download/mirror-latest")
            self.assertEqual(setup_mod.mirror_bases(),
                             [setup_mod.MIRROR_BASE,
                              setup_mod.LEGACY_MIRROR_BASE])
        with mock.patch.dict(os.environ,
                             {"DOST_MIRROR_BASE": "https://github.com/fazalafd/dost-engine/releases/download/latest/"}):
            self.assertEqual(
                setup_mod.mirror_bases(),
                ["https://github.com/fazalafd/dost-engine/releases/download/latest"])

    def test_engine_tar_xz_first_from_mirror_latest(self):
        payload = _tar_xz_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        seen = []

        def opener(url):
            seen.append(url)
            if url.endswith(".sha256"):
                return io.BytesIO(f"{digest}\n".encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_engine(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.name, "camoucat-bin")
        self.assertTrue(seen[0].startswith(
            "https://github.com/fazalafd/Dost/releases/download/mirror-latest/"
            "camoucat-"), seen)
        self.assertTrue(seen[0].endswith(".tar.xz.sha256"), seen)
        self.assertFalse(any("api.github.com" in u for u in seen))

    def test_engine_zip_compat_fallback(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("camoucat/camoucat-bin", "fake-binary")
        payload = buf.getvalue()
        digest = hashlib.sha256(payload).hexdigest()
        seen = []

        def opener(url):
            seen.append(url)
            if ".tar.xz" in url:
                raise urllib.error.HTTPError(url, 404, "nf", None, None)
            if url.endswith(".sha256"):
                return io.BytesIO(f"{digest}\n".encode())
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            binary = setup_mod.download_engine(
                Path(tmp), log=lambda *a: None, opener=opener)
            self.assertEqual(binary.name, "camoucat-bin")
        self.assertTrue(any(u.endswith(".zip.sha256") for u in seen))


if __name__ == "__main__":
    unittest.main()
