"""v0.3.5: Windows polish -- DOST_HOME/engine recursive discovery,
GUI progress helpers + setup progress callback, dual-exe spec."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from launcher import engine as engine_mod
from launcher import gui as gui_mod
from launcher import setup as setup_mod

ROOT = Path(__file__).resolve().parent.parent


def _touch(path: Path, mtime: float | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fake")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


class EngineDiscoveryTests(unittest.TestCase):
    def setUp(self):
        # Isolate from real env/cache.
        env = {k: v for k, v in os.environ.items()
               if k not in ("CAMOUCAT_PATH", "CAMOUFOX_PATH",
                            "CAMOUFOX_EXECUTABLE_PATH", "DOST_HOME")}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        cache = mock.patch.object(engine_mod, "cache_dirs", return_value=[])
        cache.start()
        self.addCleanup(cache.stop)

    def test_home_engine_nested_exe_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            binary = _touch(home / "engine" / "camoucat" / "camoucat.exe")
            self.assertEqual(
                engine_mod.find_camoufox(home=home), binary)

    def test_home_engine_bin_exe_and_posix_names(self):
        for name in ("camoucat-bin.exe", "camoufox.exe", "camoucat",
                     "camoucat-bin"):
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                binary = _touch(home / "engine" / "deep" / "nest" / name)
                self.assertEqual(
                    engine_mod.find_camoufox(home=home), binary, name)

    def test_dost_home_env_used_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            binary = _touch(home / "engine" / "camoucat.exe")
            with mock.patch.dict(os.environ, {"DOST_HOME": str(home)}):
                self.assertEqual(engine_mod.find_camoufox(), binary)
                self.assertEqual(engine_mod.dost_home(), home)

    def test_env_var_beats_home_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            _touch(home / "engine" / "camoucat.exe")
            chosen = _touch(Path(tmp) / "elsewhere" / "camoucat.exe")
            with mock.patch.dict(os.environ,
                                 {"CAMOUCAT_PATH": str(chosen)}):
                self.assertEqual(
                    engine_mod.find_camoufox(home=home), chosen)

    def test_newest_recursive_hit_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            now = time.time()
            _touch(home / "engine" / "v158" / "camoucat-bin.exe",
                   mtime=now - 1000)
            new = _touch(home / "engine" / "v159" / "camoucat-bin.exe",
                         mtime=now)
            self.assertEqual(engine_mod.find_camoufox(home=home), new)

    def test_home_unresolvable_does_not_crash(self):
        # Windows regression: env cleared -> Path.home() RuntimeError.
        with mock.patch.object(engine_mod.Path, "home",
                               side_effect=RuntimeError("no home")):
            self.assertEqual(engine_mod.dost_home(),
                             Path.cwd() / ".dost")
            with tempfile.TemporaryDirectory() as tmp:
                self.assertIsNone(
                    engine_mod.find_camoufox(home=Path(tmp)))

    def test_missing_everywhere_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(
                engine_mod.find_camoufox(home=Path(tmp)))


class _FakeResponse:
    def __init__(self, data: bytes):
        self._data = data
        self.status = 200
        self.headers = {"Content-Length": str(len(data))}

    def read(self, n=-1):
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ProgressCallbackTests(unittest.TestCase):
    def test_download_with_resume_reports_progress(self):
        data = b"x" * (600 * 1024)
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "engine.tar.xz"
            setup_mod.download_with_resume(
                "https://example.invalid/engine.tar.xz", dest,
                log=lambda *a: None,
                opener=lambda url, headers=None: _FakeResponse(data),
                progress=lambda done, total: calls.append((done, total)))
            self.assertEqual(dest.read_bytes(), data)
        self.assertTrue(calls)
        self.assertEqual(calls[0][0], 0)               # starts at 0
        self.assertEqual(calls[-1], (len(data), len(data)))  # ends full
        self.assertTrue(all(t == len(data) for _, t in calls))
        self.assertEqual([d for d, _ in calls],
                         sorted(d for d, _ in calls))  # monotonic

    def test_progress_optional_backward_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "f.bin"
            setup_mod.download_with_resume(
                "https://example.invalid/f.bin", dest,
                log=lambda *a: None,
                opener=lambda url, headers=None: _FakeResponse(b"hi"))
            self.assertEqual(dest.read_bytes(), b"hi")

    def test_gui_progress_helpers(self):
        self.assertEqual(gui_mod.progress_fraction(50, 200), 0.25)
        self.assertEqual(gui_mod.progress_fraction(300, 200), 1.0)
        self.assertIsNone(gui_mod.progress_fraction(50, 0))
        mb = 1024 * 1024
        self.assertEqual(gui_mod.format_progress(84 * mb, 200 * mb),
                         "42% (84/200 MB)")
        self.assertEqual(gui_mod.format_progress(5 * mb, 0),
                         "5 MB downloaded…")


class PackagingTests(unittest.TestCase):
    def test_spec_builds_windowed_gui_and_console_cli(self):
        spec = (ROOT / "dost.spec").read_text(encoding="utf-8")
        self.assertIn('name="Dost"', spec)
        self.assertIn("console=False", spec)
        self.assertIn('name="DostCLI"', spec)
        self.assertIn("console=True", spec)

    def test_release_workflow_ships_both_exes(self):
        workflow = (ROOT / ".github" / "workflows"
                    / "release.yml").read_text(encoding="utf-8")
        self.assertIn("DostCLI.exe init", workflow)       # smoke test
        self.assertIn("dist\\DostCLI.exe", workflow)      # zip + publish
        self.assertIn("dist/DostCLI.exe", workflow)

    def test_mirror_base_not_pointed_at_uncreated_repo(self):
        self.assertIn("fazalafd/Dost/releases/download/mirror-latest",
                      setup_mod.MIRROR_BASE)


if __name__ == "__main__":
    unittest.main()
