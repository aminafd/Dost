"""Dost executable entry point.

No arguments (double-clicked .exe) -> GUI.
With arguments -> CLI, e.g. `Dost.exe profile list`, `Dost.exe doctor`.
"""
import sys

from launcher.cli import main as cli_main
from launcher.gui import run_gui
from launcher.profiles import ProfileStore

if __name__ == "__main__":
    if len(sys.argv) > 1:
        raise SystemExit(cli_main())
    store = ProfileStore()
    store.home.mkdir(parents=True, exist_ok=True)
    store.profiles_dir.mkdir(parents=True, exist_ok=True)
    raise SystemExit(run_gui(store))
