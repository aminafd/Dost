"""Dost executable entry point (shared by Dost.exe and DostCLI.exe).

No arguments (double-clicked Dost.exe) -> GUI dashboard; Dost.exe is
built windowed (console=False) so no black cmd window opens behind it.
With arguments -> CLI, e.g. `DostCLI.exe profile list`,
`DostCLI.exe doctor`. Dost.exe with args runs the same command but
silently (windowed build has no console to print to) -- use
DostCLI.exe (console=True) for terminal work.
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
