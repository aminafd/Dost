# PyInstaller spec for the Dost launcher executables.
# Build:  pyinstaller dost.spec --noconfirm
# Output: dist/Dost.exe + dist/DostCLI.exe (Windows)
#   Dost.exe    console=False -- double-click GUI, no black cmd window
#               behind it. With CLI args it still runs the command,
#               but silently (no console to print to); use DostCLI.exe
#               for terminal work.
#   DostCLI.exe console=True  -- same entry point, for CLI use
#               (DostCLI.exe doctor / profile list / setup ...).
# Note: this packages the launcher only. The Camoucat browser binary
# and Tor are NOT bundled; first-run setup downloads them (stripped
# .tar.xz mirror, resumable, checksum-verified) into <DOST_HOME>/engine
# and <DOST_HOME>/tor-bundle.

a = Analysis(
    ["dost_app.py"],
    pathex=[],
    binaries=[],
    datas=[
        ("profile_template", "profile_template"),
        ("distribution", "distribution"),
    ],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

_COMMON = dict(
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

exe_gui = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="Dost",
    console=False,  # GUI: no command-prompt window behind the dashboard
    **_COMMON,
)

exe_cli = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="DostCLI",
    console=True,  # CLI: output/errors visible in the terminal
    **_COMMON,
)
