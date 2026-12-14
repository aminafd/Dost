# PyInstaller spec for the Dost launcher executable.
# Build:  pyinstaller dost.spec --noconfirm
# Output: dist/Dost.exe (Windows) / dist/Dost (Linux/macOS)
# Note: this packages the launcher only. The Camoufox browser binary and
# Tor are NOT bundled; Dost finds them via CAMOUFOX_PATH / pip camoufox
# cache / ./engine, as documented in README.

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

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Dost",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # keep console so CLI output/errors are visible in v0.1
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
