# PyInstaller spec for Rob's DIODE Preflight (macOS .app bundle).
#
# Build:  pyinstaller installer/macos/RobsDiodePreflight.spec
# Output: dist/Rob's DIODE Preflight.app
#
# Bundles the Tkinter GUI + the diode_preflight package (incl. the XSD data files).
# Does NOT bundle ClamAV/clamscan — --scan-with-clamav requires ClamAV installed on
# the target machine. Core check/generate/sign work standalone.

import os

from PyInstaller.utils.hooks import collect_data_files

block_cipher = None

project_root = os.path.abspath(os.path.join(os.getcwd()))

# Bundle the XSD schema files shipped inside the package.
datas = collect_data_files("diode_preflight", includes=["xsd/*.xsd"])

a = Analysis(
    ["app_main.py"],
    pathex=[os.path.join(project_root, "src")],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "diode_preflight.gui",
        "diode_preflight.checks",
        "diode_preflight.generate",
        "diode_preflight.clamav",
        "diode_preflight.sign_hook",
        "diode_preflight.signature",
        "diode_preflight.manifest",
        "diode_preflight.archive",
        "diode_preflight.policy",
        "diode_preflight.hashing",
        "diode_preflight.report",
        "diode_preflight.pathsafe",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="RobsDiodePreflight",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,  # GUI app, no terminal window
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="RobsDiodePreflight",
)

app = BUNDLE(
    coll,
    name="Rob's DIODE Preflight.app",
    icon=None,
    bundle_identifier="io.etek.robs-diode-preflight",
    info_plist={
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "0.1.0",
        "NSHighResolutionCapable": True,
        "LSMinimumSystemVersion": "11.0",
    },
)
