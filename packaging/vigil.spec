# PyInstaller spec for the Vigil Windows app.  Build with:  powershell -File packaging\build_exe.ps1
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).parent

datas = [
    (str(ROOT / "web" / "dist"), "web/dist"),                       # the React UI
    (str(ROOT / "sandbox"), "sandbox"),                              # gVisor detonation image recipe
    (str(ROOT / "vigil" / "data"), "vigil/data"),                    # popular-package lists for typosquat checks
    (str(ROOT / "eval" / "results" / "latest.json"), "eval/results"),  # benchmark shown on the Accuracy page
]
binaries, hiddenimports = [], []
for pkg in ("sigstore", "sigstore_models", "sigstore_protobuf_specs", "pypi_attestations", "tree_sitter",
            "tree_sitter_javascript", "rapidfuzz", "certifi", "rfc8785", "tuf", "securesystemslib"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass
hiddenimports += collect_submodules("uvicorn") + collect_submodules("vigil") + ["multipart", "python_multipart"]

a = Analysis(
    [str(ROOT / "packaging" / "vigil_desktop.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "pytest", "playwright", "PIL", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Vigil",
    icon=str(ROOT / "packaging" / "vigil.ico"),
    console=True,          # so `Vigil.exe scan ...` works in a terminal; the window hides itself when double-clicked
    version=str(ROOT / "packaging" / "version.txt"),
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="Vigil")
