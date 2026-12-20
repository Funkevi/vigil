"""Vigil desktop entry point (used for the Windows exe).

* Double-clicked (no arguments): starts the local server on a free port and opens Vigil in its own app window
  (Microsoft Edge in app mode, with a private profile), and shuts the server down when the window is closed.
* Run from a terminal with arguments: behaves exactly like the `vigil` CLI, e.g. `Vigil.exe scan npm:lodash`.

Everything the app writes (scan history, caches, the window's browser profile, temp files) goes to a `VigilData`
folder next to the exe, so a copy on a USB stick or a D: drive stays self-contained.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
DATA = Path(os.environ.get("VIGIL_DATA_DIR", HERE / "VigilData"))


def _prepare_env() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = DATA / "tmp"
    tmp.mkdir(exist_ok=True)
    os.environ.setdefault("VIGIL_DATA_DIR", str(DATA))
    os.environ["TEMP"] = os.environ["TMP"] = str(tmp)
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    if os.name == "nt":  # print arrows, dashes and box drawing on any console code page
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if "VIGIL_DOCKER" not in os.environ and not shutil.which("docker") and os.name == "nt":
        # the sandbox can use Docker inside a WSL distro: VIGIL_WSL_DISTRO, or a distro named VigilLab if present
        distro = os.environ.get("VIGIL_WSL_DISTRO") or _wsl_distro("VigilLab")
        if distro:
            os.environ["VIGIL_DOCKER"] = f"wsl -d {distro} -u root -- docker"
            # a stopped distro needs a few seconds to boot Docker; start it now so the sandbox is ready sooner
            threading.Thread(target=lambda: subprocess.run(
                ["wsl", "-d", distro, "-u", "root", "--", "docker", "info"], capture_output=True, timeout=90,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)), daemon=True).start()


def _wsl_distro(name: str) -> str | None:
    try:
        out = subprocess.run(["wsl", "-l", "-q"], capture_output=True, timeout=10,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
        names = out.decode("utf-16-le", errors="ignore").replace("\x00", "").split()
        return name if name in names else None
    except Exception:
        return None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _edge() -> str | None:
    for p in (os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", ""), os.environ.get("LOCALAPPDATA", "")):
        exe = Path(p) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if p and exe.exists():
            return str(exe)
    return shutil.which("msedge")


def _hide_own_console() -> None:
    """When double-clicked, Windows gives the exe its own console; hide it (it is not ours when run from a shell)."""
    if os.name != "nt":
        return
    import ctypes
    k = ctypes.windll.kernel32
    if k.GetConsoleProcessList((ctypes.c_uint * 4)(), 4) <= 1:
        hwnd = k.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)


def run_app() -> None:
    import uvicorn

    from vigil.server.app import app

    port = _free_port()
    url = f"http://127.0.0.1:{port}/"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(200):
        try:
            urllib.request.urlopen(url + "api/health", timeout=1)
            break
        except OSError:
            time.sleep(0.1)

    edge = _edge()
    if edge:
        profile = DATA / "window"
        win = subprocess.Popen([edge, f"--app={url}", f"--user-data-dir={profile}", "--no-first-run",
                                "--no-default-browser-check", "--window-size=1360,900", "--disable-features=Translate"])
        win.wait()
        # Edge can hand the window to a child process; wait until nothing uses our private profile any more
        lock = profile / "lockfile"
        for _ in range(36000):
            time.sleep(1)
            try:
                if lock.exists():
                    lock.unlink()  # succeeds only once Edge has let go of the profile
                break
            except OSError:
                continue
    else:
        webbrowser.open(url)
        print(f"Vigil is running at {url}  (close this window to stop it)")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    server.should_exit = True


def main() -> None:
    _prepare_env()
    if len(sys.argv) > 1:
        from vigil.cli import app as cli
        cli(prog_name="Vigil")
        return
    _hide_own_console()
    run_app()


if __name__ == "__main__":
    main()
