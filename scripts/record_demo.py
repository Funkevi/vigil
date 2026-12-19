"""Record the README screenshots and demo GIF by driving the real app with real data.

    set PLAYWRIGHT_BROWSERS_PATH=D:\\DevCache\\ms-playwright
    python -I scripts/record_demo.py [--port 8820] [--no-sandbox]

Everything shown is real:
* registry packages are looked up live (a real npm squat, real popular packages, a real version diff);
* malware comes from the DataDog dataset in eval/data/malicious: read from its encrypted zip in memory and
  posted to the local server's upload API. It is never written to disk unencrypted and never executed;
* the project scan uses Vigil's own web/package-lock.json;
* the Accuracy page shows eval/results/latest.json from the real benchmark.

A throwaway data directory is used, so History shows only these scans.
Output: docs/images/*.png and docs/demo.gif.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from PIL import Image  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from vigil.evaluation import read_sample  # noqa: E402

IMG = ROOT / "docs" / "images"
W, H = 1280, 800
FRAMES: list[tuple[Image.Image, int]] = []  # (frame, duration ms)


def api(base: str, path: str, body: dict | None = None, raw: tuple[bytes, str] | None = None) -> dict:
    if raw is not None:
        data, ctype = raw
        req = urllib.request.Request(base + path, data=data, headers={"Content-Type": ctype}, method="POST")
    elif body is not None:
        req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"},
                                     method="POST")
    else:
        req = urllib.request.Request(base + path)
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def wait_job(base: str, job: dict, timeout: float = 900) -> str:
    if job.get("result_id"):
        return job["result_id"]
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = api(base, f"/api/jobs/{job['job_id']}")
        for ev in st.get("events", []):
            if ev.get("type") == "done":
                return ev["result_id"]
            if ev.get("type") == "error":
                raise RuntimeError(ev)
        time.sleep(1.5)
    raise TimeoutError(job)


def multipart(fields: dict[str, str], fname: str, data: bytes) -> tuple[bytes, str]:
    b = "----vigil-demo-boundary"
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    out.write(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{fname}"\r\n'
              f"Content-Type: application/octet-stream\r\n\r\n".encode())
    out.write(data)
    out.write(f"\r\n--{b}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={b}"


def upload_sample(base: str, name: str) -> str:
    """Post a real DataDog sample to the local server straight from memory."""
    man = json.loads((ROOT / "eval/data/malicious/manifest.json").read_text(encoding="utf-8"))
    m = next(x for x in man if x["name"] == name)
    fname, data = read_sample(ROOT / "eval/data/malicious" / m["file"])
    if not fname.endswith((".whl", ".tgz")) and fname.endswith(".tar.gz") and m["ecosystem"] == "npm":
        fname = f"{name.replace('/', '-')}-{m['version']}.tgz"
    elif fname.endswith(".tar.gz"):
        fname = f"{name}-{m['version']}.tar.gz"
    body, ctype = multipart({"ecosystem": m["ecosystem"], "dynamic": "false"}, fname, data)
    return wait_job(base, api(base, "/api/upload", raw=(body, ctype)))


def snap(page, name: str | None = None, ms: int = 1600, full: bool = False) -> None:
    png = page.screenshot(full_page=full)
    if name:
        IMG.mkdir(parents=True, exist_ok=True)
        (IMG / f"{name}.png").write_bytes(png)
    if not full:
        FRAMES.append((Image.open(io.BytesIO(png)).convert("RGB"), ms))


def settle(page, ms: int = 900) -> None:
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(ms)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8820)
    ap.add_argument("--no-sandbox", action="store_true", help="skip the (slow) sandbox detonation of a real package")
    a = ap.parse_args()
    base = f"http://127.0.0.1:{a.port}"
    data_dir = Path(os.environ.get("VIGIL_DEMO_DATA", "D:/DevCache/vigil-demo-data"))
    shutil.rmtree(data_dir, ignore_errors=True)
    env = dict(os.environ, VIGIL_DATA_DIR=str(data_dir), PYTHONIOENCODING="utf-8")
    env.setdefault("VIGIL_DOCKER", "wsl -d VigilLab -u root -- docker")
    exe = ROOT / ".venv" / ("Scripts/vigil.exe" if os.name == "nt" else "bin/vigil")
    server = subprocess.Popen([str(exe), "serve", "--port", str(a.port)], env=env, cwd=ROOT,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                api(base, "/api/health")
                break
            except OSError:
                time.sleep(1)
        record(base, not a.no_sandbox)
    finally:
        server.terminate()
    # GIF: 1024 px wide, ~1.6 s per frame
    frames = [f.resize((1024, int(1024 * f.height / f.width)), Image.LANCZOS) for f, _ in FRAMES]
    pal = [f.quantize(colors=200, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f in frames]
    pal[0].save(ROOT / "docs" / "demo.gif", save_all=True, append_images=pal[1:], duration=[d for _, d in FRAMES],
                loop=0, optimize=True)
    print(f"{len(FRAMES)} frames -> docs/demo.gif; screenshots in {IMG}")


def record(base: str, sandbox: bool) -> None:
    # results prepared through the API while the browser starts
    worm = upload_sample(base, "url-encode-decode")
    backdoor = upload_sample(base, "argoncrypt")
    pypi_mal = upload_sample(base, "pycolorlib3")
    clean = wait_job(base, api(base, "/api/scan", {"ecosystem": "npm", "name": "express", "deps": True}))
    lock = (ROOT / "web/package-lock.json").read_text(encoding="utf-8")
    project = wait_job(base, api(base, "/api/project", {"files": [{"name": "package-lock.json", "text": lock}],
                                                        "deep": 5, "name": "vigil web app"}))
    diff = wait_job(base, api(base, "/api/diff", {"ecosystem": "npm", "name": "axios",
                                                  "from_version": "1.7.8", "to_version": "1.7.9"}))
    dyn = wait_job(base, api(base, "/api/scan", {"ecosystem": "npm", "name": "is-number", "dynamic": True,
                                                 "deps": False, "fresh": True}), 1200) if sandbox else None

    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": W, "height": H}, color_scheme="dark")
        page.goto(base + "/")
        page.evaluate("localStorage.setItem('vigil.prefs', JSON.stringify({theme:'midnight', motion:true}))")
        page.goto(base + "/")
        settle(page, 1500)
        snap(page, "home", 2200)

        # live scan of a real squat, typed into the search box
        page.fill("input[aria-label='Package name']", "")
        page.type("input[aria-label='Package name']", "lodahs", delay=90)
        snap(page, None, 900)
        page.keyboard.press("Enter")
        page.wait_for_timeout(700)
        snap(page, "live-progress", 1300)
        page.wait_for_url("**/r/**", timeout=180_000)
        settle(page, 1200)
        snap(page, "typosquat", 2400)

        # real worm sample from the DataDog dataset
        page.goto(f"{base}/r/{worm}")
        settle(page, 1500)
        snap(page, "malware-overview", 2600)
        page.mouse.wheel(0, 520)
        page.wait_for_timeout(700)
        snap(page, "attack-flow", 2600)
        page.goto(f"{base}/r/{backdoor}")
        settle(page, 1200)
        snap(page, "backdoor-overview", 2200)
        page.get_by_role("tab", name="Findings").click()
        page.wait_for_timeout(800)
        snap(page, "findings", 2400)
        page.get_by_role("tab", name="Code").click()
        page.wait_for_timeout(800)
        snap(page, "decoded-code", 2000)
        page.goto(f"{base}/r/{pypi_mal}")
        settle(page, 1200)
        snap(page, "pypi-malware", 2200)

        page.goto(f"{base}/r/{clean}")
        settle(page, 1200)
        snap(page, "clean-package", 2000)
        page.get_by_role("tab", name="Provenance").click()
        page.wait_for_timeout(800)
        snap(page, "provenance", 1800)

        if dyn:
            page.goto(f"{base}/r/{dyn}")
            settle(page, 1200)
            page.get_by_role("tab", name="Sandbox").click()
            page.wait_for_timeout(900)
            snap(page, "sandbox", 2200)

        page.goto(f"{base}/r/{project}")
        settle(page, 1500)
        snap(page, "project", 2200)
        page.goto(f"{base}/r/{diff}")
        settle(page, 1500)
        snap(page, "diff", 2000)
        page.goto(base + "/history")
        settle(page, 900)
        snap(page, "history", 1600)
        page.goto(base + "/evaluation")
        settle(page, 1500)
        snap(page, "accuracy", 2400)
        page.mouse.wheel(0, 650)
        page.wait_for_timeout(700)
        snap(page, "accuracy-detail", 2200)

        # themes
        page.goto(base + "/")
        settle(page, 800)
        page.get_by_role("button", name="Appearance").click()
        page.wait_for_timeout(500)
        snap(page, "themes", 1800)
        for t in ("Ocean", "Paper"):
            page.get_by_role("radio", name=t).click()
            page.wait_for_timeout(900)
            snap(page, f"theme-{t.lower()}", 1300)
        page.get_by_role("radio", name="Midnight").click()
        page.keyboard.press("Escape")
        page.goto(f"{base}/r/{worm}")
        page.evaluate("localStorage.setItem('vigil.prefs', JSON.stringify({theme:'paper', motion:true}))")
        page.goto(f"{base}/r/{worm}")
        settle(page, 1200)
        snap(page, "malware-light", 2000)
        page.evaluate("localStorage.setItem('vigil.prefs', JSON.stringify({theme:'midnight', motion:true}))")

        page.goto(base + "/about")
        settle(page, 900)
        snap(page, "how-it-works", 2000)

        mob = b.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2, color_scheme="dark")
        mob.goto(f"{base}/r/{worm}")
        settle(mob, 1500)
        (IMG / "mobile.png").write_bytes(mob.screenshot())
        b.close()


if __name__ == "__main__":
    main()
