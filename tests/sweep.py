"""False-positive sweep: scan popular (known-good) packages and print verdicts. Usage: python tests/sweep.py [quick]"""
import asyncio
import sys
import time

sys.path.insert(0, "tests")
from helpers import load_fixture  # noqa: E402

from vigil.analysis.scoring import score_findings  # noqa: E402
from vigil.analysis.static.engine import analyze_package  # noqa: E402
from vigil.scanner import scan_package  # noqa: E402

FIXTURES = [("npm-exfil", "npm", ""), ("npm-obfuscated", "npm", ""), ("npm-benign", "npm", ""), ("py-steal", "pypi", "sdist"),
            ("py-exec", "pypi", "wheel"), ("py-pth", "pypi", "wheel"), ("py-benign", "pypi", "wheel")]
NPM = ["esbuild", "bcrypt", "sharp", "puppeteer", "electron", "core-js", "husky", "sqlite3", "canvas", "node-sass", "nodemon",
       "@swc/core", "prisma", "cypress", "playwright", "protobufjs", "fsevents", "msw", "lefthook", "@sentry/cli", "axios",
       "lodash", "express", "react"]
PYPI = ["requests", "numpy", "pyyaml", "cryptography", "psycopg2", "lxml", "pillow", "grpcio", "pandas", "django", "boto3",
        "setuptools", "pycrypto", "mysqlclient"]


async def main(quick: bool) -> None:
    for name, eco, prefix in FIXTURES:
        r = analyze_package(load_fixture(name, prefix), eco)
        print(f"  fixture {name:16} {score_findings(r.findings)[0]}")
    pkgs = [("npm", n) for n in NPM] + [("pypi", n) for n in PYPI if not (quick and n in ("numpy", "pandas", "django", "pillow"))]
    sem = asyncio.Semaphore(4)

    async def one(eco, n):
        async with sem:
            t = time.time()
            try:
                r = await scan_package(eco, n, dynamic=False, deps=False)
            except Exception as e:
                return f"  {eco}/{n}: ERROR {e}"
            top = sorted(r.findings, key=lambda f: -f.severity.rank * f.confidence)[:3]
            return (f"  {r.verdict:10} {r.score:3} {eco}/{n}@{r.version} {time.time() - t:.0f}s | "
                    + "; ".join(f"{f.severity.value[:4]} {f.rule}@{(f.context or '')[:4]} {str(f.evidence.get('target', ''))[:40]}" for f in top))

    for line in await asyncio.gather(*(one(e, n) for e, n in pkgs)):
        print(line)


if __name__ == "__main__":
    asyncio.run(main("quick" in sys.argv))
