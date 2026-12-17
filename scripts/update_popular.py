"""Refresh the popular-package lists used for typosquatting detection.

Sources:
  * PyPI: hugovk/top-pypi-packages (30-day download counts from BigQuery/ClickHouse)
  * npm:  the `npm-high-impact` package (top packages by downloads and dependents)

Usage:  python scripts/update_popular.py
"""
from __future__ import annotations

import io
import json
import re
import sys
import tarfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "vigil" / "data"
UA = {"User-Agent": "vigil-scanner/0.1 (+https://github.com/Funkevi/vigil)"}


def update_pypi(limit: int = 15000) -> int:
    r = httpx.get(
        "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json",
        headers=UA, follow_redirects=True, timeout=60,
    )
    r.raise_for_status()
    rows = r.json()["rows"][:limit]
    lines = [f"{row['project']}\t{row['download_count']}" for row in rows]
    (DATA / "popular_pypi.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def update_npm() -> int:
    meta = httpx.get("https://registry.npmjs.org/npm-high-impact/latest", headers=UA, timeout=60).json()
    tgz = httpx.get(meta["dist"]["tarball"], headers=UA, timeout=60, follow_redirects=True).content
    names: list[str] = []
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as tf:
        # `top.js` is the union ordered by impact; the others add more names.
        for member in ("package/lib/top.js", "package/lib/top-download.js", "package/lib/top-dependent.js"):
            try:
                src = tf.extractfile(member).read().decode("utf-8")  # type: ignore[union-attr]
            except KeyError:
                continue
            for name in re.findall(r"'((?:@[^'/]+/)?[^'\s]+)'", src):
                if name not in seen:
                    seen.add(name)
                    names.append(name)
    # Rank is the list order; we store a synthetic weight that decays with rank.
    lines = [f"{n}\t{max(1, 10_000_000 // (i + 1))}" for i, n in enumerate(names)]
    (DATA / "popular_npm.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


if __name__ == "__main__":
    DATA.mkdir(parents=True, exist_ok=True)
    print("pypi:", update_pypi())
    print("npm:", update_npm())
    sys.exit(0)
