"""Fetch a reproducible random subset of the DataDog malicious-software-packages-dataset.

    python -I eval/fetch_datadog.py --per-eco 300 --out eval/data/malicious

* Clones only git trees (no samples), draws one version of N random packages per ecosystem with a fixed seed,
  then fetches just those blobs in batched requests.
* Samples stay exactly as published: AES/ZipCrypto archives with the password "infected". Nothing is extracted
  or executed; Vigil's evaluation opens them in memory.
* Files are written under safe names (some upstream folder names are not valid on Windows); manifest.json keeps
  the real ecosystem, category, name and version of each sample.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import subprocess
from collections import defaultdict
from pathlib import Path

REPO = "https://github.com/DataDog/malicious-software-packages-dataset.git"


def git(repo: Path, *args: str, **kw):
    return subprocess.run(["git", "-C", str(repo), "-c", "core.longpaths=true", *args], check=True, **kw)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-eco", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--clone", type=Path, default=Path("eval/data/datadog"))
    ap.add_argument("--out", type=Path, default=Path("eval/data/malicious"))
    a = ap.parse_args()
    if not a.clone.exists():
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", REPO, str(a.clone)], check=True)
    git(a.clone, "config", "core.hooksPath", "/dev/null")
    tree = git(a.clone, "ls-tree", "-r", "--full-tree", "HEAD", "samples/npm", "samples/pypi",
               capture_output=True, text=True, encoding="utf-8").stdout
    oid_of = {ln.split("\t", 1)[1]: ln.split()[2] for ln in tree.splitlines() if ln.endswith(".zip")}
    by: dict[str, dict[str, str]] = defaultdict(dict)
    for p in sorted(oid_of):
        parts = p.split("/")  # samples/<eco>/<category>/<name...>/<version>/<file>.zip
        by[parts[1]].setdefault("/".join(parts[3:-2]), p)  # one version per package
    rng = random.Random(a.seed)
    pick: list[str] = []
    for eco in ("npm", "pypi"):
        names = sorted(by[eco])
        rng.shuffle(names)
        pick += [by[eco][n] for n in names[:a.per_eco]]
    oids = [oid_of[p] for p in pick]
    for i in range(0, len(oids), 100):  # batched, under the Windows command-line limit
        git(a.clone, "fetch", "-q", "--no-tags", "--no-write-fetch-head", "origin", *oids[i:i + 100])
    manifest = []
    for p, oid in zip(pick, oids):
        parts = p.split("/")
        eco, cat, name, ver = parts[1], parts[2], "/".join(parts[3:-2]), parts[-2]
        data = git(a.clone, "cat-file", "blob", oid, capture_output=True).stdout
        assert data[:2] == b"PK", p
        safe = re.sub(r"[^A-Za-z0-9._@-]+", "_", f"{name}@{ver}").strip(". ")[:120]
        rel = f"{eco}/{hashlib.blake2b(p.encode(), digest_size=4).hexdigest()}-{safe}.zip"
        (a.out / eco).mkdir(parents=True, exist_ok=True)
        (a.out / rel).write_bytes(data)
        manifest.append({"file": rel, "ecosystem": eco, "category": cat, "name": name, "version": ver, "source": p})
    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    size = sum((a.out / m["file"]).stat().st_size for m in manifest)
    print(f"{len(manifest)} samples, {size / 1e6:.1f} MB in {a.out}")


if __name__ == "__main__":
    main()
