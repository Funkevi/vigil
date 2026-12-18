"""Measure Vigil's precision and recall.

Malicious set: password-protected sample zips in the layout used by the DataDog
malicious-software-packages-dataset (``<root>/<npm|pypi>/**/*.zip``, password ``infected``).
Samples are only ever opened in memory and handed to the static engine; nothing is
extracted to disk and nothing is executed.

Benign set: the most-downloaded packages on npm and PyPI (latest version), which is
where a false alarm costs the most.

Each package is scanned once. Ablations re-score the same findings with one detection
layer removed, so they cost nothing extra.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import statistics
import tarfile
import zipfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .analysis.names import popular
from .analysis.scoring import THRESHOLDS, score_findings
from .models import Finding

PASSWORD = b"infected"
ARCHIVE_EXT = (".tgz", ".tar.gz", ".whl", ".zip", ".tar.bz2", ".tar")

# Which finding sources each configuration keeps. Threat intel is left out of the headline
# configuration on purpose: the malicious samples come from public malware reports, so an
# OSV lookup would be answering from the answer key.
CONFIGS: dict[str, tuple[str, set[str]]] = {
    "main": ("Vigil without threat intel (headline)", {"static", "name", "provenance", "reputation", "dynamic"}),
    "full": ("Everything, including OSV malware reports", {"static", "name", "provenance", "reputation", "dynamic", "intel"}),
    "static": ("Code analysis only", {"static"}),
    "no-static": ("Without code analysis (names, metadata, provenance)", {"name", "provenance", "reputation"}),
    "no-name": ("Without typosquat / confusion checks", {"static", "provenance", "reputation", "dynamic"}),
}


@dataclass
class Sample:
    ecosystem: str
    name: str
    version: str
    label: int  # 1 malicious, 0 benign
    split: str
    score: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    seconds: float = 0.0
    error: str | None = None
    category: str = ""  # malicious_intent | compromised_lib for dataset samples

    @property
    def key(self) -> str:
        return f"{self.label}:{self.ecosystem}:{self.name}@{self.version}"


def split_of(eco: str, name: str) -> str:
    """Deterministic 50/50 dev/test split by package name, so every version of a family lands together."""
    return "dev" if hashlib.blake2b(f"{eco}:{name.lower()}".encode(), digest_size=2).digest()[0] % 2 == 0 else "test"


# ------------------------------------------------------------------------------------------------ loading

def _open_zip(path: Path):
    import pyzipper
    zf = pyzipper.AESZipFile(path)
    zf.setpassword(PASSWORD)
    return zf


def _undouble(name: str) -> str | None:
    """'tmp/x/pkg/a/b.py/a/b.py' -> 'a/b.py' (the repeated tail); None when the path has no repeated tail."""
    parts = name.split("/")
    for k in range(len(parts) // 2, 0, -1):
        if parts[-k:] == parts[-2 * k:-k]:
            return "/".join(parts[-k:])
    return None


class EmptySample(Exception):
    """A dataset entry with nothing to analyse; excluded from the metrics rather than counted as a miss."""


def read_sample(path: Path) -> tuple[str, bytes]:
    """Return (filename, archive bytes) for one sample zip, entirely in memory."""
    with _open_zip(path) as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        if not names:
            raise EmptySample("the dataset archive contains no files")
        arch = [n for n in names if n.lower().endswith(ARCHIVE_EXT)]
        if arch:
            n = max(arch, key=lambda x: zf.getinfo(x).file_size)
            return Path(n).name, zf.read(n)
        # loose files. Some dataset entries are wheels unpacked with every file nested under its own path
        # (pkg/__init__.py/pkg/__init__.py): undo that and rebuild a real wheel so install/import entry points work
        undoubled = {n: _undouble(n) for n in names[:5000]}
        if any(".dist-info/" in r for r in undoubled.values() if r):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as wz:
                for n, r in undoubled.items():
                    if r:
                        wz.writestr(r, zf.read(n))
            return f"{path.stem}-py3-none-any.whl", buf.getvalue()
        # otherwise repack them as a registry-style tarball in memory
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for n in names[:5000]:
                data = zf.read(n)
                ti = tarfile.TarInfo(n.lstrip("/"))
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return f"{path.stem}.tar.gz", buf.getvalue()


def _name_version(eco: str, path: Path, root: Path) -> tuple[str, str]:
    """Dataset layout is <eco>/<name>/<version>/<file>.zip (npm scopes add one level)."""
    parts = path.relative_to(root / eco).parts
    if parts and parts[0] in ("malicious_intent", "compromised_lib"):  # current upstream layout
        parts = parts[1:]
    if len(parts) >= 3:
        name = "/".join(parts[:-2])
        return name, parts[-2]
    return path.stem, "0"


def discover_malicious(root: Path, per_eco: int | None) -> list[Sample]:
    out: list[Sample] = []
    manifest = root / "manifest.json"
    if manifest.is_file():  # written by eval/fetch_datadog.py: safe file names, real package names
        counts: dict[str, int] = {}
        for m in json.loads(manifest.read_text(encoding="utf-8")):
            eco = m["ecosystem"]
            if per_eco and counts.get(eco, 0) >= per_eco:
                continue
            counts[eco] = counts.get(eco, 0) + 1
            out.append(Sample(eco, m["name"], m["version"], 1, split_of(eco, m["name"]), category=m.get("category", "")))
            out[-1].findings = [{"_path": str(root / m["file"])}]
        return out
    for eco in ("npm", "pypi"):
        base = root / eco
        if not base.is_dir():
            continue
        zips = sorted(base.rglob("*.zip"))
        seen: set[tuple[str, str]] = set()
        picked = 0
        for z in zips:
            name, ver = _name_version(eco, z, root)
            if (name, ver) in seen:
                continue
            seen.add((name, ver))
            out.append(Sample(eco, name, ver, 1, split_of(eco, name)))
            out[-1].findings = [{"_path": str(z)}]  # replaced after the scan
            picked += 1
            if per_eco and picked >= per_eco:
                break
    return out


def discover_benign(per_eco: int, skip: int = 0) -> list[Sample]:
    out = []
    for eco in ("npm", "pypi"):
        _, _, ranked = popular(eco)
        for name in ranked[skip:skip + per_eco]:
            out.append(Sample(eco, name, "latest", 0, split_of(eco, name)))
    return out


# ------------------------------------------------------------------------------------------------ scanning

async def _scan_one(s: Sample, sem: asyncio.Semaphore, timeout: float) -> Sample:
    from .scanner import scan_package, scan_upload
    async with sem:
        t0 = time.monotonic()
        try:
            if s.label == 1:
                path = Path(s.findings[0]["_path"])
                fname, data = await asyncio.to_thread(read_sample, path)
                if fname == f"{path.stem}.tar.gz":  # loose files we repacked: name the tarball after the real package
                    fname = f"{re.sub(r'[^A-Za-z0-9_.-]+', '-', s.name)}-{s.version}.tar.gz"
                res = await asyncio.wait_for(scan_upload(s.ecosystem, fname, data), timeout)
            else:
                res = await asyncio.wait_for(scan_package(s.ecosystem, s.name, None, deps=False), timeout)
                s.version = res.version
            s.findings = [f.model_dump(mode="json", include={"rule", "title", "severity", "stage", "category", "confidence", "source", "context", "evidence"}) for f in res.findings]
            s.score = res.score
        except asyncio.TimeoutError:
            s.error, s.findings = "timeout", []
        except Exception as e:  # a sample that fails to parse still counts (as a miss for malicious)
            s.error, s.findings = f"{type(e).__name__}: {e}"[:300], []
        s.seconds = round(time.monotonic() - t0, 2)
        return s


def rescore(s: Sample, sources: set[str]) -> int:
    fs = [Finding(**f) for f in s.findings if f.get("source", "static") in sources]
    return score_findings(fs)[0] if fs else 0


# ------------------------------------------------------------------------------------------------ metrics

def metrics(rows: list[tuple[int, int]], threshold: int) -> dict[str, Any]:
    tp = sum(1 for y, sc in rows if y == 1 and sc >= threshold)
    fn = sum(1 for y, sc in rows if y == 1 and sc < threshold)
    fp = sum(1 for y, sc in rows if y == 0 and sc >= threshold)
    tn = sum(1 for y, sc in rows if y == 0 and sc < threshold)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    acc = (tp + tn) / len(rows) if rows else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4), "accuracy": round(acc, 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": len(rows)}


def summarize(samples: list[Sample], threshold: int, mode: str, sources_note: list[str]) -> dict[str, Any]:
    # a benign package we could not fetch, or an empty malware archive, says nothing about the detector
    unusable = [s for s in samples if s.error and (s.label == 0 or s.error.startswith("EmptySample"))]
    skip = {id(s) for s in unusable}
    ok = [s for s in samples if id(s) not in skip]
    main_src = CONFIGS["main"][1]
    scored = [(s, rescore(s, main_src)) for s in ok]
    rows = [(s.label, sc) for s, sc in scored]
    out: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": __version__,
        "mode": mode,
        "threshold": threshold,
        "config": CONFIGS["main"][0],
        "dataset": {
            "malicious": sum(1 for s in ok if s.label == 1), "benign": sum(1 for s in ok if s.label == 0),
            "sources": sources_note, "split": "50/50 dev/test by package name",
            "notes": "Headline numbers exclude OSV threat intel, because the malicious samples come from public malware "
                     "reports and an OSV lookup would simply recognise them. Samples were analysed in memory and never executed.",
            "errors": sum(1 for s in samples if s.error),
            "excluded": [{"ecosystem": s.ecosystem, "name": s.name, "label": s.label, "reason": s.error} for s in unusable],
        },
        "overall": metrics(rows, threshold),
        "by_ecosystem": {e: metrics([(s.label, sc) for s, sc in scored if s.ecosystem == e], threshold) for e in ("npm", "pypi")},
        "by_split": {sp: metrics([(s.label, sc) for s, sc in scored if s.split == sp], threshold) for sp in ("dev", "test")},
        "by_category": {c: metrics([(s.label, sc) for s, sc in scored if s.category == c], threshold)
                        for c in sorted({s.category for s in ok if s.category})},
        "ablations": [],
        "curve": [],
        "timing": {},
        "false_positives": [],
        "false_negatives": [],
    }
    for key, (label, src) in CONFIGS.items():
        if key == "main":
            continue
        m = metrics([(s.label, rescore(s, src)) for s in ok], threshold)
        out["ablations"].append({"name": label, "description": f"sources: {', '.join(sorted(src))}", **m})
    out["ablations"].insert(0, {"name": CONFIGS["main"][0], "description": "the configuration reported above", **out["overall"]})
    out["curve"] = [{"threshold": t, **{k: v for k, v in metrics(rows, t).items() if k in ("precision", "recall")}} for t in range(0, 101, 5)]
    secs = sorted(s.seconds for s in samples if s.seconds)
    if secs:
        out["timing"] = {"median_s": round(statistics.median(secs), 2), "p95_s": round(secs[min(len(secs) - 1, int(len(secs) * 0.95))], 2),
                         "total_s": round(sum(secs), 1)}

    def top_rule(s: Sample) -> str | None:
        fs = [f for f in s.findings if f.get("source") in main_src]
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return max(fs, key=lambda f: (order.get(f["severity"], 0), f.get("confidence", 0)))["rule"] if fs else None

    for s, sc in sorted(scored, key=lambda x: -x[1]):
        if s.label == 0 and sc >= threshold:
            out["false_positives"].append({"ecosystem": s.ecosystem, "name": s.name, "version": s.version, "score": sc, "top_rule": top_rule(s)})
    for s, sc in sorted(scored, key=lambda x: x[1]):
        if s.label == 1 and sc < threshold:
            out["false_negatives"].append({"ecosystem": s.ecosystem, "name": s.name, "version": s.version, "score": sc, "category": s.category,
                                           "top_rule": top_rule(s) or (s.error and "error")})
    out["false_negatives"] = out["false_negatives"][:200]
    return out


# ------------------------------------------------------------------------------------------------ driver

async def run_eval(*, malicious_dir: Path | None, benign_per_eco: int, malicious_per_eco: int | None, concurrency: int,
                   benign_skip: int = 0,
                   cache_path: Path, timeout: float = 180, progress: Callable[[int, int, Sample], None] | None = None,
                   sources_note: list[str] | None = None) -> dict[str, Any]:
    samples: list[Sample] = []
    if malicious_dir and malicious_dir.is_dir():
        samples += discover_malicious(malicious_dir, malicious_per_eco)
    samples += discover_benign(benign_per_eco, benign_skip)
    cache: dict[str, dict] = {}
    if cache_path.exists():
        for line in cache_path.read_text(encoding="utf-8").splitlines():
            try:
                d = json.loads(line)
                cache[d["_key"]] = d
            except Exception:
                pass
    todo, done = [], []
    for s in samples:
        k = s.key if s.label == 1 else f"0:{s.ecosystem}:{s.name}"
        if k in cache and not cache[k].get("error"):
            d = cache[k]
            s.version, s.score, s.findings, s.seconds, s.error = d["version"], d["score"], d["findings"], d["seconds"], d.get("error")
            s.category = d.get("category", s.category)
            done.append(s)
        else:
            todo.append(s)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    sem = asyncio.Semaphore(concurrency)
    total = len(samples)
    with cache_path.open("a", encoding="utf-8") as fh:
        for fut in asyncio.as_completed([_scan_one(s, sem, timeout) for s in todo]):
            s = await fut
            k = s.key if s.label == 1 else f"0:{s.ecosystem}:{s.name}"
            fh.write(json.dumps({"_key": k, **asdict(s)}) + "\n")
            fh.flush()
            done.append(s)
            if progress:
                progress(len(done), total, s)
    return summarize(done, THRESHOLDS["suspicious"], "static analysis + names + metadata (no sandbox)",
                     sources_note or ["top packages on npm and PyPI (benign)"])
