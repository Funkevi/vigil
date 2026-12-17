"""Compare two releases of a package: what changed, and is the change dangerous?

Most real-world compromises of trusted packages (event-stream, ua-parser-js, the 2025 chalk/debug
and nx incidents) are a new release that adds an install script or a few obfuscated lines to an
otherwise identical package. This module surfaces exactly that delta.
"""
from __future__ import annotations

import asyncio
import difflib
import re
import time
import uuid
from datetime import datetime, timezone

from .analysis import rules, scoring
from .analysis.static.engine import analyze_package
from .models import DiffResult, FileChange, Finding, PackageMeta
from .registry import archive, npm, pypi

TEXT_EXT = re.compile(r"\.(js|cjs|mjs|ts|jsx|tsx|json|py|pyi|pth|sh|bash|cmd|bat|ps1|txt|md|cfg|toml|ini|yml|yaml|gyp|html|css|in)$", re.I)


async def _load(eco: str, name: str, version: str, kind_pref: str | None = None):
    if eco == "npm":
        doc = await npm.packument(name)
        if version not in (doc.get("versions") or {}):
            version = npm.resolve_version(doc, version)
        meta = npm.build_meta(doc, version)
        art, vfs, _raw = await npm.fetch_artifact(doc, version)
        return meta, vfs, "npm"
    proj = await pypi.project(name)
    if version not in (proj.get("releases") or {}):
        version = pypi.resolve_version(proj, version)
    rel = await pypi.release(name, version)
    meta = pypi.build_meta(proj, rel, version)
    arts, vfs, _raw = await pypi.fetch_artifacts(rel)
    kinds = {p.split("/", 1)[0] for p in vfs.files}
    kind = kind_pref if kind_pref in kinds else ("sdist" if "sdist" in kinds else "wheel")
    sub = archive.VFS()
    for p, data in vfs.files.items():
        if p.startswith(kind + "/"):
            sub.files[p] = data
    return meta, sub, kind


def _norm(eco: str, path: str, name: str, version: str) -> str:
    parts = path.split("/")
    if eco == "npm":
        parts = parts[1:]
    elif parts[0] == "sdist":
        parts = parts[2:]
    else:
        parts = parts[1:]
    p = "/".join(parts)
    for v in {version, version.replace("-", "_")}:
        p = p.replace(f"-{v}.dist-info", "-VERSION.dist-info").replace(f"-{v}.data", "-VERSION.data")
    return p


def _fkey(f: Finding, eco: str, name: str, version: str) -> tuple:
    file = _norm(eco, f.file, name, version) if f.file and "/" in f.file else (f.file or "")
    file = re.sub(r" -> .*$", "", file)
    return f.rule, file, str(f.evidence.get("target", ""))[:80]


def _text(b: bytes) -> str | None:
    if b"\x00" in b[:4096]:
        return None
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return None


async def diff_versions(eco: str, name: str, from_version: str | None, to_version: str | None, *,
                        progress=None, scan_id: str | None = None) -> DiffResult:
    t0 = time.monotonic()

    async def say(msg: str, stage: str = "diff", status: str = "running") -> None:
        if progress:
            try:
                await progress({"type": "stage", "stage": stage, "status": status, "message": msg,
                                "t": round(time.monotonic() - t0, 2)})
            except Exception:
                pass

    # default: latest vs the release before it
    if not to_version or not from_version:
        if eco == "npm":
            doc = await npm.packument(name)
            to_version = to_version or npm.resolve_version(doc, None)
            if not from_version:
                from_version = npm.build_meta(doc, to_version).previous_version
        else:
            proj = await pypi.project(name)
            to_version = to_version or pypi.resolve_version(proj, None)
            if not from_version:
                rel = await pypi.release(name, to_version)
                from_version = pypi.build_meta(proj, rel, to_version).previous_version
        if not from_version:
            raise ValueError(f"{name} {to_version} has no earlier release to compare with.")

    await say(f"Downloading {name} {from_version} and {to_version}", "download")
    (meta_b, vfs_b, kind_b) = await _load(eco, name, to_version)
    (meta_a, vfs_a, kind_a) = await _load(eco, name, from_version, kind_b)
    if kind_a != kind_b:  # fall back to whatever both have
        (meta_b, vfs_b, kind_b) = await _load(eco, name, to_version, kind_a)
    a_ver, b_ver = meta_a.version, meta_b.version
    await say("Analysing both releases", "static")
    st_a, st_b = await asyncio.gather(asyncio.to_thread(analyze_package, vfs_a, eco, meta_a),
                                      asyncio.to_thread(analyze_package, vfs_b, eco, meta_b))

    res = DiffResult(id=scan_id or uuid.uuid4().hex[:12], created_at=datetime.now(timezone.utc), ecosystem=eco, name=meta_b.name,
                     from_version=a_ver, to_version=b_ver)
    # ---- files ----
    fa = {_norm(eco, p, name, a_ver): (p, d) for p, d in vfs_a.files.items()}
    fb = {_norm(eco, p, name, b_ver): (p, d) for p, d in vfs_b.files.items()}
    keys_a = {_fkey(f, eco, name, a_ver) for f in st_a.findings}
    new_findings = [f for f in st_b.findings if _fkey(f, eco, name, b_ver) not in keys_a]
    keys_b = {_fkey(f, eco, name, b_ver) for f in st_b.findings}
    resolved = [f for f in st_a.findings if _fkey(f, eco, name, a_ver) not in keys_b]
    flagged_files = {_norm(eco, re.sub(r" -> .*$", "", f.file), name, b_ver) for f in new_findings if f.file and "/" in f.file}
    budget = 400_000
    changes: list[FileChange] = []
    for path in sorted(set(fa) | set(fb)):
        if path in fa and path in fb and fa[path][1] == fb[path][1]:
            continue
        old = fa.get(path, (None, None))[1]
        new = fb.get(path, (None, None))[1]
        ch = FileChange(path=path, change="added" if old is None else "removed" if new is None else "modified",
                        old_size=len(old) if old is not None else None, new_size=len(new) if new is not None else None,
                        context=st_b.contexts.get(fb[path][0]) if path in fb else st_a.contexts.get(fa[path][0]),
                        flagged=path in flagged_files)
        if TEXT_EXT.search(path) and (old is None or len(old) < 600_000) and (new is None or len(new) < 600_000):
            ta = _text(old) if old is not None else ""
            tb = _text(new) if new is not None else ""
            if ta is not None and tb is not None:
                la, lb = ta.splitlines(), tb.splitlines()
                diff = list(difflib.unified_diff(la, lb, f"{a_ver}/{path}", f"{b_ver}/{path}", n=2, lineterm=""))
                ch.added_lines = sum(1 for x in diff if x.startswith("+") and not x.startswith("+++"))
                ch.removed_lines = sum(1 for x in diff if x.startswith("-") and not x.startswith("---"))
                if budget > 0 and (ch.flagged or ch.context in ("install", "startup", "import") or len(diff) < 400):
                    patch = "\n".join(x[:400] for x in diff[:600])
                    if len(diff) > 600:
                        patch += f"\n… {len(diff) - 600} more diff lines"
                    ch.patch = patch[:60_000]
                    budget -= len(ch.patch)
        changes.append(ch)
    order = {"install": 0, "startup": 0, "import": 1, "runtime": 2, "dormant": 3, None: 4}
    changes.sort(key=lambda c: (not c.flagged, order.get(c.context, 4), c.change != "added", c.path))
    res.files = changes[:3000]

    # ---- metadata ----
    res.new_findings = sorted(new_findings, key=lambda f: -f.severity.rank)
    res.resolved_findings = sorted(resolved, key=lambda f: -f.severity.rank)
    res.hooks_from, res.hooks_to = st_a.install_hooks, st_b.install_hooks
    da, db = meta_a.dependencies, meta_b.dependencies
    res.deps_added = {k: v for k, v in db.items() if k not in da}
    res.deps_removed = {k: v for k, v in da.items() if k not in db}
    res.deps_changed = {k: [da[k], db[k]] for k in da if k in db and da[k] != db[k]}
    res.publisher_from, res.publisher_to = meta_a.publisher, meta_b.publisher
    ma = {m.name for m in meta_a.maintainers if m.name}
    mb = {m.name for m in meta_b.maintainers if m.name}
    res.maintainers_added, res.maintainers_removed = sorted(mb - ma), sorted(ma - mb)
    res.provenance_from = "signed" if meta_a.has_provenance_flag else "unsigned"
    res.provenance_to = "signed" if meta_b.has_provenance_flag else "unsigned"
    if res.publisher_from and res.publisher_to and res.publisher_from != res.publisher_to:
        res.new_findings.insert(0, rules.make("REP-NEW-PUBLISHER", "metadata", confidence=0.7 if res.maintainers_added else 0.55,
                                              source="reputation", evidence={"target": res.publisher_to,
                                                                             "detail": f"previous release by {res.publisher_from}"}))
    if res.provenance_from == "signed" and res.provenance_to == "unsigned":
        res.new_findings.insert(0, rules.make("REP-PROVENANCE-LOST", "metadata", confidence=0.8, source="reputation"))
    new_findings = res.new_findings
    res.score_from, _ = scoring.score_findings(st_a.findings)
    res.score_to, _ = scoring.score_findings(st_b.findings)
    delta, _ = scoring.score_findings(new_findings)
    res.verdict = scoring.verdict(delta)
    if res.verdict == "clean" and any(f.rule in ("REP-NEW-PUBLISHER", "REP-PROVENANCE-LOST") for f in new_findings):
        res.verdict = "low"
    _summarise(res, meta_a, meta_b)
    if kind_a == "wheel" and eco == "pypi":
        res.warnings.append("Compared wheels (no source distribution for one of the releases).")
    res.duration_s = round(time.monotonic() - t0, 2)
    await say(res.headline, "verdict", "done")
    return res


def _summarise(res: DiffResult, a: PackageMeta, b: PackageMeta) -> None:
    added = [c for c in res.files if c.change == "added"]
    removed = [c for c in res.files if c.change == "removed"]
    modified = [c for c in res.files if c.change == "modified"]
    s = [f"{len(added)} files added, {len(removed)} removed, {len(modified)} modified."]
    new_hooks = {k: v for k, v in res.hooks_to.items() if res.hooks_from.get(k) != v}
    if new_hooks:
        s.append("New or changed install scripts: " + "; ".join(f"{k}: {v[:80]}" for k, v in new_hooks.items()))
    if res.publisher_from and res.publisher_to and res.publisher_from != res.publisher_to:
        s.append(f"Published by a different account: {res.publisher_from} -> {res.publisher_to}.")
    if res.maintainers_added:
        s.append(f"New maintainers: {', '.join(res.maintainers_added[:5])}.")
    if res.provenance_from == "signed" and res.provenance_to == "unsigned":
        s.append("The previous release was signed by CI (provenance) but this one is not.")
    if res.deps_added:
        s.append(f"New dependencies: {', '.join(f'{k}@{v}' for k, v in list(res.deps_added.items())[:8])}.")
    serious = [f for f in res.new_findings if f.severity.rank >= 3]
    if serious:
        s.append(f"{len(serious)} new high-risk behaviours, e.g. " + scoring.sentence(serious[0]))
    res.summary = s
    if res.verdict in ("malicious", "suspicious"):
        top = scoring.sentence(res.new_findings[0]) if res.new_findings else ""
        res.headline = f"{res.name} {res.to_version} introduces risky behaviour that {res.from_version} did not have. {top}"
    elif new_hooks:
        res.headline = f"{res.name} {res.to_version} changes what runs at install time; review the new script."
    elif res.publisher_from and res.publisher_to and res.publisher_from != res.publisher_to and res.maintainers_added:
        res.headline = (f"Ownership changed: {res.to_version} was published by a new maintainer ({res.publisher_to}). "
                        f"Code looks unchanged in risk, but watch the next releases closely.")
    elif res.provenance_from == "signed" and res.provenance_to == "unsigned":
        res.headline = f"{res.to_version} lost its CI signature; it may have been published with a stolen token."
    else:
        res.headline = f"Nothing alarming changed between {res.from_version} and {res.to_version}."
