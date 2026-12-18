"""Scan orchestration: runs every engine for one package and streams progress."""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from .analysis import intel, names, provenance, rules, scoring
from .analysis.static.engine import analyze_package
from .config import settings
from .models import Artifact, DynamicReport, Finding, PackageMeta, ScanResult, Severity
from .registry import archive, http, npm, pypi

Progress = Callable[[dict[str, Any]], Awaitable[None]] | None
STAGES = ["resolve", "download", "static", "names", "intel", "provenance", "deps", "sandbox", "verdict"]
STAGE_LABELS = {
    "resolve": "Resolve package", "download": "Download & verify", "static": "Static analysis",
    "names": "Typosquat & confusion", "intel": "Threat intelligence", "provenance": "Provenance (Sigstore)",
    "deps": "Dependency tree", "sandbox": "Sandbox detonation", "verdict": "Verdict",
}


class Reporter:
    def __init__(self, progress: Progress) -> None:
        self.progress = progress
        self.t0 = time.monotonic()
        self.starts: dict[str, float] = {}
        self.timings: dict[str, float] = {}

    async def emit(self, **ev: Any) -> None:
        ev.setdefault("t", round(time.monotonic() - self.t0, 2))
        if self.progress:
            try:
                await self.progress(ev)
            except Exception:
                pass

    async def stage(self, stage: str, status: str, message: str = "") -> None:
        if status == "running":
            self.starts[stage] = time.monotonic()
        elif stage in self.starts:
            self.timings[stage] = round(time.monotonic() - self.starts[stage], 2)
        await self.emit(type="stage", stage=stage, status=status, message=message)

    async def log(self, message: str, level: str = "info") -> None:
        await self.emit(type="log", message=message, level=level)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for f in findings:
        k = f.key()
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    out.sort(key=lambda f: (-f.severity.rank, -f.confidence))
    return out


async def scan_package(eco: str, name: str, version: str | None = None, *, dynamic: bool = False, deps: bool = True,
                       internal_scopes: list[str] | None = None, progress: Progress = None,
                       scan_id: str | None = None) -> ScanResult:
    eco = "pypi" if eco.lower() in ("pypi", "pip", "python") else "npm"
    rep = Reporter(progress)
    warnings: list[str] = []
    started = time.monotonic()

    # ---- resolve -------------------------------------------------------------------------------
    await rep.stage("resolve", "running", f"Looking up {name} on {'npm' if eco == 'npm' else 'PyPI'}")
    try:
        if eco == "npm":
            doc = await npm.packument(name)
            ver = npm.resolve_version(doc, version)
            meta = npm.build_meta(doc, ver)
        else:
            doc = await pypi.project(name)
            ver = pypi.resolve_version(doc, version)
            rel = await pypi.release(name, ver)
            meta = pypi.build_meta(doc, rel, ver)
    except http.NotFound:
        await rep.stage("resolve", "done", "Not on the registry: checking whether it was removed for malware")
        res = await _scan_missing(eco, name, version, internal_scopes, rep)
        res.id = scan_id or res.id
        res.duration_s = round(time.monotonic() - started, 2)
        return res
    await rep.stage("resolve", "done", f"{meta.name}@{meta.version} · {meta.versions_count} versions"
                    + (f" · published {meta.published_at.date()}" if meta.published_at else ""))

    # ---- download --------------------------------------------------------------------------------
    await rep.stage("download", "running", "Downloading artifact and checking its hash")
    raw_artifacts: list[tuple[str, bytes]] = []
    if eco == "npm":
        art, vfs, data = await npm.fetch_artifact(doc, ver)
        arts = [art]
        raw_artifacts.append((art.filename, data))
    else:
        arts, vfs, raw = await pypi.fetch_artifacts(rel)
        raw_artifacts = [(f["filename"], b) for f, b in raw]
    total = sum(a.size for a in arts)
    await rep.stage("download", "done", f"{len(arts)} artifact(s), {total / 1024:.0f} KB, {len(vfs.files)} files, "
                    f"hash {'verified' if all(a.hash_verified for a in arts) else 'not provided'}")
    dl_task = asyncio.create_task(npm.downloads_last_month(meta.name) if eco == "npm" else pypi.downloads_last_month(meta.name))

    res = await _analyze(eco, meta, arts, vfs, raw_artifacts, rep, warnings, dynamic=dynamic, deps=deps,
                         internal_scopes=internal_scopes, dl_task=dl_task)
    res.id = scan_id or res.id
    res.duration_s = round(time.monotonic() - started, 2)
    res.options = {"dynamic": dynamic, "deps": deps}
    return res


async def scan_upload(eco: str, filename: str, data: bytes, *, dynamic: bool = False, progress: Progress = None,
                      scan_id: str | None = None) -> ScanResult:
    """Analyze a package file the user uploaded (no registry metadata)."""
    eco = "pypi" if eco.lower() in ("pypi", "pip", "python") else "npm"
    rep = Reporter(progress)
    started = time.monotonic()
    await rep.stage("resolve", "skipped", "Uploaded file: no registry lookup")
    await rep.stage("download", "running", "Unpacking upload")
    vfs = archive.unpack(data, filename)
    if eco == "pypi":
        kind = "wheel" if filename.endswith(".whl") else "sdist"
        wrapped = archive.VFS()
        wrapped.merge(vfs, kind)
        vfs = wrapped
    d = http.digests(data)
    art = Artifact(filename=filename, kind="upload", size=len(data), sha256=d["sha256"], sha512=d["sha512"],
                   file_count=len(vfs.files), unpacked_size=vfs.total_size, skipped=vfs.skipped[:50])
    await rep.stage("download", "done", f"{len(vfs.files)} files")
    guessed = _guess_name_version(eco, vfs, filename)
    meta = PackageMeta(ecosystem=eco, name=guessed[0], version=guessed[1])
    res = await _analyze(eco, meta, [art], vfs, [(filename, data)], rep, [], dynamic=dynamic, deps=False,
                         internal_scopes=None, dl_task=None, offline_meta=True)
    res.id = scan_id or res.id
    res.duration_s = round(time.monotonic() - started, 2)
    res.options = {"dynamic": dynamic, "upload": True}
    return res


def _guess_name_version(eco: str, vfs: archive.VFS, filename: str) -> tuple[str, str]:
    import json
    import re
    if eco == "npm":
        for p in vfs.find("package.json"):
            try:
                pj = json.loads(vfs.files[p])
                return str(pj.get("name") or filename), str(pj.get("version") or "0.0.0")
            except (ValueError, UnicodeDecodeError):
                continue
    else:
        # wheel METADATA or sdist PKG-INFO, shallowest first
        for p in sorted((p for p in vfs.files if p.rsplit("/", 1)[-1] in ("METADATA", "PKG-INFO")), key=lambda p: p.count("/")):
            head = vfs.files[p][:4096].decode("utf-8", "replace")
            n = re.search(r"^Name:\s*(\S+)", head, re.M)
            v = re.search(r"^Version:\s*(\S+)", head, re.M)
            if n:
                return n.group(1), v.group(1) if v else "0.0.0"
    m = re.match(r"([A-Za-z0-9_.\-]+?)-(\d[\w.+!-]*?)(?:-py\d|\.tar|\.zip|\.whl|-cp|$)", filename)
    if m:
        return m.group(1), m.group(2)
    return filename, "0.0.0"


async def _analyze(eco: str, meta: PackageMeta, arts: list[Artifact], vfs: archive.VFS, raw_artifacts: list[tuple[str, bytes]],
                   rep: Reporter, warnings: list[str], *, dynamic: bool, deps: bool, internal_scopes: list[str] | None,
                   dl_task: asyncio.Task | None, offline_meta: bool = False) -> ScanResult:
    findings: list[Finding] = []
    res = ScanResult(id=uuid.uuid4().hex[:12], created_at=datetime.now(timezone.utc), ecosystem=eco,  # type: ignore[arg-type]
                     name=meta.name, version=meta.version, meta=None if offline_meta else meta, artifacts=arts)

    # ---- static ------------------------------------------------------------------------------------
    await rep.stage("static", "running", "Parsing code with Python ast and tree-sitter")
    st = await asyncio.to_thread(analyze_package, vfs, eco, None if offline_meta else meta)
    findings += st.findings
    res.decoded_payloads = st.decoded
    res.files = st.files
    if st.light_scanned:
        warnings.append(f"{st.light_scanned} large run-time files were pattern-scanned instead of fully parsed "
                        f"(analysis time budget reached).")
    n_install = sum(1 for c in st.contexts.values() if c in ("install", "startup"))
    n_import = sum(1 for c in st.contexts.values() if c == "import")
    for hook, cmd in st.install_hooks.items():
        await rep.log(f"install hook {hook}: {cmd[:120]}", "warn")
    for d in st.decoded[:5]:
        await rep.log(f"decoded hidden payload in {d.file} ({d.encoding}, {d.size} bytes)", "warn")
    serious = [f for f in st.findings if f.severity.rank >= Severity.high.rank]
    await rep.stage("static", "done", f"{len(vfs.files)} files · {n_install} run at install · {n_import} at import · "
                    f"{len(serious)} serious finding(s)")

    # ---- names -------------------------------------------------------------------------------------
    await rep.stage("names", "running", "Comparing the name against popular packages")
    if dl_task is not None:
        try:
            meta.downloads_last_month = await asyncio.wait_for(dl_task, timeout=8)
        except Exception:
            pass
    na, nf = names.analyze_name(eco, meta.name, None if offline_meta else meta, internal_scopes)
    res.name_analysis = na
    findings += nf
    msg = "popular package" if na.is_popular else (f"looks like '{na.suggestion}'" if na.suggestion else "no look-alikes")
    await rep.stage("names", "done", msg)

    # ---- intel / provenance / deps concurrently ---------------------------------------------------
    async def do_intel():
        await rep.stage("intel", "running", "Querying OSV / OpenSSF malicious-packages")
        try:
            vulns = await intel.osv_query(eco, meta.name, meta.version)
        except Exception as e:
            warnings.append(f"Threat-intel lookup failed: {e}")
            await rep.stage("intel", "error", "OSV unavailable")
            return
        res.vulnerabilities = vulns
        findings.extend(intel.intel_findings(eco, None if offline_meta else meta, vulns))
        if not offline_meta:
            findings.extend(intel.reputation_findings(meta, len(vfs.files), bool(st.install_hooks), na.is_popular))
        mal = sum(v.malicious for v in vulns)
        await rep.stage("intel", "done", f"{'KNOWN MALWARE · ' if mal else ''}{len(vulns) - mal} vulnerabilit(ies)")

    async def do_prov():
        await rep.stage("provenance", "running", "Verifying Sigstore / SLSA build provenance")
        if offline_meta:
            await rep.stage("provenance", "skipped", "Not available for uploaded files")
            return
        p = await provenance.verify(meta, arts)
        res.provenance = p
        findings.extend(provenance.provenance_findings(p, meta))
        await rep.stage("provenance", "done" if p.status != "error" else "error",
                        {"verified": f"verified · SLSA Build L{p.slsa_level}", "absent": "no provenance",
                         "failed": "VERIFICATION FAILED"}.get(p.status, p.summary[:60]))

    async def do_deps():
        if not deps or offline_meta or not meta.dependencies:
            await rep.stage("deps", "skipped", "No dependencies" if not meta.dependencies else "Skipped")
            return
        await rep.stage("deps", "running", f"Resolving {len(meta.dependencies)} direct dependencies")
        from . import deps as depmod
        try:
            tree = await depmod.resolve(eco, meta.dependencies)
        except Exception as e:
            warnings.append(f"Dependency resolution failed: {e}")
            await rep.stage("deps", "error", "Resolution failed")
            return
        res.dependencies = tree
        resolved = [(d.name, d.version) for d in tree if d.version]
        try:
            ids = await intel.osv_batch(eco, resolved)
        except Exception as e:
            ids = {}
            warnings.append(f"Dependency threat-intel failed: {e}")
        n_vuln = 0
        for d in tree:
            vid = ids.get((d.name, d.version), [])
            mal = [i for i in vid if i.startswith("MAL-")]
            if mal:
                d.flags.append("malicious")
                findings.append(rules.make("DEP-MALICIOUS", "intel", source="intel", confidence=0.95,
                                           evidence={"target": f"{d.name}@{d.version}", "detail": ", ".join(mal[:3])}))
            elif vid:
                d.flags.append("vulnerable")
                n_vuln += 1
            dn, dfind = names.analyze_name(eco, d.name, None, internal_scopes)
            if dn.lookalikes and dn.lookalikes[0].score >= 0.85 and not dn.is_popular:
                d.flags.append("typosquat")
                findings.append(rules.make("DEP-TYPOSQUAT", "name", source="name", confidence=dn.lookalikes[0].score,
                                           evidence={"target": f"{d.name}", "detail": f"looks like {dn.lookalikes[0].target}"}))
        await rep.stage("deps", "done", f"{len(tree)} packages in tree · {n_vuln} with known vulns · "
                        f"{sum('malicious' in d.flags for d in tree)} malicious")

    await asyncio.gather(do_intel(), do_prov(), do_deps())

    # ---- sandbox ------------------------------------------------------------------------------------
    if dynamic:
        from .analysis.dynamic import sandbox
        await rep.stage("sandbox", "running", "Detonating in gVisor with honeytokens and a fake internet")
        try:
            dyn, dfind = await sandbox.detonate(eco, meta, raw_artifacts, st, rep)
        except Exception as e:  # pragma: no cover - environment dependent
            dyn, dfind = DynamicReport(status="error", message=str(e)[:300]), []
        res.dynamic = dyn
        findings += dfind
        await rep.stage("sandbox", "done" if dyn.status == "completed" else ("skipped" if dyn.status == "unavailable" else "error"),
                        dyn.message[:120] or dyn.status)
    else:
        res.dynamic = DynamicReport(status="skipped", message="Dynamic analysis was not requested.")
        await rep.stage("sandbox", "skipped", "Not requested")

    # ---- verdict -----------------------------------------------------------------------------------
    await rep.stage("verdict", "running", "Scoring")
    res.findings = _dedupe(findings)
    res.score, res.stage_scores = scoring.score_findings(res.findings)
    res.verdict = scoring.verdict(res.score)  # type: ignore[assignment]
    scoring.build_story(res)
    res.warnings = warnings
    res.timings = rep.timings
    await rep.stage("verdict", "done", f"{res.verdict.upper()} · risk {res.score}/100")
    return res


class PackageNotFound(Exception):
    def __init__(self, name: str, eco: str) -> None:
        super().__init__(f"{name} was not found on {'npm' if eco == 'npm' else 'PyPI'} and has no threat-intel record")
        self.name = name
        self.eco = eco


async def _scan_missing(eco: str, name: str, version: str | None, internal_scopes: list[str] | None,
                        rep: Reporter) -> ScanResult:
    """The registry has no such package. Removed malware still has an OSV record,
    and an unregistered name can still be a typosquat or a claimable internal name."""
    for st in ("download", "static"):
        await rep.stage(st, "skipped", "Package is not on the registry")
    await rep.stage("names", "running", "Comparing the name against popular packages")
    na, nf = names.analyze_name(eco, name, None, internal_scopes)
    await rep.stage("names", "done", f"looks like '{na.suggestion}'" if na.suggestion else "no look-alikes")
    await rep.stage("intel", "running", "Querying OSV / OpenSSF malicious-packages")
    try:
        vulns = await intel.osv_query(eco, name, version)
    except Exception:
        vulns = []
    findings = intel.intel_findings(eco, None, vulns) + nf
    await rep.stage("intel", "done", "KNOWN MALWARE (removed from registry)" if any(v.malicious for v in vulns) else "no record")
    for st in ("provenance", "deps", "sandbox"):
        await rep.stage(st, "skipped", "Package is not on the registry")
    if not findings:
        raise PackageNotFound(name, eco)
    res = ScanResult(id=uuid.uuid4().hex[:12], created_at=datetime.now(timezone.utc), ecosystem=eco,  # type: ignore[arg-type]
                     name=name, version=version or "not published", name_analysis=na, vulnerabilities=vulns,
                     findings=_dedupe(findings))
    res.score, res.stage_scores = scoring.score_findings(res.findings)
    res.verdict = scoring.verdict(res.score)  # type: ignore[assignment]
    scoring.build_story(res)
    if any(v.malicious for v in vulns):
        res.headline = f"{name} was removed from {'npm' if eco == 'npm' else 'PyPI'} because it was malware."
        res.story.insert(0, "The registry no longer serves this package; the code was taken down after it was reported.")
    elif na.suggestion:
        res.headline = f"{name} is not published on {'npm' if eco == 'npm' else 'PyPI'}, and its name imitates '{na.suggestion}'."
        res.recommendation = f"You probably meant '{na.suggestion}'. Double-check the spelling before installing anything."
    elif internal_scopes and na.internal_match:
        res.headline = f"{name} matches your internal namespace and is NOT registered publicly."
        res.recommendation = ("Anyone could publish this name and your builds might install it. Register the name "
                              "yourself or configure your package manager to use only your private registry for it.")
    res.warnings.append("Not available on the registry: only threat intel and name analysis were possible.")
    await rep.stage("verdict", "done", f"{res.verdict.upper()} · risk {res.score}/100")
    return res
