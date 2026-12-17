"""Scan a whole project: every dependency in its lockfiles and manifests.

Pipeline: parse -> pin unpinned ranges -> OSV batch (malware + vulnerabilities) -> name analysis
(typosquats, dependency confusion) -> lightweight registry metadata (does it exist, install
scripts, release age, deprecation) -> full deep scan of the riskiest few -> verdict.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from . import lockfiles
from .analysis import intel, names, rules, scoring
from .config import settings
from .models import Finding, ProjectDep, ProjectResult, Severity, Vulnerability
from .registry import http, npm, pypi
from .scanner import Reporter

Progress = Callable[[dict[str, Any]], Awaitable[None]] | None
PROJECT_STAGES = ["parse", "resolve", "intel", "names", "registry", "deep", "verdict"]
PROJECT_STAGE_LABELS = {
    "parse": "Read lockfiles", "resolve": "Pin versions", "intel": "Threat intelligence (OSV)",
    "names": "Typosquat & confusion", "registry": "Registry metadata", "deep": "Deep scan of risky packages",
    "verdict": "Verdict",
}
NPM_CORGI = {"Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"}


async def scan_project(files: list[tuple[str, str]], *, deep: int = 10, internal_scopes: list[str] | None = None,
                       progress: Progress = None, scan_id: str | None = None, name: str | None = None,
                       cooldown_days: int = 7) -> ProjectResult:
    rep = Reporter(progress)
    t0 = time.monotonic()
    res = ProjectResult(id=scan_id or uuid.uuid4().hex[:12], created_at=datetime.now(timezone.utc),
                        files=[f for f, _ in files], options={"deep": deep, "cooldown_days": cooldown_days})
    scopes = internal_scopes if internal_scopes is not None else settings.internal_scopes

    # ---- parse --------------------------------------------------------------------------------------
    await rep.stage("parse", "running", f"Reading {len(files)} file(s)")
    locked: list[lockfiles.LockedDep] = []
    for fname, text in files:
        try:
            got = lockfiles.parse(fname, text)
            locked += got
            await rep.log(f"{fname}: {len(got)} dependencies")
        except lockfiles.LockfileError as e:
            res.warnings.append(str(e))
            await rep.log(str(e), "warn")
    # lockfile entries win over manifest ranges for the same package
    pinned = {(d.ecosystem, d.name.lower()) for d in locked if d.version}
    locked = [d for d in locked if d.version or (d.ecosystem, d.name.lower()) not in pinned]
    locked = lockfiles._dedupe(locked)
    if len(locked) > settings.max_project_deps:
        res.warnings.append(f"Project has {len(locked)} dependencies; analysing the first {settings.max_project_deps} "
                            f"(direct dependencies first).")
        locked.sort(key=lambda d: (not d.direct, d.dev))
        locked = locked[:settings.max_project_deps]
    res.ecosystems = sorted({d.ecosystem for d in locked})
    res.name = name or _guess_name(files)
    await rep.stage("parse", "done", f"{len(locked)} unique dependencies")
    if not locked:
        res.headline = "No dependencies found in the uploaded files."
        res.recommendation = "Upload a lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock, " \
                             "Pipfile.lock) or a manifest (package.json, requirements.txt, pyproject.toml)."
        await rep.stage("verdict", "done", res.headline)
        return res

    deps = [ProjectDep(ecosystem=d.ecosystem, name=d.name, version=d.version, spec=d.spec, purl=lockfiles.purl(d.ecosystem, d.name, d.version),
                       direct=d.direct, dev=d.dev, optional=d.optional, source_file=d.source_file, license=d.license,
                       integrity=d.integrity, remote=d.remote, install_script=d.install_script) for d in locked]
    extra_index = any("extra-index-url" in d.flags for d in locked)

    # ---- resolve unpinned ---------------------------------------------------------------------------
    unpinned = [d for d in deps if not d.version and not d.remote]
    await rep.stage("resolve", "running", f"Pinning {len(unpinned)} unpinned ranges" if unpinned else "All versions pinned")
    sem = asyncio.Semaphore(16)
    docs: dict[tuple[str, str], dict | None] = {}

    async def doc_for(d: ProjectDep) -> dict | None:
        key = (d.ecosystem, d.name.lower())
        if key in docs:
            return docs[key]
        async with sem:
            try:
                if d.ecosystem == "npm":
                    docs[key] = await http.get_json(f"{npm.REGISTRY}/{npm.encode_name(d.name)}", headers=NPM_CORGI)
                else:
                    docs[key] = await pypi.project(d.name)
            except http.NotFound:
                docs[key] = None
            except Exception as e:  # network trouble: unknown, not "missing"
                docs[key] = {"__error__": str(e)}
        return docs[key]

    async def pin(d: ProjectDep) -> None:
        doc = await doc_for(d)
        if not doc or "__error__" in doc:
            return
        try:
            d.version = npm.resolve_version(doc, d.spec) if d.ecosystem == "npm" else pypi.resolve_version(doc, d.spec)
            d.purl = lockfiles.purl(d.ecosystem, d.name, d.version)
            d.reasons.append(f"version not pinned ({d.spec or 'any'}); resolved to {d.version}")
        except Exception:
            pass

    await asyncio.gather(*(pin(d) for d in unpinned))
    if unpinned:
        res.warnings.append(f"{len(unpinned)} dependencies are not pinned by a lockfile; analysed the version that would "
                            f"be installed today.")
    await rep.stage("resolve", "done", f"{sum(1 for d in unpinned if d.version)} resolved")

    # ---- threat intel -------------------------------------------------------------------------------
    await rep.stage("intel", "running", "Checking OSV.dev for malware and known vulnerabilities")
    vuln_cache: dict[str, Vulnerability] = {}
    try:
        for eco in res.ecosystems:
            q = [(d.name, d.version) for d in deps if d.ecosystem == eco and d.version]
            ids = await intel.osv_batch(eco, q)
            todo = sorted({v for lst in ids.values() for v in lst})
            await rep.log(f"{eco}: {sum(1 for v in ids.values() if v)} packages with advisories ({len(todo)} advisories)")
            vsem = asyncio.Semaphore(12)

            async def get(vid: str) -> None:
                async with vsem:
                    try:
                        vuln_cache[vid] = intel.to_vuln(await intel.osv_get(vid))
                    except Exception:
                        vuln_cache[vid] = Vulnerability(id=vid, malicious=vid.startswith("MAL-"))
            await asyncio.gather(*(get(v) for v in todo[:400]))
            for d in deps:
                if d.ecosystem != eco:
                    continue
                for vid in ids.get((d.name, d.version), []):
                    v = vuln_cache.get(vid) or Vulnerability(id=vid, malicious=vid.startswith("MAL-"))
                    d.vulnerabilities.append(v.model_copy(update={"package": d.name, "version": d.version}))
                d.findings += intel.intel_findings(eco, None, d.vulnerabilities)
        n_mal = sum(1 for d in deps if any(v.malicious for v in d.vulnerabilities))
        await rep.stage("intel", "done", f"{n_mal} known-malicious, "
                        f"{sum(1 for d in deps if any(not v.malicious for v in d.vulnerabilities))} vulnerable")
    except Exception as e:
        res.warnings.append(f"Threat-intel lookup failed: {e}")
        await rep.stage("intel", "error", str(e)[:200])

    # ---- names ---------------------------------------------------------------------------------------
    await rep.stage("names", "running", "Looking for typosquats and dependency confusion")
    for d in deps:
        if d.remote:
            d.findings.append(rules.make("DEP-REMOTE", "install", confidence=0.7, source="name",
                                         evidence={"target": d.remote[:200]}))
            continue
        na, nf = names.analyze_name(d.ecosystem, d.name, None, scopes)
        if na.lookalikes:
            d.lookalike_of = na.lookalikes[0].target
        d.findings += nf
    await rep.stage("names", "done", f"{sum(1 for d in deps if d.lookalike_of)} lookalike names")

    # ---- registry metadata ----------------------------------------------------------------------------
    await rep.stage("registry", "running", f"Fetching metadata for {len(deps)} packages")
    now = datetime.now(timezone.utc)

    async def meta(d: ProjectDep) -> None:
        if d.remote:
            return
        if d.ecosystem == "npm":
            doc = await doc_for(d)
            if doc is None:
                d.exists = False
            elif "__error__" not in doc:
                d.exists = True
                d.latest = (doc.get("dist-tags") or {}).get("latest")
                v = (doc.get("versions") or {}).get(d.version or "", {})
                if v.get("hasInstallScript") and d.install_script is None:
                    d.install_script = True
                if v.get("deprecated"):
                    d.deprecated = str(v["deprecated"])[:300]
                if d.version and d.version not in (doc.get("versions") or {}):
                    d.reasons.append("this exact version is no longer on the registry (unpublished)")
        else:
            async with sem:
                try:
                    if not d.version:
                        doc = await doc_for(d)
                        d.exists = doc is not None and "__error__" not in doc
                        return
                    rel = await pypi.release(d.name, d.version)
                except http.NotFound:
                    proj = await doc_for(d)
                    d.exists = False if proj is None else True
                    if proj is not None and "__error__" not in proj:
                        d.reasons.append("this exact version is not on PyPI (removed or never published)")
                    return
                except Exception:
                    return
            d.exists = True
            info = rel.get("info") or {}
            d.latest = None
            d.license = d.license or (info.get("license_expression") or info.get("license") or None)
            if d.license and len(d.license) > 60:
                d.license = d.license[:60] + "…"
            urls = rel.get("urls") or []
            times = [u.get("upload_time_iso_8601") for u in urls if u.get("upload_time_iso_8601")]
            if times:
                d.published_at = pypi._t(min(times))
            if urls and all(u.get("packagetype") == "sdist" for u in urls):
                d.install_script = True  # only an sdist: setup code runs on install
            if info.get("yanked"):
                d.deprecated = f"yanked: {info.get('yanked_reason') or 'no reason given'}"

    await asyncio.gather(*(meta(d) for d in deps))
    # packages that are gone (or never pinned): any malware report for the name counts
    missing = [d for d in deps if (d.exists is False or not d.version or any("no longer on the registry" in r or "not on PyPI" in r
                                                                           for r in d.reasons))
               and not any(v.malicious for v in d.vulnerabilities) and not d.remote]

    async def by_name(d: ProjectDep) -> None:
        async with sem:
            try:
                vulns = await intel.osv_query(d.ecosystem, d.name, None)
            except Exception:
                return
        mal = [v.model_copy(update={"package": d.name, "version": d.version}) for v in vulns if v.malicious]
        if mal:
            d.vulnerabilities += mal
            d.findings += intel.intel_findings(d.ecosystem, None, mal)
    await asyncio.gather(*(by_name(d) for d in missing[:200]))
    for d in deps:
        if d.exists is False and not d.remote:
            if any(v.malicious for v in d.vulnerabilities):
                continue  # removed malware: already flagged by intel
            d.findings.append(rules.make("CONFUSION-UNCLAIMED", "install", confidence=0.75 if not extra_index else 0.9,
                                         source="name", evidence={"target": d.name}))
        if d.install_script:
            d.findings.append(rules.make("DEP-INSTALL-SCRIPT", "install", confidence=0.6, source="reputation",
                                         evidence={"target": d.name}))
        if d.deprecated:
            d.findings.append(rules.make("DEP-DEPRECATED", "metadata", confidence=0.6, source="reputation",
                                         evidence={"detail": d.deprecated}))
        if d.published_at and (now - d.published_at).days < cooldown_days:
            d.findings.append(rules.make("REP-NEW-RELEASE", "metadata", confidence=0.6, source="reputation",
                                         evidence={"target": d.version, "detail": f"{(now - d.published_at).days} days old"}))
    await rep.stage("registry", "done", f"{sum(1 for d in deps if d.install_script)} run install scripts, "
                                        f"{sum(1 for d in deps if d.exists is False)} not on the public registry")

    # ---- deep scan ------------------------------------------------------------------------------------
    for d in deps:
        _score(d)
    candidates = sorted((d for d in deps if d.version and d.exists and not d.remote and d.verdict != "malicious"
                         and (d.install_script or d.lookalike_of or d.findings)),
                        key=lambda d: -_priority(d))[:max(0, deep)]
    await rep.stage("deep", "running", f"Fully analysing {len(candidates)} highest-risk packages" if candidates
                    else "Nothing needs a deep scan")
    if candidates:
        from .scanner import scan_package
        dsem = asyncio.Semaphore(3)
        done = 0

        async def deep_one(d: ProjectDep) -> None:
            nonlocal done
            async with dsem:
                try:
                    r = await asyncio.wait_for(scan_package(d.ecosystem, d.name, d.version, deps=False, internal_scopes=scopes),
                                               timeout=240)
                except Exception as e:
                    await rep.log(f"deep scan of {d.name}@{d.version} failed: {e}", "warn")
                    return
            d.deep_scanned = True
            d.deep_scan_id = r.id
            keep = {f.key() for f in d.findings}
            d.findings += [f for f in r.findings if f.key() not in keep and f.rule not in ("INTEL-VULN", "INTEL-MALICIOUS")]
            if r.score > d.score:
                d.reasons.insert(0, r.headline)
            _score(d)
            done += 1
            if _DEEP_SINK is not None:
                _DEEP_SINK(r)
            await rep.log(f"deep scan {done}/{len(candidates)}: {d.name}@{d.version} -> {r.verdict} ({r.score})",
                          "warn" if r.verdict in ("suspicious", "malicious") else "info")

        await asyncio.gather(*(deep_one(d) for d in candidates))
    await rep.stage("deep", "done", f"{sum(1 for d in deps if d.deep_scanned)} packages deep-scanned")

    # ---- verdict ----------------------------------------------------------------------------------------
    await rep.stage("verdict", "running", "Summarising")
    for d in deps:
        _score(d)
    deps.sort(key=lambda d: (-d.score, not d.direct, d.name))
    res.deps = deps
    res.score = max((d.score for d in deps), default=0)
    res.verdict = scoring.verdict(res.score)
    _summarise(res)
    res.duration_s = round(time.monotonic() - t0, 2)
    res.timings = rep.timings
    await rep.stage("verdict", "done", res.headline)
    return res


_DEEP_SINK = None  # set by the server to store deep-scan results in history


def _priority(d: ProjectDep) -> float:
    p = 0.0
    p += 3 if d.install_script else 0
    p += 4 if d.lookalike_of else 0
    p += 2 if d.direct else 0
    p += d.score / 20
    p += 2 if any(f.rule == "REP-NEW-RELEASE" for f in d.findings) else 0
    return p


def _score(d: ProjectDep) -> None:
    d.score, _ = scoring.score_findings(d.findings)
    if d.exists is False and not any(v.malicious for v in d.vulnerabilities):
        d.score = min(d.score, 70)  # nothing to install yet: a hijack risk, not malware
    d.verdict = scoring.verdict(d.score)
    seen = set(d.reasons)
    for f in sorted(d.findings, key=lambda f: -f.severity.rank):
        if f.severity.rank >= Severity.medium.rank or f.rule in ("INTEL-VULN", "DEP-INSTALL-SCRIPT", "REP-NEW-RELEASE"):
            s = scoring.sentence(f)
            if s and s not in seen:
                d.reasons.append(s)
                seen.add(s)
    d.reasons = d.reasons[:6]


def _guess_name(files: list[tuple[str, str]]) -> str:
    import json
    import tomllib
    for fname, text in files:
        low = fname.lower()
        try:
            if low.endswith("package.json") or low.endswith("package-lock.json"):
                n = json.loads(text).get("name")
                if n:
                    return n
            if low.endswith("pyproject.toml"):
                doc = tomllib.loads(text)
                n = (doc.get("project") or {}).get("name") or ((doc.get("tool") or {}).get("poetry") or {}).get("name")
                if n:
                    return n
        except Exception:
            continue
    return files[0][0].replace("\\", "/").rsplit("/", 1)[-1] if files else "project"


def _summarise(res: ProjectResult) -> None:
    deps = res.deps
    c = {
        "total": len(deps), "direct": sum(1 for d in deps if d.direct), "malicious": sum(1 for d in deps if d.verdict == "malicious"),
        "suspicious": sum(1 for d in deps if d.verdict == "suspicious"), "low": sum(1 for d in deps if d.verdict == "low"),
        "vulnerable": sum(1 for d in deps if any(not v.malicious for v in d.vulnerabilities)),
        "install_scripts": sum(1 for d in deps if d.install_script), "unclaimed": sum(1 for d in deps if d.exists is False),
        "lookalikes": sum(1 for d in deps if d.lookalike_of), "deep_scanned": sum(1 for d in deps if d.deep_scanned),
        "unpinned": sum(1 for d in deps if any("not pinned" in r for r in d.reasons)),
        "remote": sum(1 for d in deps if d.remote), "new_releases": sum(1 for d in deps if any(f.rule == "REP-NEW-RELEASE" for f in d.findings)),
        "advisories": sum(len([v for v in d.vulnerabilities if not v.malicious]) for d in deps),
    }
    res.counts = c
    mal = [d for d in deps if d.verdict == "malicious"]
    sus = [d for d in deps if d.verdict == "suspicious"]
    if mal:
        names_ = ", ".join(f"{d.name}@{d.version}" for d in mal[:3])
        res.headline = f"{len(mal)} malicious {'dependency' if len(mal) == 1 else 'dependencies'} found: {names_}."
        res.recommendation = ("Remove the flagged packages now. If they were ever installed on a machine, treat it as "
                              "compromised: rotate every credential it could reach (cloud keys, npm/PyPI/GitHub tokens, SSH keys).")
    elif sus:
        res.headline = f"{len(sus)} of {len(deps)} dependencies look suspicious and need a closer look."
        res.recommendation = "Open each flagged dependency to read the evidence before installing or upgrading."
    elif c["unclaimed"]:
        res.headline = f"No malware found, but {c['unclaimed']} dependency name(s) are unclaimed on the public registry."
        res.recommendation = "Register those names (or move them under a scope you own) to close the dependency-confusion gap."
    else:
        res.headline = f"No signs of malware in {len(deps)} dependencies."
        res.recommendation = ("Keep using a lockfile. Consider a short cooldown before adopting brand-new releases, and "
                              "run Vigil in CI on every lockfile change.")
    story = [f"Analysed {c['total']} dependencies ({c['direct']} direct) from {', '.join(res.files)}."]
    if c["malicious"]:
        story.append(f"{c['malicious']} are known or detected malware.")
    if c["lookalikes"]:
        story.append(f"{c['lookalikes']} have names that imitate popular packages.")
    if c["unclaimed"]:
        story.append(f"{c['unclaimed']} are not on the public registry, so the names could be hijacked.")
    if c["install_scripts"]:
        story.append(f"{c['install_scripts']} run code at install time; the riskiest {c['deep_scanned']} were fully analysed.")
    if c["vulnerable"]:
        story.append(f"{c['vulnerable']} have known vulnerabilities ({c['advisories']} advisories).")
    if c["new_releases"]:
        story.append(f"{c['new_releases']} use a version released in the last {res.options.get('cooldown_days', 7)} days.")
    if c["unpinned"]:
        story.append(f"{c['unpinned']} are not pinned by a lockfile.")
    res.story = story
