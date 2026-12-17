"""Threat intelligence: OSV.dev (includes the OpenSSF malicious-packages feed and
GitHub advisories), npm security holding packages, and reputation signals."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Finding, PackageMeta, Vulnerability
from ..registry import http
from . import rules

OSV = "https://api.osv.dev/v1"
OSV_ECO = {"npm": "npm", "pypi": "PyPI"}
MAL_RE = re.compile(r"malicious (code|package)|contains malware|embedded malware|typosquat", re.I)


def _severity(v: dict) -> str | None:
    db = v.get("database_specific") or {}
    if isinstance(db.get("severity"), str):
        return db["severity"].lower()
    for s in v.get("severity") or []:
        score = s.get("score", "")
        if isinstance(score, str) and score.startswith("CVSS"):
            return "cvss"
    return None


def _fixed(v: dict) -> str | None:
    for aff in v.get("affected") or []:
        for r in aff.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    return e["fixed"]
    return None


def to_vuln(v: dict, package: str | None = None, version: str | None = None) -> Vulnerability:
    vid = v.get("id", "")
    summary = v.get("summary") or (v.get("details") or "")[:200]
    malicious = vid.startswith("MAL-") or any(a.startswith("MAL-") for a in v.get("aliases") or []) or bool(MAL_RE.search(summary or ""))
    return Vulnerability(
        id=vid, summary=summary[:300], severity=_severity(v), aliases=(v.get("aliases") or [])[:6], malicious=malicious,
        package=package, version=version, fixed=_fixed(v),
        url=f"https://osv.dev/vulnerability/{vid}" if vid else None,
    )


async def osv_query(eco: str, name: str, version: str | None) -> list[Vulnerability]:
    body: dict = {"package": {"name": name, "ecosystem": OSV_ECO[eco]}}
    if version:
        body["version"] = version
    r = await http.request("POST", f"{OSV}/query", json=body)
    if r.status_code >= 400:
        raise http.RegistryError(f"OSV returned {r.status_code}")
    return [to_vuln(v, name, version) for v in (r.json().get("vulns") or [])]


async def osv_batch(eco: str, pkgs: list[tuple[str, str | None]]) -> dict[tuple[str, str | None], list[str]]:
    """Returns {(name, version): [vuln ids]} using the batch endpoint (1000 per call)."""
    out: dict[tuple[str, str | None], list[str]] = {}
    for i in range(0, len(pkgs), 1000):
        chunk = pkgs[i:i + 1000]
        queries = []
        for name, ver in chunk:
            q: dict = {"package": {"name": name, "ecosystem": OSV_ECO[eco]}}
            if ver:
                q["version"] = ver
            queries.append(q)
        r = await http.request("POST", f"{OSV}/querybatch", json={"queries": queries})
        if r.status_code >= 400:
            raise http.RegistryError(f"OSV batch returned {r.status_code}")
        for (name, ver), res in zip(chunk, r.json().get("results") or []):
            out[(name, ver)] = [v["id"] for v in (res.get("vulns") or [])]
    return out


async def osv_get(vid: str) -> dict:
    return await http.get_json(f"{OSV}/vulns/{vid}")


def intel_findings(eco: str, meta: PackageMeta | None, vulns: list[Vulnerability]) -> list[Finding]:
    out: list[Finding] = []
    mal = [v for v in vulns if v.malicious]
    if mal:
        v = mal[0]
        out.append(rules.make("INTEL-MALICIOUS", "intel", source="intel", confidence=0.98,
                              evidence={"target": v.id, "detail": v.summary, "url": v.url,
                                        "all": [m.id for m in mal][:10]}))
    other = [v for v in vulns if not v.malicious]
    if other:
        high = [v for v in other if (v.severity or "") in ("high", "critical")]
        out.append(rules.make("INTEL-VULN", "intel", source="intel", confidence=0.95,
                              title=f"{len(other)} known vulnerabilit{'y' if len(other) == 1 else 'ies'}"
                                    + (f" ({len(high)} high/critical)" if high else ""),
                              evidence={"target": ", ".join(v.id for v in other[:5]), "count": len(other)}))
    if meta is not None and eco == "npm" and (
            meta.version.endswith("-security") or "security holding package" in (meta.description or "").lower()):
        out.append(rules.make("INTEL-HOLDING", "intel", source="intel", confidence=0.99,
                              evidence={"target": f"{meta.name}@{meta.version}",
                                        "detail": "npm replaced this package with a security placeholder"}))
    return out


def reputation_findings(meta: PackageMeta | None, file_count: int, has_hooks: bool, is_popular: bool) -> list[Finding]:
    if meta is None:
        return []
    out: list[Finding] = []
    now = datetime.now(timezone.utc)
    if meta.created_at:
        age = (now - meta.created_at).days
        if age < 30 and not is_popular:
            out.append(rules.make("REP-NEW", "metadata", source="reputation", confidence=0.6,
                                  severity=rules.S.medium if age < 7 else None,
                                  title=f"Package first published {age} day{'s' if age != 1 else ''} ago",
                                  evidence={"target": meta.created_at.date().isoformat(), "age_days": age}))
    if meta.ecosystem == "npm" and meta.publisher and meta.previous_publisher and meta.publisher != meta.previous_publisher:
        age = (now - meta.created_at).days if meta.created_at else 0
        if age > 60:
            out.append(rules.make("REP-NEW-PUBLISHER", "metadata", source="reputation", confidence=0.55,
                                  evidence={"target": meta.publisher,
                                            "detail": f"{meta.previous_version} was published by {meta.previous_publisher}"}))
    if meta.previous_had_provenance and not meta.has_provenance_flag:
        out.append(rules.make("REP-PROVENANCE-LOST", "metadata", source="reputation", confidence=0.8,
                              evidence={"target": meta.version,
                                        "detail": f"{meta.previous_version} had signed provenance, {meta.version} does not"}))
    if not meta.repository:
        out.append(rules.make("REP-NO-SOURCE", "metadata", source="reputation", confidence=0.5))
    if has_hooks and file_count <= 4 and len(meta.description or "") < 15 and not is_popular:
        out.append(rules.make("REP-EMPTY", "metadata", source="reputation", confidence=0.6,
                              evidence={"detail": f"{file_count} files, description '{(meta.description or '')[:40]}'"}))
    return out
