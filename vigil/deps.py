"""Dependency-tree resolution from registry metadata (used for SBOMs and for
checking every transitive dependency against threat intel)."""
from __future__ import annotations

import asyncio
import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .config import settings
from .models import DepNode
from .registry import http, npm, pypi


class _Cache:
    def __init__(self) -> None:
        self.docs: dict[str, dict | None] = {}
        self.locks: dict[str, asyncio.Lock] = {}

    async def get(self, key: str, fetch) -> dict | None:
        lock = self.locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self.docs:
                try:
                    self.docs[key] = await fetch()
                except (http.RegistryError, ValueError):
                    self.docs[key] = None
            return self.docs[key]


async def resolve_npm(root_deps: dict[str, str], limit: int | None = None) -> list[DepNode]:
    limit = limit or settings.max_dep_tree
    cache = _Cache()
    nodes: dict[tuple[str, str], DepNode] = {}
    sem = asyncio.Semaphore(12)
    queue: list[tuple[str, str, int, str | None]] = [(n, s, 1, None) for n, s in root_deps.items()]

    async def one(name: str, spec: str, depth: int, parent: str | None) -> list[tuple[str, str, int, str | None]]:
        if re.match(r"^(https?:|git|github:|file:|link:|workspace:)", spec):
            nodes[(name, spec)] = DepNode(name=name, spec=spec, depth=depth, parent=parent, flags=["remote"])
            return []
        if spec.startswith("npm:"):  # alias
            alias = spec[4:]
            name, _, spec = alias.rpartition("@") if alias.count("@") > (1 if alias.startswith("@") else 0) else (alias, "", "latest")
        async with sem:
            doc = await cache.get(f"npm:{name}", lambda: npm.packument(name))
        if not doc:
            nodes[(name, spec)] = DepNode(name=name, spec=spec, depth=depth, parent=parent, flags=["unresolved"])
            return []
        try:
            ver = npm.resolve_version(doc, spec or "latest")
        except http.RegistryError:
            nodes[(name, spec)] = DepNode(name=name, spec=spec, depth=depth, parent=parent, flags=["unresolved"])
            return []
        key = (name, ver)
        if key in nodes:
            return []
        v = doc["versions"][ver]
        lic = v.get("license")
        flags = []
        if any(k in (v.get("scripts") or {}) for k in ("preinstall", "install", "postinstall")):
            flags.append("install-script")
        nodes[key] = DepNode(name=name, version=ver, spec=spec, depth=depth, parent=parent, flags=flags,
                             license=lic if isinstance(lic, str) else None)
        return [(n, str(s), depth + 1, f"{name}@{ver}") for n, s in (v.get("dependencies") or {}).items()]

    while queue and len(nodes) < limit:
        batch, queue = queue[:40], queue[40:]
        results = await asyncio.gather(*(one(*item) for item in batch))
        for r in results:
            queue.extend(r)
    return list(nodes.values())[:limit]


def _pick_pypi(doc: dict, spec: str) -> str | None:
    try:
        ss = SpecifierSet(spec) if spec and spec != "*" else SpecifierSet()
    except InvalidSpecifier:
        ss = SpecifierSet()
    cands = []
    for v, files in (doc.get("releases") or {}).items():
        if not files or all(f.get("yanked") for f in files):
            continue
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if pv.is_prerelease:
            continue
        if pv in ss:
            cands.append(pv)
    return str(max(cands)) if cands else None


async def resolve_pypi(root_deps: dict[str, str], limit: int | None = None) -> list[DepNode]:
    limit = limit or settings.max_dep_tree
    cache = _Cache()
    nodes: dict[str, DepNode] = {}
    sem = asyncio.Semaphore(10)
    queue: list[tuple[str, str, int, str | None]] = [(n, s, 1, None) for n, s in root_deps.items()]

    async def one(name: str, spec: str, depth: int, parent: str | None):
        key = pypi.normalize(name)
        if key in nodes:
            return []
        async with sem:
            doc = await cache.get(f"pypi:{key}", lambda: pypi.project(name))
        if not doc:
            nodes[key] = DepNode(name=name, spec=spec, depth=depth, parent=parent, flags=["unresolved"])
            return []
        ver = _pick_pypi(doc, spec)
        if not ver:
            nodes[key] = DepNode(name=name, spec=spec, depth=depth, parent=parent, flags=["unresolved"])
            return []
        async with sem:
            rel = await cache.get(f"pypi:{key}:{ver}", lambda: pypi.release(name, ver))
        info = (rel or {}).get("info") or {}
        files = (rel or {}).get("urls") or []
        flags = []
        if files and not any(f.get("packagetype") == "bdist_wheel" for f in files):
            flags.append("sdist-only")  # installing it runs setup.py
        lic = info.get("license_expression") or info.get("license")
        nodes[key] = DepNode(name=info.get("name") or name, version=ver, spec=spec, depth=depth, parent=parent, flags=flags,
                             license=(lic[:60] if lic else None))
        reqs = pypi._parse_requires(info.get("requires_dist"))
        return [(n, s, depth + 1, f"{name}=={ver}") for n, s in reqs.items()]

    while queue and len(nodes) < limit:
        batch, queue = queue[:30], queue[30:]
        results = await asyncio.gather(*(one(*item) for item in batch))
        for r in results:
            queue.extend(r)
    return list(nodes.values())[:limit]


async def resolve(eco: str, root_deps: dict[str, str]) -> list[DepNode]:
    if not root_deps:
        return []
    return await (resolve_npm(root_deps) if eco == "npm" else resolve_pypi(root_deps))
