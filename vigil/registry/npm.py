"""npm registry client."""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime
from urllib.parse import quote

from semantic_version import NpmSpec, Version

from ..models import Artifact, Maintainer, PackageMeta
from . import http
from .archive import VFS, unpack

REGISTRY = "https://registry.npmjs.org"


def encode_name(name: str) -> str:
    return quote(name, safe="@") if not name.startswith("@") else "@" + quote(name[1:], safe="")


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _repo_url(repo) -> str | None:
    if isinstance(repo, dict):
        repo = repo.get("url")
    if not isinstance(repo, str) or not repo:
        return None
    r = repo.strip()
    for pre in ("git+", "git:"):
        if r.startswith(pre):
            r = r[len(pre):]
    r = r.replace("ssh://git@", "https://").replace("git@github.com:", "https://github.com/")
    if r.startswith("//"):
        r = "https:" + r
    if r.startswith("github:"):
        r = "https://github.com/" + r[7:]
    elif "/" in r and ":" not in r and not r.startswith("http"):
        r = "https://github.com/" + r
    return r.removesuffix(".git")


async def packument(name: str) -> dict:
    return await http.get_json(f"{REGISTRY}/{encode_name(name)}")


def resolve_version(doc: dict, spec: str | None) -> str:
    versions = doc.get("versions") or {}
    tags = doc.get("dist-tags") or {}
    if not versions:
        raise http.NotFound(f"{doc.get('name')} has no published versions")
    if not spec or spec in ("latest", "*"):
        v = tags.get("latest")
        if v in versions:
            return v
        spec = "*"
    if spec in tags:
        return tags[spec]
    if spec in versions:
        return spec
    try:
        rng = NpmSpec(spec)
    except ValueError as e:
        raise http.NotFound(f"Version {spec!r} not found") from e
    parsed = []
    for v in versions:
        try:
            parsed.append(Version(v))
        except ValueError:
            continue
    best = rng.select(parsed)
    if best is None:
        raise http.NotFound(f"No version matches {spec!r}")
    return str(best)


def _sorted_versions(doc: dict) -> list[str]:
    times = doc.get("time") or {}
    vs = [v for v in (doc.get("versions") or {})]
    return sorted(vs, key=lambda v: times.get(v, ""))


def build_meta(doc: dict, version: str) -> PackageMeta:
    v = doc["versions"][version]
    times = doc.get("time") or {}
    ordered = _sorted_versions(doc)
    prev = None
    if version in ordered:
        i = ordered.index(version)
        # previous non-prerelease-ish version published before this one
        if i > 0:
            prev = ordered[i - 1]
    prev_doc = doc["versions"].get(prev) if prev else None
    npm_user = (v.get("_npmUser") or {}).get("name")
    lic = v.get("license") or doc.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    maint = [Maintainer(name=m.get("name"), email=m.get("email")) for m in (v.get("maintainers") or doc.get("maintainers") or []) if isinstance(m, dict)]
    author = v.get("author")
    if isinstance(author, dict):
        author = author.get("name")
    dist = v.get("dist") or {}
    return PackageMeta(
        ecosystem="npm",
        name=doc.get("name", v.get("name")),
        version=version,
        description=(v.get("description") or doc.get("description") or "")[:2000],
        license=lic if isinstance(lic, str) else None,
        homepage=v.get("homepage") if isinstance(v.get("homepage"), str) else None,
        repository=_repo_url(v.get("repository") or doc.get("repository")),
        author=author if isinstance(author, str) else None,
        maintainers=maint,
        publisher=npm_user,
        previous_version=prev,
        previous_publisher=((prev_doc or {}).get("_npmUser") or {}).get("name"),
        published_at=_parse_time(times.get(version)),
        created_at=_parse_time(times.get("created")),
        versions_count=len(doc.get("versions") or {}),
        latest_version=(doc.get("dist-tags") or {}).get("latest"),
        dependencies={k: str(s) for k, s in (v.get("dependencies") or {}).items()},
        dev_dependencies={k: str(s) for k, s in (v.get("devDependencies") or {}).items()},
        scripts={k: str(s) for k, s in (v.get("scripts") or {}).items()},
        deprecated=v.get("deprecated") if isinstance(v.get("deprecated"), str) else None,
        has_provenance_flag=bool((dist.get("attestations") or {}).get("provenance")),
        previous_had_provenance=bool(((prev_doc or {}).get("dist") or {}).get("attestations")) if prev_doc else None,
        keywords=[k for k in (v.get("keywords") or []) if isinstance(k, str)][:20],
        registry_url=f"https://www.npmjs.com/package/{doc.get('name')}/v/{version}",
        timeline=[{"version": x, "time": times.get(x)} for x in ordered[-60:]],
    )


async def downloads_last_month(name: str) -> int | None:
    try:
        d = await http.get_json(f"https://api.npmjs.org/downloads/point/last-month/{name}", retries=1)
        return int(d.get("downloads", 0))
    except Exception:
        return None


def verify_integrity(data: bytes, dist: dict) -> bool | None:
    integrity = dist.get("integrity")
    if integrity and integrity.startswith("sha512-"):
        expected = base64.b64decode(integrity[7:])
        return hashlib.sha512(data).digest() == expected
    if dist.get("shasum"):
        return hashlib.sha1(data).hexdigest() == dist["shasum"]
    return None


async def fetch_artifact(doc: dict, version: str) -> tuple[Artifact, VFS, bytes]:
    dist = doc["versions"][version].get("dist") or {}
    url = dist.get("tarball")
    if not url:
        raise http.RegistryError("Version has no tarball")
    data = await http.download(url)
    ok = verify_integrity(data, dist)
    if ok is False:
        raise http.RegistryError("Tarball integrity check FAILED: the download does not match the registry hash")
    vfs = unpack(data, url.rsplit("/", 1)[-1])
    d = http.digests(data)
    art = Artifact(
        filename=url.rsplit("/", 1)[-1], kind="npm-tarball", url=url, size=len(data),
        sha256=d["sha256"], sha512=d["sha512"], hash_verified=ok,
        file_count=len(vfs.files), unpacked_size=vfs.total_size, skipped=vfs.skipped[:50],
    )
    return art, vfs, data
