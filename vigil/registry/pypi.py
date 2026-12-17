"""PyPI client (JSON API + PEP 691 simple API)."""
from __future__ import annotations

import re
from datetime import datetime

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ..models import Artifact, Maintainer, PackageMeta
from . import http
from .archive import VFS, unpack

PYPI = "https://pypi.org"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _t(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


async def project(name: str) -> dict:
    return await http.get_json(f"{PYPI}/pypi/{normalize(name)}/json")


async def release(name: str, version: str) -> dict:
    return await http.get_json(f"{PYPI}/pypi/{normalize(name)}/{version}/json")


def _release_times(doc: dict) -> dict[str, str]:
    out = {}
    for v, files in (doc.get("releases") or {}).items():
        ts = [f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")]
        if ts:
            out[v] = min(ts)
    return out


def resolve_version(doc: dict, spec: str | None) -> str:
    releases = {v: f for v, f in (doc.get("releases") or {}).items() if f}
    if not spec or spec in ("latest", "*"):
        v = (doc.get("info") or {}).get("version")
        if v:
            return v
        spec = ""
    if spec in releases or spec in (doc.get("releases") or {}):
        return spec
    s = spec if any(spec.startswith(op) for op in "<>=!~") else f"=={spec}"
    try:
        ss = SpecifierSet(s)
    except InvalidSpecifier as e:
        raise http.NotFound(f"Invalid version specifier {spec!r}") from e
    cands = []
    for v in releases:
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if pv in ss:
            cands.append(pv)
    if not cands:
        raise http.NotFound(f"No release matches {spec!r}")
    return str(max(cands))


def _parse_requires(reqs: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for r in reqs or []:
        if "extra ==" in r or "extra==" in r:
            continue
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)", r)
        if not m:
            continue
        spec = m.group(3).split(";")[0].strip().strip("()")
        out[m.group(1)] = spec or "*"
    return out


_FORGE = re.compile(r"^https?://(?:www\.)?(github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)/([^/#?\s]+)/([^/#?\s]+)", re.I)
_NOT_REPO_OWNERS = {"sponsors", "orgs", "users", "settings", "marketplace", "apps", "features", "topics", "collections"}


def repo_root(url: str | None) -> str | None:
    """https://github.com/o/r/issues/1 -> https://github.com/o/r ; None for Sponsors/Funding-style links."""
    m = _FORGE.match((url or "").strip())
    if not m or m.group(2).lower() in _NOT_REPO_OWNERS:
        return None
    name = re.sub(r"\.git$", "", m.group(3))
    return f"https://{m.group(1).lower()}/{m.group(2)}/{name}"


def pick_repo(project_urls: dict[str, str], home_page: str | None = None) -> str | None:
    """The package's source repository from PyPI project_urls, preferring explicit Source/Repository labels and
    ignoring funding, sponsor, documentation and issue-tracker links."""
    ranked: list[tuple[int, str]] = []
    for key, val in project_urls.items():
        k = key.lower().replace("-", " ").replace("_", " ")
        root = repo_root(val)
        if not root:
            continue
        if any(w in k for w in ("fund", "sponsor", "donat", "tidelift", "changelog", "release notes")):
            rank = 9
        elif any(w in k for w in ("source", "repository", "repo", "code", "github", "gitlab")):
            rank = 0
        elif any(w in k for w in ("home", "url")):
            rank = 2
        elif any(w in k for w in ("issue", "bug", "tracker")):
            rank = 3
        else:
            rank = 4
        ranked.append((rank, root))
    if home_page and repo_root(home_page):
        ranked.append((2, repo_root(home_page)))  # type: ignore[arg-type]
    ranked = [r for r in ranked if r[0] < 9]
    return min(ranked)[1] if ranked else None


def build_meta(proj: dict, rel: dict, version: str) -> PackageMeta:
    info = rel.get("info") or {}
    times = _release_times(proj)
    ordered = sorted(times, key=lambda v: times[v])
    prev = None
    if version in ordered:
        i = ordered.index(version)
        prev = ordered[i - 1] if i > 0 else None
    urls = info.get("project_urls") or {}
    repo = pick_repo(urls, info.get("home_page"))
    maint = []
    if info.get("author") or info.get("author_email"):
        maint.append(Maintainer(name=info.get("author"), email=info.get("author_email")))
    if info.get("maintainer") or info.get("maintainer_email"):
        maint.append(Maintainer(name=info.get("maintainer"), email=info.get("maintainer_email")))
    files = rel.get("urls") or []
    lic = info.get("license_expression") or info.get("license")
    if lic and len(lic) > 80:
        lic = lic.splitlines()[0][:80]
    return PackageMeta(
        ecosystem="pypi",
        name=info.get("name") or proj.get("info", {}).get("name"),
        version=version,
        description=(info.get("summary") or "")[:2000],
        license=lic or None,
        homepage=info.get("home_page") or urls.get("Homepage") or urls.get("homepage"),
        repository=repo,
        author=info.get("author") or None,
        maintainers=maint,
        previous_version=prev,
        published_at=_t(min((f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")), default=None)),
        created_at=_t(times[ordered[0]]) if ordered else None,
        versions_count=len(times),
        latest_version=(proj.get("info") or {}).get("version"),
        dependencies=_parse_requires(info.get("requires_dist")),
        yanked=any(f.get("yanked") for f in files),
        keywords=[k.strip() for k in re.split(r"[,\s]+", info.get("keywords") or "") if k.strip()][:20],
        registry_url=f"https://pypi.org/project/{info.get('name')}/{version}/",
        timeline=[{"version": v, "time": times[v]} for v in ordered[-60:]],
    )


def choose_files(rel: dict) -> list[dict]:
    files = rel.get("urls") or []
    sdists = [f for f in files if f.get("packagetype") == "sdist"]
    wheels = [f for f in files if f.get("packagetype") == "bdist_wheel"]

    def wheel_rank(f: dict) -> tuple:
        n = f["filename"]
        return (
            0 if n.endswith("-none-any.whl") else 1,
            0 if "manylinux" in n and "x86_64" in n else 1,
            f.get("size", 0),
        )

    chosen = []
    if sdists:
        chosen.append(sdists[0])
    if wheels:
        chosen.append(sorted(wheels, key=wheel_rank)[0])
    if not chosen:
        chosen = [f for f in files if f.get("packagetype") in ("bdist_egg",)][:1]
    return chosen


async def downloads_last_month(name: str) -> int | None:
    try:
        d = await http.get_json(f"https://pypistats.org/api/packages/{normalize(name)}/recent", retries=1)
        return int((d.get("data") or {}).get("last_month") or 0)
    except Exception:
        return None


async def fetch_artifacts(rel: dict) -> tuple[list[Artifact], VFS, list[tuple[dict, bytes]]]:
    combined = VFS()
    arts: list[Artifact] = []
    raw: list[tuple[dict, bytes]] = []
    for f in choose_files(rel):
        data = await http.download(f["url"])
        d = http.digests(data)
        expected = (f.get("digests") or {}).get("sha256")
        ok = (d["sha256"] == expected) if expected else None
        if ok is False:
            raise http.RegistryError(f"Hash mismatch for {f['filename']}: download does not match PyPI's sha256")
        vfs = unpack(data, f["filename"])
        kind = "sdist" if f.get("packagetype") == "sdist" else "wheel"
        combined.merge(vfs, kind)
        raw.append((f, data))
        arts.append(Artifact(
            filename=f["filename"], kind=kind, url=f["url"], size=len(data), sha256=d["sha256"], sha512=d["sha512"],
            hash_verified=ok, file_count=len(vfs.files), unpacked_size=vfs.total_size, skipped=vfs.skipped[:50],
        ))
    if not arts:
        raise http.RegistryError("This release has no downloadable files")
    return arts, combined, raw
