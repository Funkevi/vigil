"""Parse dependency manifests and lockfiles into a flat list of packages.

Supported: package-lock.json / npm-shrinkwrap.json (v1-v3), yarn.lock (classic and berry),
pnpm-lock.yaml (v5-v9), package.json, requirements*.txt, poetry.lock, Pipfile.lock, uv.lock,
pyproject.toml (PEP 621 and Poetry).
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field

import yaml


@dataclass
class LockedDep:
    ecosystem: str
    name: str
    version: str | None  # None = not pinned (manifest range only)
    spec: str | None = None
    direct: bool = False
    dev: bool = False
    optional: bool = False
    source_file: str = ""
    resolved: str | None = None
    integrity: str | None = None
    install_script: bool | None = None
    remote: str | None = None  # git/url/file source instead of the registry
    license: str | None = None
    flags: list[str] = field(default_factory=list)


class LockfileError(ValueError):
    pass


def detect(filename: str, text: str) -> str | None:
    f = filename.lower().replace("\\", "/").rsplit("/", 1)[-1]
    if f in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm-lock"
    if f == "yarn.lock":
        return "yarn"
    if f == "pnpm-lock.yaml":
        return "pnpm"
    if f == "package.json":
        return "package.json"
    if f == "poetry.lock":
        return "poetry"
    if f == "pipfile.lock":
        return "pipfile"
    if f == "uv.lock":
        return "uv"
    if f == "pyproject.toml":
        return "pyproject"
    if f.endswith(".txt") or f.endswith(".in") or "requirements" in f:
        return "requirements"
    # sniff content
    t = text.lstrip()[:400]
    if t.startswith("{") and '"lockfileVersion"' in text[:2000]:
        return "npm-lock"
    if "lockfileVersion:" in t:
        return "pnpm"
    if "# yarn lockfile" in t or "__metadata:" in t:
        return "yarn"
    return None


def parse(filename: str, text: str) -> list[LockedDep]:
    kind = detect(filename, text)
    if kind is None:
        raise LockfileError(f"Unrecognised file: {filename}")
    try:
        deps = PARSERS[kind](text)
    except LockfileError:
        raise
    except Exception as e:
        raise LockfileError(f"Could not parse {filename}: {e}") from e
    for d in deps:
        d.source_file = filename
    return _dedupe(deps)


def _dedupe(deps: list[LockedDep]) -> list[LockedDep]:
    seen: dict[tuple, LockedDep] = {}
    for d in deps:
        k = (d.ecosystem, d.name.lower(), d.version)
        if k in seen:
            o = seen[k]
            o.direct = o.direct or d.direct
            o.dev = o.dev and d.dev
            o.install_script = o.install_script or d.install_script
        else:
            seen[k] = d
    return list(seen.values())


def _npm_remote(resolved: str | None, version: str | None) -> str | None:
    for v in (resolved, version):
        if not v:
            continue
        if v.startswith(("git", "github:", "gitlab:", "bitbucket:", "file:", "link:")) or "://" in v and not re.match(
                r"https?://registry\.(npmjs\.org|yarnpkg\.com|npmmirror\.com)/", v):
            if v.startswith("https://registry.") or "/-/" in v and v.endswith(".tgz") and "registry" in v:
                return None
            return v
    return None


# ------------------------------------------------------------------------------------------------ npm
def parse_npm_lock(text: str) -> list[LockedDep]:
    doc = json.loads(text)
    out: list[LockedDep] = []
    pkgs = doc.get("packages")
    if isinstance(pkgs, dict) and pkgs:
        root = pkgs.get("") or {}
        direct = set((root.get("dependencies") or {})) | set((root.get("devDependencies") or {})) | \
            set((root.get("optionalDependencies") or {}))
        for path, info in pkgs.items():
            if not path or info.get("link") or "node_modules/" not in path:
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            ver = info.get("version")
            top = path.count("node_modules/") == 1 and path.startswith("node_modules/")
            out.append(LockedDep("npm", name, ver, direct=top and name in direct, dev=bool(info.get("dev") or info.get("devOptional")),
                                 optional=bool(info.get("optional")), resolved=info.get("resolved"),
                                 integrity=info.get("integrity"), install_script=bool(info.get("hasInstallScript")),
                                 remote=_npm_remote(info.get("resolved"), ver), license=info.get("license")))
        return out
    # lockfile v1
    top_names = set((doc.get("dependencies") or {}))

    def walk(deps: dict, depth: int) -> None:
        for name, info in deps.items():
            ver = info.get("version")
            out.append(LockedDep("npm", name, ver if ver and not _npm_remote(None, ver) else ver, direct=False,
                                 dev=bool(info.get("dev")), optional=bool(info.get("optional")), resolved=info.get("resolved"),
                                 integrity=info.get("integrity"), remote=_npm_remote(info.get("resolved"), ver)))
            if info.get("dependencies"):
                walk(info["dependencies"], depth + 1)

    walk(doc.get("dependencies") or {}, 0)
    for d in out:
        if d.name in top_names and not d.dev:
            d.direct = True
    return out


def _split_spec(spec: str) -> tuple[str, str]:
    """'@scope/name@^1.0' -> ('@scope/name', '^1.0'); 'name@npm:^1' -> ('name', 'npm:^1')."""
    spec = spec.strip().strip('"').strip("'")
    i = spec.find("@", 1)
    if i == -1:
        return spec, ""
    return spec[:i], spec[i + 1:]


def parse_yarn(text: str) -> list[LockedDep]:
    out: list[LockedDep] = []
    berry = "__metadata:" in text
    blocks = re.split(r"\n(?=\S)", text)
    for b in blocks:
        lines = b.splitlines()
        if not lines or lines[0].startswith("#") or not lines[0].rstrip().endswith(":"):
            continue
        header = lines[0].rstrip()[:-1]
        if header.strip('"') == "__metadata":
            continue
        specs = [s.strip() for s in header.split(",")]
        name, rng = _split_spec(specs[0])
        if "@workspace:" in specs[0] or rng.startswith(("workspace:", "link:", "portal:")):
            continue
        fields: dict[str, str] = {}
        for ln in lines[1:]:
            m = re.match(r"^\s{2}(\w[\w-]*)(?::\s*|\s+)(.+)$", ln)
            if m and not ln.startswith("    "):
                fields[m.group(1)] = m.group(2).strip().strip('"')
        ver = fields.get("version")
        resolved = fields.get("resolved") or fields.get("resolution")
        remote = None
        if berry:
            res = fields.get("resolution", "")
            if res and "@npm:" not in res:
                remote = res
            if rng.startswith("npm:") and "@" in rng[4:]:  # alias: "alias@npm:real@^1"
                name = _split_spec(rng[4:])[0]
        else:
            remote = _npm_remote(resolved, rng if not re.match(r"^[\^~<>=*\d]", rng or "x") else None)
        out.append(LockedDep("npm", name, ver, spec=rng, resolved=resolved, integrity=fields.get("integrity") or fields.get("checksum"),
                             remote=remote))
    return out


def _pnpm_key(key: str) -> tuple[str, str | None]:
    k = key.lstrip("/")
    k = re.sub(r"\(.*$", "", k)  # peer suffix
    k = k.split("_", 1)[0] if re.search(r"@\d[^/]*_", k) else k
    if re.match(r"^(@[^/]+/)?[^/@]+/\d", k):  # v5: name/version
        name, ver = k.rsplit("/", 1)
        return name, ver
    name, ver = _split_spec(k)
    return name, ver or None


def parse_pnpm(text: str) -> list[LockedDep]:
    doc = yaml.safe_load(text) or {}
    out: list[LockedDep] = []
    direct: set[str] = set()
    importers = doc.get("importers") or {".": doc}
    for imp in importers.values():
        for sect in ("dependencies", "devDependencies", "optionalDependencies"):
            for n in (imp.get(sect) or {}):
                direct.add(n)
    pkgs = doc.get("packages") or {}
    snaps = doc.get("snapshots") or {}
    for key, info in pkgs.items():
        info = info or {}
        name, ver = _pnpm_key(key)
        name = info.get("name") or name
        ver = info.get("version") or ver
        res = info.get("resolution") or {}
        remote = res.get("tarball") if res.get("tarball") and "registry" not in res.get("tarball", "") else \
            (res.get("repo") or (f"{res.get('type')}" if res.get("type") in ("git", "directory") else None))
        out.append(LockedDep("npm", name, ver, direct=name in direct, dev=bool(info.get("dev")), optional=bool(info.get("optional")),
                             integrity=res.get("integrity"), install_script=bool(info.get("requiresBuild") or info.get("hasInstallScript")),
                             remote=remote, license=info.get("license")))
    if not pkgs and snaps:
        for key in snaps:
            name, ver = _pnpm_key(key)
            out.append(LockedDep("npm", name, ver, direct=name in direct))
    return out


def parse_package_json(text: str) -> list[LockedDep]:
    doc = json.loads(text)
    out: list[LockedDep] = []
    for sect, dev in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
        for name, spec in (doc.get(sect) or {}).items():
            spec = str(spec)
            remote = spec if re.match(r"^(git|github:|gitlab:|bitbucket:|file:|link:|https?:)", spec) or \
                re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec) else None
            exact = spec.lstrip("=v").strip() if re.fullmatch(r"=?v?\d+\.\d+\.\d+(-[\w.]+)?", spec.strip()) else None
            out.append(LockedDep("npm", name, exact, spec=spec, direct=True, dev=dev, optional=sect.startswith("optional"),
                                 remote=remote))
    return out


# ------------------------------------------------------------------------------------------------ python
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*?)\s*(;.*)?$")


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pin(spec: str) -> str | None:
    m = re.fullmatch(r"\s*===?\s*([^\s,;]+)\s*", spec or "")
    return m.group(1) if m else None


def parse_requirements(text: str) -> list[LockedDep]:
    out: list[LockedDep] = []
    joined = re.sub(r"\\\n", " ", text)
    for raw in joined.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "-c", "--requirement", "--constraint", "--index-url", "--extra-index-url", "-i ",
                            "--find-links", "-f ", "--trusted-host", "--no-binary", "--only-binary", "--prefer-binary",
                            "--pre", "--require-hashes")):
            if line.startswith(("--extra-index-url", "--index-url", "-i ")):
                out.append(LockedDep("pypi", "(index)", None, spec=line, flags=["custom-index"]))
            continue
        line = re.sub(r"\s--hash[= ]\S+", "", line)
        if line.startswith(("-e", "--editable")) or "://" in line or line.startswith(("git+", ".", "/")):
            m = re.search(r"#egg=([\w.-]+)", line) or re.match(r"^([A-Za-z0-9][\w.-]*)\s*@\s*\S+", line)
            name = m.group(1) if m else line.split("/")[-1].split("@")[0][:60]
            out.append(LockedDep("pypi", _norm_py(name), None, spec=line, direct=True, remote=line))
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3) or ""
        if spec.startswith("@"):
            out.append(LockedDep("pypi", _norm_py(name), None, spec=spec, direct=True, remote=spec[1:].strip()))
            continue
        out.append(LockedDep("pypi", _norm_py(name), _pin(spec), spec=spec or None, direct=True))
    if any(d.flags == ["custom-index"] for d in out):
        flag = next(d.spec for d in out if d.flags == ["custom-index"])
        out = [d for d in out if d.name != "(index)"]
        for d in out:
            if "--extra-index-url" in (flag or ""):
                d.flags.append("extra-index-url")
    return out


def parse_poetry(text: str) -> list[LockedDep]:
    doc = tomllib.loads(text)
    out = []
    for p in doc.get("package") or []:
        src = p.get("source") or {}
        remote = src.get("url") if src.get("type") in ("git", "url", "file", "directory") else None
        groups = p.get("groups") or ([p.get("category")] if p.get("category") else ["main"])
        out.append(LockedDep("pypi", _norm_py(p["name"]), p.get("version"), dev="main" not in groups,
                             optional=bool(p.get("optional")), remote=remote))
    return out


def parse_pipfile(text: str) -> list[LockedDep]:
    doc = json.loads(text)
    out = []
    for sect, dev in (("default", False), ("develop", True)):
        for name, info in (doc.get(sect) or {}).items():
            ver = _pin(info.get("version", "")) if isinstance(info, dict) else None
            remote = (info.get("git") or info.get("path") or info.get("file")) if isinstance(info, dict) else None
            out.append(LockedDep("pypi", _norm_py(name), ver, direct=True, dev=dev, remote=remote))
    return out


def parse_uv(text: str) -> list[LockedDep]:
    doc = tomllib.loads(text)
    out = []
    pkgs = doc.get("package") or []
    roots = [p for p in pkgs if (p.get("source") or {}).get("editable") or (p.get("source") or {}).get("virtual")]
    direct = {(_norm_py(d.get("name", ""))) for r in roots for d in (r.get("dependencies") or [])}
    for p in pkgs:
        src = p.get("source") or {}
        if src.get("editable") or src.get("virtual"):
            continue
        remote = src.get("git") or src.get("url") or src.get("path") or src.get("directory")
        out.append(LockedDep("pypi", _norm_py(p["name"]), p.get("version"), direct=_norm_py(p["name"]) in direct, remote=remote))
    return out


def parse_pyproject(text: str) -> list[LockedDep]:
    doc = tomllib.loads(text)
    out = []
    proj = doc.get("project") or {}
    for req in proj.get("dependencies") or []:
        out += parse_requirements(req)
    for group, reqs in (proj.get("optional-dependencies") or {}).items():
        for req in reqs:
            for d in parse_requirements(req):
                d.optional = True
                out.append(d)
    for group, reqs in (doc.get("dependency-groups") or {}).items():
        for req in reqs:
            if isinstance(req, str):
                for d in parse_requirements(req):
                    d.dev = True
                    out.append(d)
    poetry = (doc.get("tool") or {}).get("poetry") or {}
    sections = [(poetry.get("dependencies") or {}, False)]
    for g in (poetry.get("group") or {}).values():
        sections.append((g.get("dependencies") or {}, True))
    sections.append((poetry.get("dev-dependencies") or {}, True))
    for deps, dev in sections:
        for name, spec in deps.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict):
                remote = spec.get("git") or spec.get("url") or spec.get("path")
                s = spec.get("version")
            else:
                remote, s = None, str(spec)
            pin = s if s and re.fullmatch(r"\d[\w.]*", s) else _pin(s or "")
            out.append(LockedDep("pypi", _norm_py(name), pin, spec=s, direct=True, dev=dev, remote=remote))
    for d in out:
        d.direct = True
    return out


PARSERS = {
    "npm-lock": parse_npm_lock, "yarn": parse_yarn, "pnpm": parse_pnpm, "package.json": parse_package_json,
    "requirements": parse_requirements, "poetry": parse_poetry, "pipfile": parse_pipfile, "uv": parse_uv,
    "pyproject": parse_pyproject,
}


def purl(eco: str, name: str, version: str | None) -> str:
    from urllib.parse import quote
    if eco == "npm":
        if name.startswith("@") and "/" in name:
            scope, n = name.split("/", 1)
            base = f"pkg:npm/{quote(scope)}/{quote(n)}"
        else:
            base = f"pkg:npm/{quote(name)}"
    else:
        base = f"pkg:pypi/{_norm_py(name)}"
    return base + (f"@{quote(version)}" if version else "")
