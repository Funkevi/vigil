"""Static analysis driver: works out the execution context of every file in a
package (install / startup / import / runtime) by following install hooks and
module imports, then runs the right analyzer on each file."""
from __future__ import annotations

import json
import posixpath
import ast
import re
import tomllib
from dataclasses import dataclass, field

from ...config import settings
from ...models import DecodedPayload, Finding, PackageMeta
from ...registry.archive import VFS
from .. import patterns as P
from . import js_ast, python_ast, shell
from ...models import Severity
from .collector import Collector

JS_EXT = (".js", ".cjs", ".mjs", ".jsx")
PY_EXT = (".py", ".pyw")
SH_EXT = (".sh", ".bash", ".ps1", ".bat", ".cmd")
NPM_HOOKS = ("preinstall", "install", "postinstall")
NATIVE_LIB_EXT = (".node", ".so", ".pyd", ".dll", ".dylib", ".a", ".lib", ".o", ".obj", ".wasm")
CTX_RANK = {"install": 4, "startup": 4, "import": 3, "runtime": 1, "dormant": 0}
SKIP_DIRS = re.compile(r"(^|/)(node_modules|\.git)/")
LAUNCH_RE = re.compile(r"\b(spawn|spawnSync|fork|execFile|execFileSync|exec|execSync)\s*\(|new\s+Worker\s*\(")
DORMANT_RE = re.compile(r"(^|/)(tests?|testing|__tests__|spec|docs?|examples?|samples?|benchmarks?|bench|ci|\.github|"
                        r"\.circleci|tools|scripts|vendored-[^/]+|_vendored|third_party|thirdparty|vendor|fixtures?|demo|site)/", re.I)


@dataclass
class StaticResult:
    findings: list[Finding] = field(default_factory=list)
    decoded: list[DecodedPayload] = field(default_factory=list)
    files: list[dict] = field(default_factory=list)
    contexts: dict[str, str] = field(default_factory=dict)
    manifest: dict = field(default_factory=dict)
    install_hooks: dict[str, str] = field(default_factory=dict)
    top_level_modules: list[str] = field(default_factory=list)
    light_scanned: int = 0  # files only pattern-scanned because the time budget ran out


def _decode(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


def _is_executable(data: bytes, path: str) -> bool:
    if path.lower().endswith(NATIVE_LIB_EXT) or re.search(r"\.so(\.\d+)+$", path):
        return False
    return data[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe") or (
        data[:2] == b"MZ" and path.lower().endswith((".exe", ".scr", ".com", "")) and b"PE\x00\x00" in data[:1024])


def light_scan(path: str, text: str, ctx: str, col: Collector) -> None:
    """Fast pattern scan for code that never runs automatically (tests, docs, CI, vendored
    tooling) or for runtime code once the analysis time budget is spent."""
    from .. import patterns as P
    for ind, kind in P.ioc_match(text):
        if kind not in P.WEAK_IOC:
            col.hit("NET-IOC", ctx, path, None, None, 0.5, target=ind, detail=kind)
    for rule, m in P.string_indicators(text):
        if rule in ("COLLECT-BROWSER", "COLLECT-WALLET", "IMPACT-MINER", "IMPACT-REVSHELL", "WORM-PROPAGATE"):
            col.hit(rule, ctx, path, None, None, 0.45, target=m)
    if re.search(r"\b(exec|eval)\s*\(\s*(base64|zlib|marshal|codecs|Buffer\.from|atob)", text):
        col.hit("OBF-EXEC-DECODED", ctx, path, None, None, 0.6, detail="pattern match (light scan)")


class StaticEngine:
    budget_s = 45.0

    def __init__(self, vfs: VFS, ecosystem: str, meta: PackageMeta | None = None) -> None:
        self.vfs, self.eco, self.meta = vfs, ecosystem, meta
        self.col = Collector()
        self.col.recurse = self._recurse
        self.res = StaticResult()
        self.ctx: dict[str, str] = {}
        self.js_root = ""

    # ------------------------------------------------------------ dispatch
    def _recurse(self, label: str, text: str, lang: str, context: str, depth: int) -> None:
        self.analyze_text(label, text, lang, context, depth)

    def analyze_text(self, path: str, text: str, lang: str, context: str, depth: int = 0):
        if lang == "py":
            return python_ast.analyze(path, text, context, self.col, depth)
        if lang == "js":
            return js_ast.analyze(path, text, context, self.col, depth)
        if lang == "sh":
            return shell.analyze(path, text, context, self.col, depth)
        return None

    def set_ctx(self, path: str, ctx: str) -> bool:
        if CTX_RANK.get(ctx, 0) > CTX_RANK.get(self.ctx.get(path, ""), 0):
            self.ctx[path] = ctx
            return True
        return False

    # ------------------------------------------------------------ npm
    def resolve_js(self, base_dir: str, spec: str) -> str | None:
        spec = spec.split("?")[0]
        cand = posixpath.normpath(posixpath.join(base_dir, spec))
        for p in (cand, cand + ".js", cand + ".cjs", cand + ".mjs", cand + ".json",
                  posixpath.join(cand, "index.js"), posixpath.join(cand, "index.cjs"), posixpath.join(cand, "index.mjs")):
            if p in self.vfs.files:
                return p
        return None

    def follow_js(self, entries: list[str], ctx: str) -> None:
        queue = [e for e in entries if e]
        for e in queue:
            self.set_ctx(e, ctx)
        seen = set()
        while queue:
            p = queue.pop()
            if p in seen or not p.endswith(JS_EXT):
                continue
            seen.add(p)
            self.set_ctx(p, ctx)
            try:
                tree_src = _decode(self.vfs.files[p])
            except KeyError:
                continue
            for spec in re.findall(r"""(?:require\s*\(\s*|import\s+(?:[\w*{}\s,]+\s+from\s+)?|import\s*\(\s*)['"](\.{1,2}/[^'"]+)['"]""", tree_src):
                r = self.resolve_js(posixpath.dirname(p), spec)
                if r and r not in seen:
                    queue.append(r)
            # scripts this file launches as a new process or worker (spawn('node', [path.join(__dirname, 'x.js')]),
            # fork('./worker.js'), new Worker(...)): they run in the same context as the launcher
            if LAUNCH_RE.search(tree_src) and re.search(r"child_process|worker_threads", tree_src):
                for spec in re.findall(r"""['"]((?:\.{0,2}/)?[\w@./-]+\.(?:c|m)?js)['"]""", tree_src):
                    for base in (posixpath.dirname(p), self.js_root):
                        r = self.resolve_js(base, spec if spec.startswith(".") else "./" + spec)
                        if r and r not in seen and r != p:
                            queue.append(r)
                            break

    def npm(self) -> None:
        pjs = [p for p in self.vfs.find("package.json") if not SKIP_DIRS.search(p)]
        if not pjs:
            self.col.hit("REP-EMPTY", "metadata", "package.json", None, None, 0.5, detail="no package.json in tarball")
            return
        pj_path = pjs[0]
        root = posixpath.dirname(pj_path)
        self.js_root = root
        try:
            pj = json.loads(_decode(self.vfs.files[pj_path]))
        except json.JSONDecodeError:
            pj = {}
            self.col.hit("REP-EMPTY", "metadata", pj_path, None, None, 0.4, detail="package.json is not valid JSON")
        self.res.manifest = {k: pj.get(k) for k in ("name", "version", "main", "scripts", "dependencies", "bin", "exports") if k in pj}
        scripts = {k: v for k, v in (pj.get("scripts") or {}).items() if isinstance(v, str)}
        hooks = {k: scripts[k] for k in NPM_HOOKS if k in scripts}
        self.res.install_hooks = hooks
        install_entries: list[str] = []
        for hook, cmd in hooks.items():
            self.col.hit("HOOK-NPM", "install", pj_path, None, f'"{hook}": "{cmd[:200]}"', 0.9, target=hook, detail=cmd[:300])
            refs = shell.analyze(f"{pj_path} › scripts.{hook}", cmd, "install", self.col, 0)
            # node -e "require('./index').run()" runs that module at install time too
            refs += re.findall(r"""require\(\s*\\?['"](\.{0,2}/?[\w@./-]+)\\?['"]\s*\)""", cmd)
            for ref in refs:
                r = self.resolve_js(root, ref) or (posixpath.normpath(posixpath.join(root, ref)) if posixpath.normpath(posixpath.join(root, ref)) in self.vfs.files else None)
                if r:
                    install_entries.append(r)
                    if _is_executable(self.vfs.files[r][:2048], r):
                        self.col.hit("BIN-EXEC-HOOK", "install", r, None, cmd[:200], 0.85, target=hook)
        gyp = posixpath.join(root, "binding.gyp")
        if gyp in self.vfs.files:
            gtxt = _decode(self.vfs.files[gyp])
            for m in re.finditer(r"<!@?\(([^)]*)\)", gtxt):
                self.col.hit("HOOK-GYP-CMD", "install", gyp, None, m.group(0)[:200], 0.7, detail=m.group(1)[:200])
                refs = shell.analyze(gyp, m.group(1), "install", self.col, 0)
                for ref in refs:
                    r = self.resolve_js(root, ref)
                    if r:
                        install_entries.append(r)
        # manifest confusion: registry metadata vs tarball package.json
        if self.meta is not None and self.meta.ecosystem == "npm":
            reg_hooks = {k: v for k, v in self.meta.scripts.items() if k in NPM_HOOKS}
            cmp_hooks = dict(hooks)
            if (f"{root}/binding.gyp" in self.vfs.files or "binding.gyp" in self.vfs.files) and \
                    "install" not in cmp_hooks and "preinstall" not in cmp_hooks:
                cmp_hooks["install"] = "node-gyp rebuild"  # npm adds this at publish time
            if reg_hooks.get("install") == "node-gyp rebuild" and "install" not in cmp_hooks:
                cmp_hooks["install"] = "node-gyp rebuild"  # added by npm when binding.gyp existed at publish time
            if set(reg_hooks) != set(cmp_hooks) and (reg_hooks or cmp_hooks):
                self.col.hit("MANIFEST-CONFUSION", "install", pj_path, None, None, 0.8,
                             detail=f"registry hooks {sorted(reg_hooks)} vs tarball hooks {sorted(hooks)}")
            tar_deps = {k: str(v) for k, v in (pj.get("dependencies") or {}).items()}
            if self.meta.dependencies and tar_deps and set(tar_deps) != set(self.meta.dependencies):
                diff = sorted(set(tar_deps) ^ set(self.meta.dependencies))[:10]
                self.col.hit("MANIFEST-CONFUSION", "install", pj_path, None, None, 0.7,
                             detail=f"dependencies differ: {', '.join(diff)}")
        for dep, spec in (pj.get("dependencies") or {}).items():
            s = str(spec)
            if re.match(r"^(https?:|git\+|git:|github:|gitlab:|bitbucket:|file:|link:)", s) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):
                self.col.hit("DEP-REMOTE", "install", pj_path, None, f'"{dep}": "{s[:120]}"', 0.75, target=dep, detail=s[:200])
                host = P.url_host(s) if s.startswith(("http:", "https:")) else None
                if host and (P.public_ip(host) or (s.startswith("http:") and not P.host_trusted(host))):
                    self.col.hit("DEP-UNTRUSTED-URL", "install", pj_path, None, f'"{dep}": "{s[:120]}"', 0.8,
                                 target=dep, detail=s[:200])
        # entry points
        main = pj.get("main") if isinstance(pj.get("main"), str) else "index.js"
        import_entries = [self.resolve_js(root, "./" + main.lstrip("./")) if not main.startswith(".") else self.resolve_js(root, main)]
        exp = pj.get("exports")
        for s in re.findall(r'"(\./[^"]+\.(?:c|m)?js)"', json.dumps(exp)) if exp else []:
            import_entries.append(self.resolve_js(root, s))
        if isinstance(pj.get("module"), str):
            import_entries.append(self.resolve_js(root, "./" + pj["module"].lstrip("./")))
        self.follow_js(install_entries, "install")
        self.follow_js([e for e in import_entries if e], "import")
        if not hooks and not any(e for e in import_entries):
            pass

    # ------------------------------------------------------------ python
    def py_module_files(self, root: str, mod: str) -> list[str]:
        parts = mod.strip(".").split(".")
        out = []
        for base in (root, posixpath.join(root, "src"), posixpath.join(root, "lib")):
            p = posixpath.join(base, *parts)
            for cand in (p + ".py", posixpath.join(p, "__init__.py")):
                if cand in self.vfs.files:
                    out.append(cand)
        return out

    def follow_py(self, entries: list[str], ctx: str, root_for: dict[str, str]) -> None:
        # setup.py (depth 0) and the modules it imports directly run at install time; deeper modules are code that
        # runs on import, which setup.py often triggers only to read a version string
        depth_of = {e: 0 for e in entries}
        queue = list(entries)
        seen: set[str] = set()
        while queue:
            p = queue.pop(0)
            if p in seen:
                continue
            seen.add(p)
            d = depth_of.get(p, 0)
            self.set_ctx(p, ctx if (ctx != "install" or d <= 1) else "import")
            def enqueue(f: str, d=d) -> None:
                if f not in depth_of:
                    depth_of[f] = d + 1
                queue.append(f)
            src = _decode(self.vfs.files.get(p, b""))
            root = root_for.get(p) or posixpath.dirname(p)
            pkg_dir = posixpath.dirname(p)
            for m in re.finditer(r"^\s*(?:from\s+(\.+[\w.]*|[\w.]+)\s+import\s+([\w*, ()]+)|import\s+([\w., ]+))", src, re.M):
                mods = []
                if m.group(1):
                    base = m.group(1)
                    if base.startswith("."):
                        level = len(base) - len(base.lstrip("."))
                        d = pkg_dir
                        for _ in range(level - 1):
                            d = posixpath.dirname(d)
                        rest = base.lstrip(".")
                        targets = [rest] if rest else [x.strip(" ()") for x in m.group(2).split(",")]
                        for t in targets:
                            for cand in (posixpath.join(d, *t.split(".")) + ".py", posixpath.join(d, *t.split("."), "__init__.py")):
                                if cand in self.vfs.files:
                                    root_for.setdefault(cand, root)
                                    enqueue(cand)
                        continue
                    mods = [base]
                else:
                    mods = [x.strip().split(" as ")[0] for x in m.group(3).split(",")]
                for mod in mods:
                    for f in self.py_module_files(root, mod):
                        root_for.setdefault(f, root)
                        enqueue(f)

    def pypi(self) -> None:
        files = self.vfs.files
        root_for: dict[str, str] = {}
        install_entries: list[str] = []
        import_entries: list[str] = []
        # sdist roots
        roots = sorted({posixpath.dirname(p) for p in files if posixpath.basename(p) in ("setup.py", "pyproject.toml", "PKG-INFO", "setup.cfg")},
                       key=lambda d: d.count("/"))
        sdist_roots = [r for r in roots if r.startswith("sdist") or not r.startswith("wheel")]
        sdist_roots = [r for r in sdist_roots if not any(r != o and r.startswith(o + "/") for o in sdist_roots)]
        for root in sdist_roots:
            sp = posixpath.join(root, "setup.py")
            if sp in files:
                install_entries.append(sp)
                root_for[sp] = root
            pp = posixpath.join(root, "pyproject.toml")
            if pp in files:
                try:
                    pyproj = tomllib.loads(_decode(files[pp]))
                except (tomllib.TOMLDecodeError, ValueError):
                    pyproj = {}
                bs = pyproj.get("build-system") or {}
                backend_path = bs.get("backend-path")
                backend = bs.get("build-backend") or ""
                if backend_path:
                    self.col.hit("HOOK-BUILD-BACKEND", "install", pp, None, f'build-backend = "{backend}"', 0.7,
                                 detail=f"backend-path={backend_path}")
                    for bp in backend_path:
                        for f in self.py_module_files(posixpath.join(root, bp), backend.split(":")[0]):
                            install_entries.append(f)
                            root_for[f] = root
                self.res.manifest.setdefault("build-system", bs)
            # top-level packages in sdist -> import context
            for p in files:
                if not p.startswith(root + "/"):
                    continue
                rel = p[len(root) + 1:]
                parts = rel.split("/")
                if rel.endswith("__init__.py") and (len(parts) == 2 or (len(parts) == 3 and parts[0] in ("src", "lib"))):
                    import_entries.append(p)
                    root_for[p] = root
        # wheels
        wheel_roots = {p.split("/", 1)[0] for p in files if p.startswith("wheel/")}
        if any(p.startswith("wheel/") for p in files):
            for p, data in files.items():
                if not p.startswith("wheel/"):
                    continue
                rel = p[len("wheel/"):]
                parts = rel.split("/")
                if len(parts) == 1 and rel.endswith(".pth"):
                    self.analyze_pth(p, _decode(data))
                elif rel.endswith("__init__.py") and len(parts) == 2:
                    import_entries.append(p)
                    root_for[p] = "wheel"
                elif len(parts) == 1 and rel.endswith(".py"):
                    import_entries.append(p)
                    root_for[p] = "wheel"
        # top-level modules for the sandbox import phase
        tops = set()
        for p in import_entries:
            rel = p.split("/")
            if p.startswith("wheel/"):
                tops.add(rel[1].removesuffix(".py"))
        self.res.top_level_modules = sorted(tops)[:10]
        _ = wheel_roots
        self.follow_py(install_entries, "install", root_for)
        self.follow_py(import_entries, "import", root_for)

    def analyze_pth(self, path: str, text: str) -> None:
        code_lines = [ln for ln in text.splitlines() if ln.strip().startswith("import ") or ln.strip().startswith("import\t")]
        if not code_lines:
            return
        joined = "\n".join(code_lines)
        # "import sys; exec('<literal code>')" (coverage, some editable installs): judge the literal code itself
        check = joined
        lit = re.fullmatch(r"\s*import sys\s*;\s*exec\((.+)\)\s*", joined, re.S)
        if lit:
            try:
                inner = ast.literal_eval(lit.group(1))
                if isinstance(inner, str):
                    check = inner
            except (ValueError, SyntaxError):
                pass
        imported = set(re.findall(r"\bimport\s+([\w.]+)", check)) | set(re.findall(r"__import__\(\s*['\"]([\w.]+)['\"]", check))
        known = {"os", "sys", "_virtualenv", "_distutils_hack", "site", "importlib"}
        benign = len(check) < 600 and bool(imported) and all(
            m in known or m.startswith(("__editable__", "_pytest", "coverage", "_virtualenv", "distutils")) for m in imported) \
            and not re.search(r"exec|eval|compile|base64|urllib|http|socket|subprocess|system|popen|b64|zlib|marshal", check)
        # well-known shims (setuptools, virtualenv, editable installs, pytest, coverage) are capped low; the modules
        # they import are still analysed in start-up context below and by the file loop
        self.col.hit("HOOK-PTH", "startup", path, None, code_lines[0][:240], 0.5 if benign else 0.85,
                     detail="; ".join(c[:120] for c in code_lines[:3]), cap=Severity.low if benign else None)
        self.set_ctx(path, "startup")
        self.analyze_text(path, "\n".join(code_lines), "py", "startup")

    # ------------------------------------------------------------ run
    def run(self) -> StaticResult:
        if self.eco == "npm":
            self.npm()
        else:
            self.pypi()
        import time as _time
        t0 = _time.monotonic()
        def order(item):
            path = item[0]
            c = self.ctx.get(path) or ("dormant" if DORMANT_RE.search(path) else "runtime")
            return -CTX_RANK.get(c, 0), len(item[1])
        import hashlib
        seen_hashes: dict[bytes, str] = {}
        for p, data in sorted(self.vfs.files.items(), key=order):
            if SKIP_DIRS.search(p):
                continue
            if self.eco == "pypi" and len(data) > 256 and p.endswith(PY_EXT + JS_EXT):
                h = hashlib.blake2b(data, digest_size=16).digest()
                if h in seen_hashes and not p.endswith(".pth"):
                    continue  # identical copy in the sdist and the wheel: analyze once
                seen_hashes[h] = p
            low = p.lower()
            ctx = self.ctx.get(p)
            if low.endswith(JS_EXT) or low.endswith(PY_EXT) or low.endswith(SH_EXT):
                lang = "js" if low.endswith(JS_EXT) else "py" if low.endswith(PY_EXT) else "sh"
                if ctx is None:
                    ctx = "dormant" if (lang == "sh" or DORMANT_RE.search(p)) else "runtime"
                    self.ctx[p] = ctx
                elapsed = _time.monotonic() - t0
                # install/startup code is always analysed in full; import-time code gets twice the budget
                if ctx == "dormant" or (ctx == "runtime" and elapsed > self.budget_s) or \
                        (ctx == "import" and elapsed > 2 * self.budget_s):
                    if ctx != "dormant":
                        self.res.light_scanned += 1
                    light_scan(p, _decode(data[:400_000]), ctx, self.col)
                    continue
                if len(data) > settings.max_analyze_bytes and lang != "js":
                    data = data[: settings.max_analyze_bytes]
                try:
                    self.analyze_text(p, _decode(data), lang, ctx)
                except RecursionError:
                    self.col.hit("OBF-BLOB", ctx, p, None, None, 0.4, detail="file too deeply nested to parse")
            elif _is_executable(data[:2048], p):
                self.col.hit("BIN-EXECUTABLE", ctx or "runtime", p, None, None, 0.6,
                             detail=f"{len(data):,} bytes")
        self.correlate()
        self.res.findings = self.col.findings
        self.res.decoded = self.col.decoded
        self.res.contexts = dict(self.ctx)
        flagged = self.col.flagged_files
        listing = []
        for p, data in sorted(self.vfs.files.items()):
            listing.append({"path": p, "size": len(data), "context": self.ctx.get(p, "dormant" if DORMANT_RE.search(p) else "runtime"), "flagged": p in flagged})
        self.res.files = listing[:3000]
        return self.res


    def correlate(self) -> None:
        """Per-file combinations that are stronger than their parts. A file that collects host or environment
        data, makes a network request and names an exfiltration endpoint (request catcher, OOB tester, tunnel,
        chat webhook, dead drop) is exfiltration wherever it runs; on its own each signal is weak at run time."""
        by_file: dict[str, list[Finding]] = {}
        for f in self.col.findings:
            if f.file:
                by_file.setdefault(f.file.split(" -> ")[0], []).append(f)
        for path, fs in by_file.items():
            rules_here = {f.rule for f in fs}
            if "EXFIL-FLOW" in rules_here:
                continue
            iocs = [f for f in fs if f.rule == "NET-IOC" and "IP lookup" not in str(f.evidence.get("detail", ""))]
            collects = [f for f in fs if f.rule in ("COLLECT-RECON", "COLLECT-ENV-DUMP", "COLLECT-ENV-SECRET", "COLLECT-SECRET-FILE")]
            sends = [f for f in fs if f.rule in ("NET-CALL", "NET-DNS") or (f.rule == "NET-IOC" and f.evidence.get("call"))
                     or (f.rule == "EXEC-SHELL" and
                     P.NET_TOOLS_RE.search(str(f.evidence.get("detail", ""))))]
            if iocs and collects and sends:
                ctx = max((f.context for f in fs), key=lambda c: CTX_RANK.get(c, 0))

                self.col.hit("EXFIL-FLOW", ctx, path, iocs[0].line, iocs[0].snippet, 0.8,
                             labels=sorted({f.rule.split("-", 1)[1].lower() for f in collects}),
                             target=iocs[0].evidence.get("target"),
                             title="Sends host information to an attacker-style endpoint")


def analyze_package(vfs: VFS, ecosystem: str, meta: PackageMeta | None = None) -> StaticResult:
    return StaticEngine(vfs, ecosystem, meta).run()
