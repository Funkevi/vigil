"""Python static analysis built on the standard-library AST.

What it does, per file:
  1. resolves import aliases so `import subprocess as sp; sp.Popen` is recognised;
  2. works out which code actually runs automatically (install/startup/import)
     versus code that only runs when called (function bodies, __main__ guards),
     including functions that are called from module level;
  3. classifies calls (shell, dynamic exec, decoders, network, DNS, env, recon,
     file access, native memory);
  4. runs a flow-insensitive taint analysis per scope with function return
     summaries, tracing secrets/env/host data into network sinks and decoded
     data into exec/eval;
  5. decodes hidden payloads (base64/hex/zlib/char-code arrays/string exec)
     and analyses them recursively.
"""
from __future__ import annotations

import ast
import warnings
import re

from ...models import Severity
from .. import patterns as P
from .collector import Collector

SHELL_PREFIXES = (
    "os.system", "os.popen", "os.spawn", "os.exec", "os.startfile", "os.posix_spawn",
    "subprocess.", "commands.getoutput", "commands.getstatusoutput", "pty.spawn", "popen2.",
)
EXEC_FUNCS = {"exec", "eval", "compile", "execfile", "builtins.exec", "builtins.eval", "__builtins__.exec",
              "__builtins__.eval", "runpy.run_path", "runpy.run_module", "code.InteractiveInterpreter"}
DECODE_FUNCS = {
    "base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode", "base64.a85decode",
    "base64.decodebytes", "base64.decodestring", "base64.urlsafe_b64decode", "base64.standard_b64decode",
    "binascii.a2b_base64", "binascii.unhexlify", "binascii.a2b_hex", "bytes.fromhex", "codecs.decode",
    "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "marshal.loads", "pickle.loads",
    "dill.loads", "cloudpickle.loads",
}
NET_PREFIXES = (
    "requests.", "urllib.request.", "urllib2.", "urllib.urlopen", "urllib.urlretrieve", "http.client.", "httplib.",
    "socket.socket", "socket.create_connection", "aiohttp.", "httpx.", "urllib3.", "smtplib.", "ftplib.",
    "telnetlib.", "paramiko.", "websocket.", "websockets.", "pycurl.", "tornado.httpclient", "xmlrpc.client.",
)
NET_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request", "urlopen", "urlretrieve", "Request",
             "Session", "Client", "AsyncClient", "PoolManager", "ProxyManager", "HTTPConnection", "HTTPSConnection",
             "HTTPConnectionPool", "HTTPSConnectionPool", "connection_from_url", "socket", "create_connection",
             "connect", "SMTP", "SMTP_SSL", "FTP", "FTP_TLS", "Telnet", "SSHClient", "ClientSession", "WebSocket",
             "create_connection", "WebSocketApp", "Curl", "AsyncHTTPClient", "HTTPClient", "ServerProxy", "fetch",
             "send", "sendall", "sendto", "sendmail", "stream", "build_opener", "OpenerDirector"}
NET_EXCLUDE = ("requests.exceptions", "requests.utils", "requests.structures", "requests.adapters.HTTPAdapter",
               "urllib.request.pathname2url", "urllib.request.url2pathname", "socket.socket.setsockopt",
               "http.client.responses", "httpx.Timeout", "httpx.Limits")
DNS_FUNCS = {"socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo", "dns.resolver.resolve",
             "dns.resolver.query", "dns.resolver.Resolver"}
PLATFORM_FUNCS = {"platform.uname", "os.uname", "platform.system", "platform.machine", "platform.platform",
                  "platform.release", "platform.version", "platform.architecture", "platform.python_version"}
RECON_FUNCS = {"socket.gethostname", "platform.node", "getpass.getuser", "os.getlogin",
               "uuid.getnode", "socket.getfqdn", "os.path.expanduser", "pathlib.Path.home", "requests.get.ipify"}
FILE_FUNCS = {"open", "io.open", "codecs.open", "pathlib.Path", "os.listdir", "os.walk", "glob.glob", "shutil.copy",
              "shutil.copyfile", "shutil.copy2", "shutil.copytree", "os.path.join", "os.path.expanduser",
              "os.path.exists", "os.scandir", "sqlite3.connect", "shutil.make_archive", "zipfile.ZipFile"}
NATIVE_RE = re.compile(r"(VirtualAlloc|VirtualProtect|CreateThread|RtlMoveMemory|WriteProcessMemory|"
                       r"CreateRemoteThread|NtAllocateVirtualMemory|mprotect|PROT_EXEC)")
EXEC_MEM_RE = re.compile(r"VirtualAlloc|VirtualProtect|NtAllocateVirtualMemory|PROT_EXEC|PAGE_EXECUTE|0x40\b|mprotect")
SECRET_LABELS = {"env", "secret", "recon", "envsecret", "envpart"}
TAINT_SOURCE_RE = re.compile(r"environ|getenv|gethostname|getuser|getlogin|platform\.|uname|getnode|getfqdn|expanduser|"
                             r"b64decode|decompress|unhexlify|fromhex|marshal|pickle|open\(|read_text|read_bytes|Path\(")
TAINT_SINK_RE = re.compile(r"request|urlopen|urllib|socket|http|smtp|ftp|telnet|paramiko|websocket|curl|dns|exec\(|"
                           r"eval\(|compile\(|system\(|Popen|subprocess|send")


def exfil_labels(labels: set[str], ctx: str) -> list[str]:
    """Which labels make a flow into a network sink count as exfiltration.

    Sending a specific API token from the environment to an API is normal at
    run time; dumping the whole environment, credential files or host
    fingerprints is not. At install/import time any sensitive flow counts."""
    hit = labels & SECRET_LABELS
    if ctx == "runtime":
        hit = hit & {"env", "secret"}
    return sorted(hit)
def token_flow(ex: list[str], host: str | None) -> tuple[bool, "Severity | None"]:
    """A flow carrying only specific named tokens (GITHUB_TOKEN, ...) is normal API use when it goes to a
    trusted host, and uncertain when the destination is computed. Returns (skip, severity cap)."""
    if set(ex) - {"envsecret"}:
        return False, None
    if host and P.host_trusted(host):
        return True, None
    return (False, None) if host else (False, Severity.medium)


HOOK_CMDS = {"install", "develop", "egg_info", "sdist", "bdist_egg", "easy_install"}


def _const_str(n: ast.AST) -> str | None:
    if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
        v = n.value
        return v if isinstance(v, str) else v.decode("latin-1")
    return None


def _is_main_guard(test: ast.AST) -> bool:
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
            and any(_const_str(c) == "__main__" for c in test.comparators))


class PythonAnalyzer:
    def __init__(self, path: str, src: str, context: str, col: Collector, depth: int = 0) -> None:
        self.path, self.src, self.base_ctx, self.col, self.depth = path, src, context, col, depth
        self._benign_hosts: bool | None = None
        self.lines = src.splitlines()
        self.aliases: dict[str, str] = {}
        self.ctx: dict[int, str] = {}
        self.scope_of: dict[int, int] = {}
        self.local_funcs: dict[str, ast.AST] = {}
        self.const_strings: dict[str, str] = {}
        self.summaries: dict[str, set[str]] = {}
        self.taint: dict[tuple[int, str], set[str]] = {}
        self.imports: set[str] = set()
        self.relative_imports: set[str] = set()

    # ------------------------------------------------------------------ helpers
    def snippet(self, node: ast.AST) -> str | None:
        ln = getattr(node, "lineno", None)
        if ln and 0 < ln <= len(self.lines):
            return self.lines[ln - 1].strip()[:240]
        return None

    def hit(self, rule: str, node: ast.AST | None, confidence: float = 0.75, ctx: str | None = None, **ev) -> None:
        c = ctx or (self.ctx.get(id(node), self.base_ctx) if node is not None else self.base_ctx)
        self.col.hit(rule, c, self.path, getattr(node, "lineno", None), self.snippet(node) if node is not None else None,
                     confidence, **ev)

    def qn(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.qn(node.value)
            return f"{base}.{node.attr}" if base else None
        if isinstance(node, ast.Call):
            f = self.qn(node.func)
            if f in ("__import__", "importlib.import_module") and node.args:
                return _const_str(node.args[0])
            if f == "getattr" and len(node.args) >= 2:
                base, attr = self.qn(node.args[0]), _const_str(node.args[1])
                if base and attr:
                    return f"{base}.{attr}"
        return None

    # ------------------------------------------------------------------ passes
    def run(self) -> None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(self.src.lstrip("\ufeff"))  # Python itself accepts a UTF-8 byte-order mark
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.fallback()
            return
        self.nodes = list(ast.walk(tree))  # walk once, reuse everywhere
        counts: dict[str, int] = {}
        self.const_strings = {}
        for n in self.nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        counts[t.id] = counts.get(t.id, 0) + 1
                        v = _const_str(n.value)
                        if v and isinstance(v, str):
                            self.const_strings[t.id] = v
        self.const_strings = {k: v for k, v in self.const_strings.items() if counts.get(k) == 1}  # assigned once
        self.own_funcs = {n.name for n in self.nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.file_vars = set()
        for n in self.nodes:
            if isinstance(n, ast.withitem) and isinstance(n.context_expr, ast.Call) and isinstance(n.optional_vars, ast.Name) \
                    and self.qn(n.context_expr.func) in ("open", "io.open", "codecs.open"):
                self.file_vars.add(n.optional_vars.id)
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and self.qn(n.value.func) in ("open", "io.open", "codecs.open"):
                self.file_vars |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        self.shadowed = {n.name if not isinstance(n, ast.arg) else n.arg for n in self.nodes
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.arg))} & {"eval", "exec", "compile"}
        self.collect_imports(tree)
        self.assign_contexts(tree)
        if TAINT_SOURCE_RE.search(self.src) and TAINT_SINK_RE.search(self.src):
            self.compute_taint(tree)
        for node in self.nodes:
            if isinstance(node, ast.Call):
                self.visit_call(node)
            elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                self.visit_string(node)
            elif isinstance(node, ast.ClassDef):
                self.visit_class(node)
            elif isinstance(node, (ast.List, ast.Tuple)):
                self.visit_int_array(node)
        self.file_level_checks()

    def collect_imports(self, tree: ast.AST) -> None:
        for n in self.nodes:
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.imports.add(a.name)
                    if a.asname:
                        self.aliases[a.asname] = a.name
                    else:
                        top = a.name.split(".")[0]
                        self.aliases.setdefault(top, top)
            elif isinstance(n, ast.ImportFrom):
                mod = n.module or ""
                if n.level:
                    self.relative_imports.add(("." * n.level) + mod)
                    for a in n.names:
                        self.relative_imports.add(("." * n.level) + (f"{mod}." if mod else "") + a.name)
                else:
                    self.imports.add(mod)
                for a in n.names:
                    if a.name != "*":
                        self.aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod and not n.level else a.name
            elif isinstance(n, (ast.Assign,)) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                # x = __import__('os') / importlib.import_module('subprocess')
                q = self.qn(n.value) if isinstance(n.value, ast.Call) else None
                if q and isinstance(n.value, ast.Call) and self.qn(n.value.func) in ("__import__", "importlib.import_module"):
                    self.aliases[n.targets[0].id] = q

    def assign_contexts(self, tree: ast.Module) -> None:
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.local_funcs[n.name] = n
            elif isinstance(n, ast.ClassDef):
                for m in n.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.local_funcs.setdefault(m.name, m)
        executed: set[str] = set()
        if self.base_ctx == "import":
            def calls_in(nodes, skip_defs=True):
                out = set()
                stack = list(nodes)
                while stack:
                    x = stack.pop()
                    if skip_defs and isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and x not in nodes:
                        continue
                    if isinstance(x, ast.If) and _is_main_guard(x.test):
                        continue
                    if isinstance(x, ast.Call):
                        if isinstance(x.func, ast.Name):
                            out.add(x.func.id)
                        elif isinstance(x.func, ast.Attribute):
                            out.add(x.func.attr)
                        for kw in x.keywords:
                            if kw.arg == "target" and isinstance(kw.value, ast.Name):
                                out.add(kw.value.id)
                        for a in x.args:
                            if isinstance(a, ast.Name) and a.id in self.local_funcs:
                                out.add(a.id)
                    stack.extend(ast.iter_child_nodes(x))
                return out
            top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            frontier = calls_in(top) & set(self.local_funcs)
            while frontier - executed:
                new = frontier - executed
                executed |= new
                frontier = set()
                for name in new:
                    frontier |= calls_in(self.local_funcs[name].body) & set(self.local_funcs)

        def walk(node: ast.AST, ctx: str, scope: int) -> None:
            for child in ast.iter_child_nodes(node):
                c, s = ctx, scope
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    s = id(child)
                    if self.base_ctx == "import" and child.name not in executed:
                        c = "runtime"
                elif isinstance(child, ast.If) and _is_main_guard(child.test) and self.base_ctx == "import":
                    c = "runtime"
                self.ctx[id(child)] = c
                self.scope_of[id(child)] = s
                walk(child, c, s)
        walk(tree, self.base_ctx, 0)

    # ------------------------------------------------------------------ taint
    def call_source_labels(self, call: ast.Call) -> set[str]:
        q = self.qn(call.func) or ""
        labels: set[str] = set()
        if q in ("os.getenv", "os.environ.get", "os.environb.get") and call.args:
            key = _const_str(call.args[0])
            if key is None or P.is_secret_env(key):
                labels.add("envsecret")
        elif q in ("os.environ.copy", "os.environ.items", "os.environ.keys", "os.environ.values", "dict") and (
                q != "dict" or any(self.qn(a) == "os.environ" for a in call.args)):
            labels.add("env")
        elif q in RECON_FUNCS:
            labels.add("recon")
        elif q.startswith(NET_PREFIXES) and not q.startswith(NET_EXCLUDE) and q.rsplit(".", 1)[-1] in NET_VERBS:
            labels.add("netdata")  # response of a network request
        elif q in DECODE_FUNCS or q.endswith((".b64decode", ".decompress", ".unhexlify", ".fromhex")):
            labels.add("decoded")
        elif q in FILE_FUNCS or q.endswith((".read_text", ".read_bytes")):
            if any(P.SECRET_FILE_RE.search(s) or P.BROWSER_RE.search(s) or P.WALLET_RE.search(s)
                   for s in self.strings_in(call)):
                labels.add("secret")
        if q in self.summaries:
            labels |= self.summaries[q]
        if isinstance(call.func, ast.Name) and call.func.id in self.summaries:
            labels |= self.summaries[call.func.id]
        return labels

    def expr_labels(self, expr: ast.AST, scope: int) -> set[str]:
        out: set[str] = set()
        stack = [expr]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Name):
                out |= self.taint.get((scope, n.id), set()) | self.taint.get((0, n.id), set())
            elif isinstance(n, ast.Attribute) and self.qn(n) == "os.environ":
                out.add("env")
                continue
            elif isinstance(n, ast.Subscript) and self.qn(n.value) == "os.environ":
                key = _const_str(n.slice)
                if key is None or P.is_secret_env(key):
                    out.add("envsecret")
                continue
            elif isinstance(n, ast.Call):
                out |= self.call_source_labels(n)
                fq = self.qn(n.func) or ""
                if fq in self.own_funcs:
                    # the package's own helper: assume part of what goes in comes out, but not the whole environment
                    sub_labels: set[str] = set()
                    for a in list(n.args) + [k.value for k in n.keywords]:
                        sub_labels |= self.expr_labels(a, scope)
                    out |= {("envpart" if x == "env" else x) for x in sub_labels}
                    continue
                if isinstance(n.func, ast.Attribute) and not fq.startswith(("os.environ", "os.getenv")):
                    stack.append(n.func.value)  # x.read(), x.decode()
                stack.extend(n.args)
                stack.extend(k.value for k in n.keywords if k.arg != "env")
                continue
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            stack.extend(ast.iter_child_nodes(n))
        return out

    def compute_taint(self, tree: ast.AST) -> None:
        assigns: list[tuple[int, list[ast.AST], ast.AST]] = []
        returns: list[tuple[str, int, ast.AST]] = []
        func_name = {id(n): n.name for n in self.nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for n in self.nodes:
            s = self.scope_of.get(id(n), 0)
            if isinstance(n, ast.Assign):
                assigns.append((s, n.targets, n.value))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                assigns.append((s, [n.target], n.value))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                assigns.append((s, [n.target], n.iter))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    if item.optional_vars is not None:
                        assigns.append((s, [item.optional_vars], item.context_expr))
            elif isinstance(n, ast.NamedExpr):
                assigns.append((s, [n.target], n.value))
            elif isinstance(n, ast.Return) and n.value is not None and s in func_name:
                returns.append((func_name[s], s, n.value))
        for _ in range(4):
            changed = False
            for s, targets, value in assigns:
                labels = self.expr_labels(value, s)
                if not labels:
                    continue
                for t in targets:
                    for nm in ast.walk(t):
                        if isinstance(nm, ast.Name):
                            key = (s, nm.id)
                            if not labels <= self.taint.get(key, set()):
                                self.taint[key] = self.taint.get(key, set()) | labels
                                changed = True
                        elif isinstance(nm, ast.Attribute) and isinstance(nm.value, ast.Name) and nm.value.id == "self":
                            key = (0, f"self.{nm.attr}")
                            if not labels <= self.taint.get(key, set()):
                                self.taint[key] = self.taint.get(key, set()) | labels
                                changed = True
            for fname, fid, value in returns:
                labels = self.expr_labels(value, fid)
                if labels and not labels <= self.summaries.get(fname, set()):
                    self.summaries[fname] = self.summaries.get(fname, set()) | labels
                    changed = True
            if not changed:
                break

    # ------------------------------------------------------------------ visitors
    def strings_in(self, node: ast.AST) -> list[str]:
        out = []
        for n in ast.walk(node):
            s = _const_str(n)
            if s:
                out.append(s)
            elif isinstance(n, ast.Name) and n.id in self.const_strings:
                out.append(self.const_strings[n.id])
        return out

    def url_in(self, call: ast.Call) -> str | None:
        for s in self.strings_in(call):
            m = P.URL_RE.search(s)
            if m:
                return m.group(0)
        for s in self.strings_in(call):
            if P.public_ip(s):
                return s
        return None

    def visit_call(self, call: ast.Call) -> None:
        q = self.qn(call.func) or ""
        scope = self.scope_of.get(id(call), 0)
        ctx = self.ctx.get(id(call), self.base_ctx)

        # setup(cmdclass=...)
        if q.endswith("setup") and any(k.arg == "cmdclass" for k in call.keywords):
            cmds = []
            for k in call.keywords:
                if k.arg == "cmdclass" and isinstance(k.value, ast.Dict):
                    cmds = [_const_str(x) or "?" for x in k.value.keys if x is not None]
            risky = [c for c in cmds if c in HOOK_CMDS]
            self.hit("HOOK-SETUP-CMDCLASS", call, 0.7 if risky else 0.4,
                     severity=None if risky else Severity.low, commands=cmds or None)

        if q.startswith(SHELL_PREFIXES) and not q.startswith(("subprocess.CalledProcessError", "subprocess.PIPE",
                                                               "subprocess.DEVNULL", "subprocess.STDOUT",
                                                               "subprocess.TimeoutExpired", "subprocess.list2cmdline")):
            cmd = " ".join(self.strings_in(call))[:2000]
            first = call.args[0] if call.args else None
            literal = first is not None and (isinstance(first, (ast.List, ast.Tuple, ast.JoinedStr)) or _const_str(first) is not None)
            kind = P.classify_command(cmd) if literal or first is None else "computed"
            cap = {"benign": Severity.low, "unknown": Severity.medium, "computed": Severity.medium}.get(kind)
            self.hit("EXEC-SHELL", call, 0.8 if kind == "risky" else 0.6, target=q, detail=cmd[:300] or None, cap=cap)
            if cmd and self.col.recurse and self.depth < 3:
                self.col.recurse(f"{self.path} -> shell@L{call.lineno}", cmd, "sh", ctx, self.depth + 1)
            labels = set()
            for a in list(call.args) + [k.value for k in call.keywords if k.arg != "env"]:
                labels |= self.expr_labels(a, scope)
            ex = exfil_labels(labels, ctx)
            if ex and P.NET_TOOLS_RE.search(cmd):
                self.hit("EXFIL-FLOW", call, 0.85, labels=ex, target="shell command")

        if q in EXEC_FUNCS and call.args:
            arg = call.args[0]
            lit = _const_str(arg)
            if lit is not None:
                if self.col.recurse and len(lit) > 10 and self.depth < 3:
                    self.col.recurse(f"{self.path} -> exec@L{call.lineno}", lit, "py", ctx, self.depth + 1)
            else:
                labels = self.expr_labels(arg, scope)
                bad_kw = any(k.arg not in (None, "globals", "locals", "closure") for k in call.keywords)
                if "decoded" in labels:
                    self.hit("OBF-EXEC-DECODED", call, 0.92, target=q)
                elif q != "compile" and not bad_kw and q not in self.shadowed:
                    reads_file = any(isinstance(x, ast.Call) and self.qn(x.func) in ("open", "io.open", "codecs.open",
                                                                                      "pathlib.Path.read_text")
                                     or (isinstance(x, ast.Attribute) and x.attr in ("read_text", "read_bytes"))
                                     or (isinstance(x, ast.Attribute) and x.attr in ("read", "readlines")
                                         and isinstance(x.value, ast.Name) and x.value.id in self.file_vars)
                                     for x in ast.walk(arg))
                    if "netdata" in labels:
                        self.hit("NET-DOWNLOAD-EXEC", call, 0.9, target=q, detail="executes code fetched from the network")
                        reads_file = False
                    elif not labels and not reads_file:
                        reads_file = None  # computed locally: suspicious, but not proof
                    # exec(open("pkg/version.py").read()) is the classic way to read a version number
                    self.hit("EXEC-DYNAMIC", call, 0.45 if reads_file else 0.6, target=q,
                             cap=Severity.low if reads_file else (Severity.medium if reads_file is None else None))
            self.try_literal_payloads(call, ctx)

        if q.startswith(NET_PREFIXES) and not q.startswith(NET_EXCLUDE) and q.rsplit(".", 1)[-1] in NET_VERBS:
            url = self.url_in(call)
            self.network_hit(call, q, url)
            labels = set()
            for a in list(call.args) + [k.value for k in call.keywords]:
                labels |= self.expr_labels(a, scope)
            if isinstance(call.func, ast.Attribute):
                labels |= self.expr_labels(call.func.value, scope)  # sock.send(...) where sock tainted? keep
            ex = exfil_labels(labels, ctx)
            host = P.url_host(url) if url and "://" in url else None
            if ex and url is None and call.args and not _built_string(call.args[0]) and not any(
                    self.expr_labels(a, scope) for a in list(call.args[1:]) + [k.value for k in call.keywords]):
                # urlopen(path_from_config): the tainted value is *where* to read from, not data sent to a fixed host
                ex = []
            skip, cap = token_flow(ex, host) if ex else (True, None)
            if ex and not skip:
                self.hit("EXFIL-FLOW", call, 0.6 if cap else 0.88, labels=ex, target=host or url or q, cap=cap)
        elif isinstance(call.func, ast.Attribute) and call.func.attr in ("send", "sendall", "sendto", "write", "post", "put"):
            # method sinks on objects we can't resolve (sock.send(data))
            base_q = self.qn(call.func.value) or ""
            if base_q.startswith(NET_PREFIXES) or "sock" in base_q.lower() or "conn" in base_q.lower():
                labels = set()
                for a in call.args:
                    labels |= self.expr_labels(a, scope)
                ex = exfil_labels(labels, ctx)
                if ex:
                    self.hit("EXFIL-FLOW", call, 0.75, labels=ex, target=base_q or "socket")

        if q in DNS_FUNCS and call.args and _const_str(call.args[0]) is None:
            labels = self.expr_labels(call.args[0], scope)
            ex = exfil_labels(labels, ctx)
            if ex:
                self.hit("EXFIL-FLOW", call, 0.9, labels=ex, target="DNS query",
                         title="Smuggles data out through DNS lookups")
            elif _built_string(call.args[0]):
                # only a hostname *assembled* here (f-string, +, %, .format, .join) looks like DNS tunnelling;
                # resolving a host passed in by the caller is what every network library does
                self.hit("NET-DNS", call, 0.55, target=q)

        # environment
        if q in ("os.getenv", "os.environ.get") and call.args:
            key = _const_str(call.args[0])
            if key and P.is_secret_env(key):
                self.hit("COLLECT-ENV-SECRET", call, 0.7, target=key)
        if q in ("json.dumps", "str", "repr", "pickle.dumps", "base64.b64encode", "print", "urllib.parse.urlencode") and any(
                self.qn(a) in ("os.environ", "os.environ.items", "os.environ.copy") or
                (isinstance(a, ast.Call) and self.qn(a.func) in ("os.environ.items", "os.environ.copy")) for a in call.args):
            self.hit("COLLECT-ENV-DUMP", call, 0.8, target=q)

        if q in RECON_FUNCS - {"os.path.expanduser", "pathlib.Path.home"}:
            self.hit("COLLECT-RECON", call, 0.6, target=q)

        if NATIVE_RE.search(q) or (q.startswith("ctypes") and any(NATIVE_RE.search(s) for s in self.strings_in(call))):
            # copying memory or starting a thread is ordinary Windows interop; a loader also makes memory executable
            exe_mem = bool(EXEC_MEM_RE.search(self.src))
            self.hit("NATIVE-SHELLCODE", call, 0.85 if exe_mem else 0.4, target=q, cap=None if exe_mem else Severity.low)
        if q == "mmap.mmap" and any("PROT_EXEC" in (self.qn(k.value) or "") for k in call.keywords):
            self.hit("NATIVE-SHELLCODE", call, 0.85, target=q)

        # file access with sensitive targets
        if q in FILE_FUNCS or q.endswith((".read_text", ".read_bytes", ".write_text", ".write_bytes", "open")):
            text = " ".join(self.strings_in(call))
            for rule, m in P.string_indicators(text):
                if rule in ("COLLECT-SECRET-FILE", "COLLECT-BROWSER", "COLLECT-WALLET"):
                    self.hit(rule, call, 0.85, target=m)
                elif rule == "PERSIST":
                    mode = " ".join(_const_str(a) or "" for a in call.args[1:2])
                    if "w" in mode or "a" in mode or q.endswith(("write_text", "write_bytes")) or q.startswith("shutil"):
                        self.hit("PERSIST", call, 0.85, target=m)

        # os.dup2(sock.fileno(), 0) style reverse shell
        # Only a *socket* duplicated onto stdin/stdout/stderr counts: test runners and CLIs dup2 temp files all the time.
        if q == "os.dup2" and len(call.args) >= 2 and isinstance(call.args[0], ast.Call) and \
                isinstance(call.args[0].func, ast.Attribute) and call.args[0].func.attr == "fileno":
            recv = ast.unparse(call.args[0].func.value)
            onto_std = isinstance(call.args[1], ast.Constant) and call.args[1].value in (0, 1, 2)
            is_sock = bool(re.search(r"sock|conn", recv, re.I)) or bool(
                re.search(rf"\b{re.escape(recv)}\s*=\s*socket\.(socket|create_connection)\b", self.src))
            if onto_std and is_sock and ".connect" in self.src:
                self.hit("IMPACT-REVSHELL", call, 0.85, target="os.dup2(socket)")
        if q in ("winreg.SetValueEx", "_winreg.SetValueEx", "winreg.CreateKey", "winreg.CreateKeyEx"):
            self.hit("PERSIST", call, 0.7, target=q)

    def network_hit(self, node: ast.AST, q: str, url: str | None) -> None:
        if url:
            iocs = P.ioc_match(url)
            strong = [(i, k) for i, k in iocs if k not in P.WEAK_IOC]
            if strong:
                self.hit("NET-IOC", node, 0.9, target=strong[0][0], detail=strong[0][1], call=q)
                return
            ip = P.public_ip(url)
            if ip:
                self.hit("NET-RAW-IP", node, 0.8, target=ip)
                return
        host = P.url_host(url) if url and "://" in url else None
        if host:
            cap = Severity.low if P.host_trusted(host) else None
        else:
            if self._benign_hosts is None:
                self._benign_hosts = P.file_hosts_benign(self.src)
            cap = Severity.low if self._benign_hosts else Severity.medium
        self.hit("NET-CALL", node, 0.7, target=host or q, host=host, detail=url[:200] if url else None, cap=cap)

    def try_literal_payloads(self, call: ast.Call, ctx: str) -> None:
        for s in self.strings_in(call):
            if len(s) >= 40:
                dec = P.try_decode(s)
                if dec:
                    self.col.payload(self.path, call.lineno, dec[1], dec[0], ctx, self.depth)

    def visit_string(self, node: ast.Constant) -> None:
        s = _const_str(node) or ""
        if len(s) < 6:
            return
        ctx = self.ctx.get(id(node), self.base_ctx)
        for ind, kind in P.ioc_match(s):
            if kind in P.WEAK_IOC:
                continue
            self.hit("NET-IOC", node, 0.75, target=ind, detail=kind)
        hidden = P.hidden_url(s)
        if hidden:
            self.hit("OBF-HIDDEN-URL", node, 0.8, target=P.url_host(hidden) or hidden[:80], detail=hidden)
        doc_like = "\n" in s or s[:1].isspace() or "```" in s or len(s) > 400 or bool(re.match(r"^(#|\*|-|\$ |>|\.\.)", s))
        for rule, m in P.string_indicators(s):
            if rule in ("COLLECT-SECRET-FILE", "PERSIST"):
                continue  # only meaningful with a file/shell API; handled in visit_call
            self.hit(rule, node, 0.45 if doc_like else 0.65, target=m,
                     cap=Severity.medium if (doc_like or rule == "NET-DOWNLOAD-EXEC") else None)
        if "pyarmor" in s.lower() or "__pyarmor__" in s:
            self.hit("OBF-PYARMOR", node, 0.9)
        if len(s) >= 120:
            dec = P.try_decode(s)
            if dec:
                self.col.payload(self.path, node.lineno, dec[1], dec[0], ctx, self.depth)
            elif len(s) >= 300 and P.entropy(s) > 5.2 and not s.startswith(("data:", "-----BEGIN", "MII")) and " " not in s[:200]:
                self.hit("OBF-BLOB", node, 0.6, size=len(s), detail=f"entropy {P.entropy(s):.2f}")

    def visit_class(self, node: ast.ClassDef) -> None:
        for b in node.bases:
            q = self.qn(b) or ""
            leaf = q.rsplit(".", 1)[-1]
            if leaf in HOOK_CMDS and ("setuptools" in q or "distutils" in q or leaf in self.aliases):
                self.hit("HOOK-SETUP-CMDCLASS", node, 0.75, ctx="install" if self.base_ctx == "install" else None,
                         target=f"{node.name}({leaf})")

    def visit_int_array(self, node: ast.List | ast.Tuple) -> None:
        elts = node.elts
        if len(elts) < 12 or not all(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in elts):
            return
        vals = [e.value for e in elts]  # type: ignore[attr-defined]
        if not all(0 <= v < 256 for v in vals):
            if not all(0 <= v < 0x110000 for v in vals):
                return
        try:
            data = bytes(vals) if all(v < 256 for v in vals) else "".join(map(chr, vals)).encode()
        except ValueError:
            return
        if P.printable_ratio(data) > 0.9 and P.looks_like_code(data.decode("latin-1")) or P.ioc_match(data.decode("latin-1")):
            ctx = self.ctx.get(id(node), self.base_ctx)
            self.hit("OBF-CHARCODES", node, 0.8, size=len(vals))
            self.col.payload(self.path, node.lineno, "char codes", data, ctx, self.depth)

    def file_level_checks(self) -> None:
        src = self.src
        chr_chain = len(re.findall(r"chr\(\s*\d+\s*\)", src))
        if chr_chain >= 15:
            self.col.hit("OBF-CHARCODES", self.base_ctx, self.path, None, None, 0.75, size=chr_chain)
            codes = re.findall(r"chr\(\s*(\d+)\s*\)", src)
            try:
                text = "".join(chr(int(c)) for c in codes)
                if P.looks_like_code(text) or P.ioc_match(text):
                    self.col.payload(self.path, None, "chr() chain", text.encode(), self.base_ctx, self.depth)
            except ValueError:
                pass
        if self.base_ctx in ("install", "startup", "import"):
            long_lines = [ln for ln in self.lines if len(ln) > 2000]
            if long_lines and self.base_ctx in ("install", "startup"):
                self.col.hit("OBF-MINIFIED-HOOK", self.base_ctx, self.path, None, None, 0.6,
                             detail=f"{len(long_lines)} line(s) over 2,000 characters")
        if re.search(r"lambda\s+_{1,3}\s*:\s*__import__\(['\"](zlib|base64|marshal)", src) or \
                re.search(r"exec\(\s*\(?\s*_\s*\)\s*\(", src):
            self.col.hit("OBF-EXEC-DECODED", self.base_ctx, self.path, None, None, 0.9,
                         detail="lambda-based decoder (pyobfuscate/BlankOBF style)")

    def fallback(self) -> None:
        """Regex-only scan for files that do not parse (Python 2, deliberately broken)."""
        text = self.src
        ctx = self.base_ctx
        # decode and execute close together (same statement or the next few lines), not merely in the same file
        if re.search(r"\b(?:exec|eval)\s*\((?:[^\n]*\n){0,3}?[^\n]*(?:b64decode|decompress|unhexlify|marshal\.loads)"
                     r"|(?:b64decode|decompress|unhexlify|marshal\.loads)[^\n]*(?:\n[^\n]*){0,3}?\b(?:exec|eval)\s*\(", text):
            self.col.hit("OBF-EXEC-DECODED", ctx, self.path, None, None, 0.7, detail="unparseable file")
        if re.search(r"\bos\.system\(|\bsubprocess\.|\bos\.popen\(", text):
            self.col.hit("EXEC-SHELL", ctx, self.path, None, None, 0.6, detail="unparseable file")
        if re.search(r"\b(urllib2?\.urlopen|requests\.(get|post)|socket\.socket|httplib)\b", text):
            self.col.hit("NET-CALL", ctx, self.path, None, None, 0.55, detail="unparseable file")
        for ind, kind in P.ioc_match(text):
            if kind not in P.WEAK_IOC:
                self.col.hit("NET-IOC", ctx, self.path, None, None, 0.7, target=ind, detail=kind)
        for rule, m in P.string_indicators(text):
            if rule not in ("PERSIST", "COLLECT-SECRET-FILE"):
                self.col.hit(rule, ctx, self.path, None, None, 0.55, target=m)


def _built_string(node: ast.AST) -> bool:
    """Is this expression a string assembled from parts (f-string, concatenation, %-format, .format, .join)?"""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join")


def analyze(path: str, src: str, context: str, col: Collector, depth: int = 0) -> PythonAnalyzer:
    a = PythonAnalyzer(path, src, context, col, depth)
    a.run()
    return a
