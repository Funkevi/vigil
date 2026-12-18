"""JavaScript static analysis built on tree-sitter.

Mirrors the Python analyzer: alias resolution through require()/import,
execution-context tracking (top-level code, IIFEs and callbacks run at
load time; function bodies run only when called, unless called from top level),
call classification, scope-based taint analysis with return summaries,
obfuscator fingerprinting and recursive payload decoding.
"""
from __future__ import annotations

import re

import tree_sitter_javascript as tsjs
from tree_sitter import Language, Node, Parser

from .. import patterns as P
from .collector import Collector
from ...models import Severity
from .python_ast import exfil_labels, token_flow

JS = Language(tsjs.language())
_tls = __import__("threading").local()


def _get_parser() -> Parser:
    p = getattr(_tls, "parser", None)
    if p is None:
        p = _tls.parser = Parser(JS)
    return p

SHELL = {"child_process.exec", "child_process.execSync", "child_process.spawn", "child_process.spawnSync",
         "child_process.execFile", "child_process.execFileSync", "child_process.fork", "shelljs.exec", "execa",
         "execa.sync", "execa.command", "cross-spawn", "cross-spawn.sync", "node:child_process.exec",
         "node:child_process.execSync", "node:child_process.spawn", "node:child_process.spawnSync",
         "node:child_process.execFile", "node:child_process.execFileSync"}
EXEC = {"eval", "Function", "Function.constructor", "Function.prototype.constructor", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script",
        "vm.compileFunction", "node:vm.runInNewContext", "node:vm.runInThisContext", "module._compile",
        "Module._compile", "module.constructor.prototype._compile"}
DECODE = {"atob", "zlib.inflateSync", "zlib.gunzipSync", "zlib.unzipSync", "zlib.brotliDecompressSync",
          "zlib.inflateRawSync", "crypto.createDecipheriv", "crypto.createDecipher", "Buffer.from.base64",
          "decodeURIComponent", "unescape", "lzstring.decompress"}
NET_PREFIX = ("http.request", "http.get", "https.request", "https.get", "http2.connect", "net.connect",
              "net.createConnection", "net.Socket", "tls.connect", "dgram.createSocket", "fetch", "axios",
              "node-fetch", "request", "got", "superagent", "needle", "XMLHttpRequest", "WebSocket", "ws",
              "undici.request", "undici.fetch", "node:http.request", "node:https.request", "node:https.get",
              "node:http.get", "node:net.connect", "phin", "bent", "ky")
DNS = {"dns.lookup", "dns.resolve", "dns.resolve4", "dns.resolve6", "dns.resolveTxt", "dns.resolveCname",
       "dns.promises.lookup", "dns.promises.resolve", "node:dns.lookup", "node:dns.resolve", "dns.resolveAny"}
RECON = {"os.hostname", "os.userInfo", "os.homedir", "os.networkInterfaces", "node:os.hostname",
         "node:os.userInfo", "node:os.homedir", "node:os.networkInterfaces"}
RECON_LABEL_ONLY = {"process.cwd", "os.platform", "os.type", "os.release", "os.arch", "process.platform"}
FILE_READ = {"fs.readFile", "fs.readFileSync", "fs.createReadStream", "fs.readdir", "fs.readdirSync", "fs.existsSync",
             "fs.promises.readFile", "fs.copyFileSync", "fs.copyFile", "fs-extra.readFile", "fs-extra.readFileSync",
             "node:fs.readFileSync", "node:fs.readFile", "path.join", "path.resolve"}
FILE_WRITE = {"fs.writeFile", "fs.writeFileSync", "fs.appendFile", "fs.appendFileSync", "fs.createWriteStream",
              "fs.promises.writeFile", "fs.promises.appendFile", "fs-extra.outputFile", "fs-extra.writeFile",
              "node:fs.writeFileSync", "node:fs.appendFileSync", "fs.copyFileSync", "fs.symlinkSync"}
JS_GLOBALS = {"fetch", "XMLHttpRequest", "WebSocket", "eval", "Function", "atob", "btoa", "Buffer", "process", "String",
              "require", "module", "globalThis", "global", "window", "self", "setTimeout", "setInterval", "navigator",
              "JSON", "Object", "unescape", "decodeURIComponent"}
NET_CALLABLE = {"fetch", "axios", "got", "node-fetch", "request", "superagent", "needle", "phin", "bent", "ky",
                "XMLHttpRequest", "WebSocket", "ws", "undici.fetch", "undici.request", "cross-fetch", "isomorphic-fetch"}
NET_VERBS_JS = {"request", "get", "post", "put", "delete", "patch", "head", "connect", "createConnection", "Socket",
                "fetch", "createSocket", "send", "stream", "options"}
FUNC_TYPES = {"function_declaration", "generator_function_declaration", "function_expression", "function",
              "arrow_function", "generator_function", "method_definition"}
SECRET = {"env", "secret", "recon", "envsecret"}

_ESC = re.compile(r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|[0-7]{1,3}|.)", re.S)
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def js_unescape(s: str) -> str:
    def rep(m: re.Match) -> str:
        e = m.group(1)
        try:
            if e[0] == "x":
                return chr(int(e[1:], 16))
            if e.startswith("u{"):
                return chr(int(e[2:-1], 16))
            if e[0] == "u":
                return chr(int(e[1:], 16))
            if e.isdigit() and e != "0":
                return chr(int(e, 8))
        except ValueError:
            return e
        return _SIMPLE.get(e, e)
    return _ESC.sub(rep, s) if "\\" in s else s


class JSAnalyzer:
    def __init__(self, path: str, src: str, context: str, col: Collector, depth: int = 0) -> None:
        self.path, self.src, self.base_ctx, self.col, self.depth = path, src, context, col, depth
        self._benign_hosts: bool | None = None
        self._bundle: bool | None = None
        self.b = src.encode("utf-8", errors="replace")
        self.lines = src.splitlines()
        self.aliases: dict[str, str] = {}
        self.ctx: dict[int, str] = {}
        self.scope: dict[int, int] = {}
        self.taint: dict[tuple[int, str], set[str]] = {}
        self.summaries: dict[str, set[str]] = {}
        self.local_funcs: set[str] = set()
        self.const_strings: dict[str, str] = {}
        self.relative_requires: set[str] = set()
        self.requires: set[str] = set()
        self.funcs: dict[str, Node] = {}

    # --------------------------------------------------------------- basics
    def text(self, n: Node | None) -> str:
        if n is None:
            return ""
        return self.b[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

    def strval(self, n: Node | None) -> str | None:
        if n is None:
            return None
        if n.type == "string":
            return js_unescape(self.text(n)[1:-1])
        if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.children):
            return js_unescape(self.text(n)[1:-1])
        return None

    def line(self, n: Node) -> int:
        return n.start_point[0] + 1

    def snippet(self, n: Node) -> str:
        ln = n.start_point[0]
        if 0 <= ln < len(self.lines):
            s = self.lines[ln].strip()
            if len(s) > 240:
                c = n.start_point[1]
                s = "…" + self.lines[ln][max(0, c - 80):c + 160].strip() + "…"
            return s
        return ""

    def hit(self, rule: str, n: Node, confidence: float = 0.75, ctx: str | None = None, **ev) -> None:
        self.col.hit(rule, ctx or self.ctx.get(n.id, self.base_ctx), self.path, self.line(n), self.snippet(n),
                     confidence, **ev)

    def walk(self, root: Node):
        stack = [root]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.children))

    def strings_in(self, n: Node) -> list[str]:
        out = []
        for x in self.walk(n):
            if x.type in ("string", "template_string"):
                v = self.strval(x)
                if v is None and x.type == "template_string":
                    v = js_unescape(self.text(x)[1:-1])
                if v:
                    out.append(v)
            elif x.type == "identifier" and self.const_strings:
                v = self.const_strings.get(self.text(x))
                if v:
                    out.append(v)
        return out

    # --------------------------------------------------------------- names
    def require_target(self, n: Node) -> str | None:
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            args = n.child_by_field_name("arguments")
            ft = self.text(fn)
            if ft in ("require", "process.mainModule.require", "module.require", "global.require") or ft.endswith(".require"):
                if args and args.named_child_count:
                    v = self.strval(args.named_children[0])
                    return v
        if n.type == "await_expression" and n.named_child_count:
            c = n.named_children[0]
            if c.type == "call_expression" and self.text(c.child_by_field_name("function")) == "import":
                args = c.child_by_field_name("arguments")
                if args and args.named_child_count:
                    return self.strval(args.named_children[0])
        return None

    def qn(self, n: Node | None) -> str | None:
        if n is None:
            return None
        t = n.type
        if t == "identifier":
            name = self.text(n)
            return self.aliases.get(name, name)
        if t in ("member_expression",):
            obj = n.child_by_field_name("object")
            prop = n.child_by_field_name("property")
            base = self.qn(obj)
            if base is None:
                return None
            base = re.sub(r"^(global|globalThis|window|self)\.", "", base)
            return f"{base}.{self.text(prop)}"
        if t == "subscript_expression":
            obj = n.child_by_field_name("object")
            idx = n.child_by_field_name("index")
            base, key = self.qn(obj), self.strval(idx)
            if base and key:
                return f"{base}.{key}"
            return None
        if t == "call_expression":
            r = self.require_target(n)
            if r:
                return r.removeprefix("node:") if r.startswith("node:") else r
        if t == "parenthesized_expression" and n.named_child_count:
            return self.qn(n.named_children[-1])
        if t in ("global", "this"):
            return None
        return None

    def collect_aliases(self, root: Node) -> None:
        for n in self.walk(root):
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if value is None:
                    continue
                target = self.qn(value)
                req = self.require_target(value)
                if req:
                    self.note_require(req)
                if value.type in ("function_expression", "arrow_function", "function") and name is not None and name.type == "identifier":
                    self.funcs[self.text(name)] = value
                if not target or not self.value_rooted(value):
                    continue
                if name.type == "identifier":
                    self.aliases[self.text(name)] = target
                elif name.type == "object_pattern":
                    for p in name.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            self.aliases[self.text(p)] = f"{target}.{self.text(p)}"
                        elif p.type == "pair_pattern":
                            k, v = p.child_by_field_name("key"), p.child_by_field_name("value")
                            if v is not None and v.type == "identifier":
                                self.aliases[self.text(v)] = f"{target}.{self.text(k)}"
            elif n.type == "import_statement":
                src = n.child_by_field_name("source")
                mod = self.strval(src) or ""
                self.note_require(mod)
                mod = mod.removeprefix("node:")
                for c in self.walk(n):
                    if c.type == "import_clause":
                        for cc in c.named_children:
                            if cc.type == "identifier":
                                self.aliases[self.text(cc)] = mod
                            elif cc.type == "namespace_import":
                                for idn in cc.named_children:
                                    self.aliases[self.text(idn)] = mod
                            elif cc.type == "named_imports":
                                for spec in cc.named_children:
                                    nm = spec.child_by_field_name("name")
                                    al = spec.child_by_field_name("alias")
                                    self.aliases[self.text(al or nm)] = f"{mod}.{self.text(nm)}"
            elif n.type == "call_expression":
                req = self.require_target(n)
                if req:
                    self.note_require(req)
            elif n.type == "function_declaration":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.funcs[self.text(nm)] = n

    def root_ident(self, n: Node | None) -> Node | None:
        while n is not None and n.type in ("member_expression", "subscript_expression", "parenthesized_expression"):
            n = n.child_by_field_name("object") if n.type != "parenthesized_expression" else (n.named_children[-1] if n.named_child_count else None)
        return n

    def value_rooted(self, value: Node) -> bool:
        """True if the expression is a module (require/import) or a member of one, or a real global."""
        if self.require_target(value):
            return True
        r = self.root_ident(value)
        if r is None:
            return False
        if r.type == "call_expression":
            return bool(self.require_target(r))
        return r.type == "identifier" and (self.text(r) in self.aliases or self.text(r) in JS_GLOBALS)

    def rooted(self, fn: Node | None) -> bool:
        return fn is not None and self.value_rooted(fn)

    def note_require(self, mod: str) -> None:
        if mod.startswith("."):
            self.relative_requires.add(mod)
        else:
            self.requires.add(mod)

    # --------------------------------------------------------------- contexts
    def fn_name(self, fn: Node) -> str | None:
        if fn.type in ("function_declaration", "generator_function_declaration"):
            nm = fn.child_by_field_name("name")
            return self.text(nm) if nm is not None else None
        p = fn.parent
        if p is not None and p.type == "variable_declarator":
            nm = p.child_by_field_name("name")
            return self.text(nm) if nm is not None else None
        if p is not None and p.type == "assignment_expression":
            return self.text(p.child_by_field_name("left")).rsplit(".", 1)[-1]
        if p is not None and p.type == "pair":
            return self.text(p.child_by_field_name("key")).strip("'\"")
        return None

    def runs_on_load(self, fn: Node, executed: set[str]) -> bool:
        p = fn.parent
        if fn.type in ("function_expression", "arrow_function", "function", "generator_function"):
            while p is not None and p.type == "parenthesized_expression":
                p = p.parent
            if p is not None and p.type in ("arguments", "call_expression", "new_expression", "await_expression"):
                return True  # callback or IIFE
            if p is not None and p.type == "unary_expression":  # !function(){}()
                return True
        name = self.fn_name(fn)
        return bool(name and name in executed)

    def assign_contexts(self, root: Node) -> None:
        executed: set[str] = set()
        if self.base_ctx == "import":
            for _ in range(5):
                found: set[str] = set()
                stack: list[tuple[Node, bool]] = [(root, True)]
                while stack:
                    n, active = stack.pop()
                    if n.type in FUNC_TYPES and n is not root:
                        active = active and self.runs_on_load(n, executed)
                    if active and n.type == "call_expression":
                        fn = n.child_by_field_name("function")
                        if fn is not None:
                            found.add(self.text(fn).rsplit(".", 1)[-1])
                    for c in n.children:
                        stack.append((c, active))
                found &= set(self.funcs) | {k for k in self.funcs}
                if found <= executed:
                    break
                executed |= found
        stack2: list[tuple[Node, str, int]] = [(root, self.base_ctx, 0)]
        while stack2:
            n, ctx, scope = stack2.pop()
            if n.type in FUNC_TYPES and n is not root:
                scope = n.id
                if self.base_ctx == "import" and not self.runs_on_load(n, executed):
                    ctx = "runtime"
            self.ctx[n.id] = ctx
            self.scope[n.id] = scope
            for c in n.children:
                stack2.append((c, ctx, scope))

    # --------------------------------------------------------------- taint
    def scope_chain(self, n: Node) -> list[int]:
        chain = []
        p = n
        while p is not None:
            if p.type in FUNC_TYPES:
                chain.append(p.id)
            p = p.parent
        chain.append(0)
        return chain

    def lookup(self, name: str, n: Node) -> set[str]:
        out: set[str] = set()
        for s in self.scope_chain(n):
            out |= self.taint.get((s, name), set())
        return out

    def call_labels(self, n: Node) -> set[str]:
        fn = n.child_by_field_name("function")
        q = (self.qn(fn) or "") if self.rooted(fn) else ""
        args = n.child_by_field_name("arguments")
        labels: set[str] = set()
        if q in RECON:
            labels.add("recon")
        elif q in RECON_LABEL_ONLY:
            labels.add("platform")  # OS/arch: needed to pick a binary, not sensitive on its own
        if q in DECODE or q.endswith((".inflateSync", ".gunzipSync", "createDecipheriv")):
            labels.add("decoded")
        if q in ("Buffer.from", "Buffer.alloc") and args is not None and args.named_child_count >= 2:
            enc = self.strval(args.named_children[1])
            if enc in ("base64", "hex", "base64url"):
                labels.add("decoded")
        if q in FILE_READ:
            joined = "/".join(self.strings_in(n))
            if P.SECRET_FILE_RE.search(joined) or P.BROWSER_RE.search(joined) or P.WALLET_RE.search(joined):
                labels.add("secret")
        if self.rooted(fn) and (q in NET_CALLABLE or (q.startswith(NET_PREFIX) and q.rsplit(".", 1)[-1] in NET_VERBS_JS)):
            labels.add("netobj")
        name = self.text(fn).rsplit(".", 1)[-1]
        if name in self.summaries:
            labels |= self.summaries[name]
        if fn is not None and fn.type == "member_expression":
            prop = self.text(fn.child_by_field_name("property"))
            if prop in ("toString", "join", "concat", "replace", "split", "map", "reverse", "slice", "substr", "then",
                        "trim", "toLowerCase", "toUpperCase", "padStart"):
                labels |= self.expr_labels(fn.child_by_field_name("object"))
        return labels

    def env_labels(self, n: Node) -> set[str]:
        """Labels for a `process.env` member expression node."""
        p = n.parent
        if p is not None and p.type in ("member_expression", "subscript_expression") and p.child_by_field_name("object") == n:
            key = self.text(p.child_by_field_name("property") or p.child_by_field_name("index")).strip("'\"`")
            if P.is_secret_env(key):
                return {"envsecret"}
            return set()
        if p is not None and p.type in ("assignment_expression", "augmented_assignment_expression") and p.child_by_field_name("left") == n:
            return set()
        return {"env"}

    def expr_labels(self, n: Node | None) -> set[str]:
        out: set[str] = set()
        if n is None:
            return out
        stack = [n]
        while stack:
            x = stack.pop()
            t = x.type
            if t == "identifier":
                out |= self.lookup(self.text(x), x)
            elif t == "member_expression" and self.text(x) in ("process.env", "global.process.env"):
                out |= self.env_labels(x)
                continue
            elif t == "member_expression":
                txt = self.text(x)
                if txt.startswith("this."):
                    out |= self.taint.get((0, txt), set())
            elif t == "call_expression":
                out |= self.call_labels(x)
                fn = x.child_by_field_name("function")
                if fn is not None and fn.type == "identifier" and self.text(fn) in self.local_funcs:
                    # the package's own helper: part of what goes in may come out, but not the whole environment
                    sub_labels = self.expr_labels(x.child_by_field_name("arguments"))
                    out |= {("envpart" if v == "env" else v) for v in sub_labels}
                    continue
            elif t in FUNC_TYPES:
                continue
            stack.extend(x.children)
        return out

    def compute_taint(self, root: Node) -> None:
        assigns: list[tuple[Node, Node, Node]] = []  # (anchor, target, value)
        returns: list[tuple[str, Node]] = []
        for n in self.walk(root):
            if n.type in ("function_declaration", "generator_function_declaration"):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.local_funcs.add(self.text(nm))
            if n.type == "variable_declarator":
                v = n.child_by_field_name("value")
                if v is not None:
                    assigns.append((n, n.child_by_field_name("name"), v))
                    lit = self.strval(v) if v.type in ("string", "template_string") else None
                    if lit:
                        self.const_strings[self.text(n.child_by_field_name("name"))] = lit
                    if v.type in FUNC_TYPES:
                        self.local_funcs.add(self.text(n.child_by_field_name("name")))
            elif n.type in ("assignment_expression", "augmented_assignment_expression"):
                assigns.append((n, n.child_by_field_name("left"), n.child_by_field_name("right")))
            elif n.type in ("for_in_statement",):
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if l is not None and r is not None:
                    assigns.append((n, l, r))
            elif n.type == "return_statement" and n.named_child_count:
                p = n.parent
                while p is not None and p.type not in FUNC_TYPES:
                    p = p.parent
                if p is not None:
                    nm = self.fn_name(p)
                    if nm:
                        returns.append((nm, n.named_children[0]))
            elif n.type == "arrow_function":
                body = n.child_by_field_name("body")
                nm = self.fn_name(n)
                if nm and body is not None and body.type != "statement_block":
                    returns.append((nm, body))
        for _ in range(4):
            changed = False
            for anchor, target, value in assigns:
                if target is None or value is None:
                    continue
                labels = self.expr_labels(value)
                if not labels:
                    continue
                scope = self.scope_chain(anchor)[0]
                names = []
                if target.type == "identifier":
                    names = [self.text(target)]
                elif target.type in ("object_pattern", "array_pattern"):
                    names = [self.text(x) for x in self.walk(target) if x.type in ("identifier", "shorthand_property_identifier_pattern")]
                elif target.type == "member_expression":
                    txt = self.text(target)
                    if txt.startswith("this."):
                        key = (0, txt)
                        if not labels <= self.taint.get(key, set()):
                            self.taint[key] = self.taint.get(key, set()) | labels
                            changed = True
                    obj = target.child_by_field_name("object")
                    if obj is not None and obj.type == "identifier":
                        names = [self.text(obj)]  # data.x = secret  -> data is tainted
                for nm in names:
                    key = (scope, nm)
                    if not labels <= self.taint.get(key, set()):
                        self.taint[key] = self.taint.get(key, set()) | labels
                        changed = True
            for nm, expr in returns:
                labels = self.expr_labels(expr)
                if labels and not labels <= self.summaries.get(nm, set()):
                    self.summaries[nm] = self.summaries.get(nm, set()) | labels
                    changed = True
            if not changed:
                break

    # --------------------------------------------------------------- visitors
    def run(self) -> None:
        if len(self.b) > 3_000_000:
            self.light_scan()
            return
        tree = _get_parser().parse(self.b)
        root = tree.root_node
        self.collect_aliases(root)
        self.assign_contexts(root)
        self.compute_taint(root)
        obf_ids = 0
        for n in self.walk(root):
            t = n.type
            if t in ("call_expression", "new_expression"):
                self.visit_call(n)
            elif t in ("string", "template_string"):
                self.visit_string(n)
            elif t == "member_expression" and self.text(n) == "process.env":
                labels = self.env_labels(n)
                if "env" in labels and self.is_env_dump(n):
                    self.hit("COLLECT-ENV-DUMP", n, 0.8)
                elif "envsecret" in labels:
                    key = self.text(n.parent.child_by_field_name("property") or n.parent.child_by_field_name("index"))
                    self.hit("COLLECT-ENV-SECRET", n, 0.65, target=key.strip("'\"`"))
            elif t == "identifier" and n.end_byte - n.start_byte >= 6:
                if re.fullmatch(r"_0x[0-9a-f]{3,}", self.text(n)):
                    obf_ids += 1
        if obf_ids >= 15:
            self.col.hit("OBF-JS-OBFUSCATOR", self.base_ctx, self.path, None, None, 0.9,
                         detail=f"{obf_ids} hex-named identifiers (_0x…)")
        self.file_level_checks()

    def is_env_dump(self, n: Node) -> bool:
        p = n.parent
        while p is not None and p.type in ("parenthesized_expression", "spread_element"):
            p = p.parent
        if p is None:
            return False
        if p.type == "arguments":
            call = p.parent
            fq = self.qn(call.child_by_field_name("function")) if call is not None else ""
            return bool(fq) and (fq.startswith(("JSON.stringify", "Buffer.from", "querystring.stringify", "btoa",
                                                "util.inspect")) or fq.startswith(NET_PREFIX))
        if p.type == "object" and n.parent is not None and n.parent.type == "spread_element":
            # {...process.env, FOO: 1}: copying the environment, usually for a child process; flows of the copy
            # into network sinks are still caught by taint tracking
            holder = p.parent
            while holder is not None and holder.type == "parenthesized_expression":
                holder = holder.parent
            if holder is not None and holder.type == "arguments":
                call = holder.parent
                fq = self.qn(call.child_by_field_name("function")) if call is not None else ""
                return bool(fq) and (fq.startswith(("JSON.stringify", "Buffer.from", "querystring.stringify", "btoa"))
                                     or fq.startswith(NET_PREFIX))
            return False
        if p.type == "pair":
            key = self.text(p.child_by_field_name("key")).strip("'\"`").lower()
            return "env" not in key
        if p.type in ("array", "object"):
            return True
        return False

    def visit_call(self, n: Node) -> None:
        fn = n.child_by_field_name("function") if n.type == "call_expression" else n.child_by_field_name("constructor")
        args = n.child_by_field_name("arguments")
        q = (self.qn(fn) or "") if self.rooted(fn) else ""
        ctx = self.ctx.get(n.id, self.base_ctx)
        arglist = args.named_children if args is not None else []

        if q in SHELL or (q.startswith("child_process.") and q.split(".")[-1] in ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync")):
            first = arglist[0] if arglist else None
            cmd = " ".join(self.strings_in(args)) if args is not None else ""
            lead = self.strval(first) if first is not None else None
            if lead is None and first is not None and first.type == "identifier" and self.text(first) in self.const_strings:
                lead = self.const_strings[self.text(first)]
            kind = P.classify_command(cmd if lead is not None or first is None or first.type == "template_string" else None)
            if kind == "unknown" and lead is None and first is not None and first.type != "template_string":
                kind = "computed"
            cap = {"benign": Severity.low, "unknown": Severity.medium, "computed": Severity.medium}.get(kind)
            self.hit("EXEC-SHELL", n, 0.8 if kind == "risky" else 0.6, target=q, detail=cmd[:300] or None, cap=cap)
            shellish = q.endswith(("exec", "execSync")) or q in SHELL and not q.endswith(("spawn", "spawnSync", "execFile", "execFileSync")) \
                or (lead or "").rsplit("/", 1)[-1] in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh") \
                or re.search(r"shell\s*:\s*true", self.text(args) if args is not None else "")
            if cmd and shellish and self.col.recurse and self.depth < 3:
                self.col.recurse(f"{self.path} -> shell@L{self.line(n)}", cmd, "sh", ctx, self.depth + 1)
            labels = set().union(*(self.expr_labels(a) for a in arglist)) if arglist else set()
            ex = exfil_labels(labels, ctx)
            if ex and P.NET_TOOLS_RE.search(cmd):
                self.hit("EXFIL-FLOW", n, 0.85, labels=ex, target="shell command")

        if q in EXEC or (fn is not None and (self.text(fn) in ("eval", "Function", "(0, eval)", "Function.constructor",
                                                                 "Function.prototype.constructor")
                                             or self.text(fn).endswith(".constructor.constructor"))) or \
                (q in ("setTimeout", "setInterval") and arglist and arglist[0].type in ("string", "template_string")):
            first = arglist[0] if arglist else None
            lit = self.strval(first) if first is not None else None
            if lit is not None and not (q or self.text(fn)).startswith("Function") and "constructor" not in self.text(fn):
                if self.col.recurse and len(lit) > 10 and self.depth < 3:
                    self.col.recurse(f"{self.path} -> eval@L{self.line(n)}", lit, "js", ctx, self.depth + 1)
            elif first is not None:
                labels = set().union(*(self.expr_labels(a) for a in arglist))
                direct = any(c.type == "call_expression" and ("decoded" in self.call_labels(c))
                             for a in arglist for c in self.walk(a))
                if "netobj" in labels or self.in_net_callback(n):
                    self.hit("NET-DOWNLOAD-EXEC", n, 0.9 if "netobj" in labels else 0.75, target=q,
                             detail="runs code it downloaded")
                elif "decoded" in labels and (direct or not self.bundle_like()):
                    self.hit("OBF-EXEC-DECODED", n, 0.92 if direct else 0.75, target=q)
                elif "decoded" in labels:
                    # in large single-scope bundles taint is coarse: report the eval, not a proven decode-and-run
                    self.hit("EXEC-DYNAMIC", n, 0.55, target=q, detail="value may come from decoded data (bundled file)")
                elif not (q == "Function" and all(a.type in ("string", "template_string") for a in arglist)):
                    self.hit("EXEC-DYNAMIC", n, 0.55, target=q)
            if args is not None:
                for s in self.strings_in(args):
                    if len(s) >= 40:
                        dec = P.try_decode(s)
                        if dec:
                            self.col.payload(self.path, self.line(n), dec[1], dec[0], ctx, self.depth)

        if q in NET_CALLABLE or (q.startswith(NET_PREFIX) and q.rsplit(".", 1)[-1] in NET_VERBS_JS):
            url = None
            for s in self.strings_in(args) if args is not None else []:
                m = P.URL_RE.search(s)
                if m:
                    url = m.group(0)
                    break
                if P.public_ip(s):
                    url = s
            if url is None and args is not None:
                for s in self.strings_in(args):
                    if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", s, re.I):
                        url = "https://" + s
                        break
            self.network_hit(n, q, url)
            labels = set().union(*(self.expr_labels(a) for a in arglist)) if arglist else set()
            ex = exfil_labels(labels, ctx)
            host = P.url_host(url) if url and "://" in url else None
            skip, cap = token_flow(ex, host) if ex else (True, None)
            if ex and not skip:
                self.hit("EXFIL-FLOW", n, 0.6 if cap else 0.88, labels=ex, target=host or q, cap=cap)

        if q in DNS and arglist:
            labels = self.expr_labels(arglist[0])
            ex = exfil_labels(labels, ctx)
            if ex:
                self.hit("EXFIL-FLOW", n, 0.9, labels=ex, target="DNS query",
                         title="Smuggles data out through DNS lookups")
            elif arglist[0].type not in ("string",):
                self.hit("NET-DNS", n, 0.55, target=q)

        # method sinks: req.write(data) / req.end(data) / socket.write(data) / ws.send(data)
        if fn is not None and fn.type == "member_expression" and n.type == "call_expression":
            prop = self.text(fn.child_by_field_name("property"))
            if prop in ("write", "end", "send", "sendto", "post", "put", "emit"):
                obj_labels = self.expr_labels(fn.child_by_field_name("object"))
                if "netobj" in obj_labels or q.startswith(NET_PREFIX):
                    labels = set().union(*(self.expr_labels(a) for a in arglist)) if arglist else set()
                    ex = exfil_labels(labels, ctx)
                    if ex:
                        self.hit("EXFIL-FLOW", n, 0.85, labels=ex, target=q or "request.write")

        if q in RECON:
            self.hit("COLLECT-RECON", n, 0.6, target=q)

        if q in FILE_READ or q in FILE_WRITE or q.startswith(("fs.", "fs-extra.", "node:fs.")):
            joined = "/".join(self.strings_in(args)) if args is not None else ""
            for rule, m in P.string_indicators(joined):
                if rule in ("COLLECT-SECRET-FILE", "COLLECT-BROWSER", "COLLECT-WALLET") and q not in FILE_WRITE:
                    self.hit(rule, n, 0.85, target=m)
                elif rule == "PERSIST" and (q in FILE_WRITE or q.startswith("fs.") and "write" in q.lower() or "append" in q.lower()):
                    self.hit("PERSIST", n, 0.85, target=m)

        if q == "String.fromCharCode" and len(arglist) >= 8 and all(a.type == "number" for a in arglist):
            try:
                text = "".join(chr(int(self.text(a), 0)) for a in arglist)
                self.hit("OBF-CHARCODES", n, 0.8, size=len(arglist))
                if P.looks_like_code(text) or P.ioc_match(text) or P.URL_RE.search(text):
                    self.col.payload(self.path, self.line(n), "String.fromCharCode", text.encode(), ctx, self.depth)
            except ValueError:
                pass

    def network_hit(self, n: Node, q: str, url: str | None) -> None:
        if url:
            strong = [(i, k) for i, k in P.ioc_match(url) if k not in P.WEAK_IOC]
            if strong:
                self.hit("NET-IOC", n, 0.9, target=strong[0][0], detail=strong[0][1], call=q)
                return
            ip = P.public_ip(url)
            if ip:
                self.hit("NET-RAW-IP", n, 0.8, target=ip)
                return
        host = P.url_host(url) if url and "://" in url else None
        self.hit("NET-CALL", n, 0.7, target=host or q, host=host, detail=url[:200] if url else None,
                 cap=self.net_cap(host))

    def in_net_callback(self, n: Node) -> bool:
        """Is n inside a function passed to a network call (https.get(url, res => ...))?"""
        x, inside_fn = n.parent, False
        while x is not None:
            if x.type in FUNC_TYPES:
                inside_fn = True
            elif inside_fn and x.type == "call_expression":
                fn = x.child_by_field_name("function")
                q = (self.qn(fn) or "") if self.rooted(fn) else ""
                if q in NET_CALLABLE or (q.startswith(NET_PREFIX) and q.rsplit(".", 1)[-1] in NET_VERBS_JS):
                    return True
            x = x.parent
        return False

    def bundle_like(self) -> bool:
        if self._bundle is None:
            lines = self.src.count("\n") + 1
            self._bundle = len(self.src) > 150_000 or len(self.src) / lines > 250
        return self._bundle

    def net_cap(self, host: str | None):
        if host:
            return Severity.low if P.host_trusted(host) else None
        if self._benign_hosts is None:
            self._benign_hosts = P.file_hosts_benign(self.src)
        return Severity.low if self._benign_hosts else Severity.medium

    def visit_string(self, n: Node) -> None:
        s = self.strval(n)
        if s is None and n.type == "template_string":
            s = js_unescape(self.text(n)[1:-1])
        if not s or len(s) < 6:
            return
        ctx = self.ctx.get(n.id, self.base_ctx)
        for ind, kind in P.ioc_match(s):
            if kind not in P.WEAK_IOC:
                self.hit("NET-IOC", n, 0.75, target=ind, detail=kind)
        hidden = P.hidden_url(s)
        if hidden:
            self.hit("OBF-HIDDEN-URL", n, 0.8, target=P.url_host(hidden) or hidden[:80], detail=hidden)
            for ind, kind in P.ioc_match(hidden):
                if kind not in P.WEAK_IOC:
                    self.hit("NET-IOC", n, 0.8, target=ind, detail=f"{kind} (hidden)")
        doc_like = "\n" in s or s[:1].isspace() or "```" in s or len(s) > 400 or bool(re.match(r"^(#|\*|-|\$ |>)", s))
        for rule, m in P.string_indicators(s):
            if rule in ("COLLECT-SECRET-FILE", "PERSIST"):
                continue
            self.hit(rule, n, 0.45 if doc_like else 0.65, target=m,
                     cap=Severity.medium if (doc_like or rule == "NET-DOWNLOAD-EXEC") else None)
        if len(s) >= 120:
            dec = P.try_decode(s)
            if dec:
                self.col.payload(self.path, self.line(n), dec[1], dec[0], ctx, self.depth)
            elif len(s) >= 300 and P.entropy(s) > 5.2 and not s.startswith(("data:", "-----BEGIN", "MII")) and " " not in s[:200]:
                self.hit("OBF-BLOB", n, 0.55, size=len(s), detail=f"entropy {P.entropy(s):.2f}")

    def file_level_checks(self) -> None:
        src = self.src
        hex_esc = len(re.findall(r"\\x[0-9a-fA-F]{2}", src))
        if hex_esc > 300 and hex_esc * 4 / max(len(src), 1) > 0.15:
            self.col.hit("OBF-JS-OBFUSCATOR", self.base_ctx, self.path, None, None, 0.75,
                         detail=f"{hex_esc} \\x escape sequences")
        if re.search(r"\[\]\[\(!\[\]\+\[\]\)", src) or src.count("(![]+[])") > 20:
            self.col.hit("OBF-JS-OBFUSCATOR", self.base_ctx, self.path, None, None, 0.9, detail="JSFuck encoding")
        if self.base_ctx in ("install", "startup"):
            long_lines = sum(1 for ln in self.lines if len(ln) > 2000)
            if long_lines:
                self.col.hit("OBF-MINIFIED-HOOK", self.base_ctx, self.path, None, None, 0.6,
                             detail=f"{long_lines} line(s) over 2,000 characters")

    def light_scan(self) -> None:
        """Cheap scan for very large bundles."""
        for ind, kind in P.ioc_match(self.src):
            if kind not in P.WEAK_IOC:
                self.col.hit("NET-IOC", self.base_ctx, self.path, None, None, 0.6, target=ind, detail=kind)
        ids = len(re.findall(r"\b_0x[0-9a-f]{4,}\b", self.src))
        if ids > 200:
            self.col.hit("OBF-JS-OBFUSCATOR", self.base_ctx, self.path, None, None, 0.8, detail=f"{ids} _0x identifiers")


def analyze(path: str, src: str, context: str, col: Collector, depth: int = 0) -> JSAnalyzer:
    a = JSAnalyzer(path, src, context, col, depth)
    a.run()
    return a
