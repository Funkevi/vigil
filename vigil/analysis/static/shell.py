"""Analysis of shell commands: npm lifecycle scripts, .sh/.ps1/.bat files and
command strings found inside code."""
from __future__ import annotations

import base64
import re

from .. import patterns as P
from .collector import Collector

INLINE_RE = re.compile(r"""\b(node|nodejs|python3?|py)\s+(?:-\w+\s+)*(-e|-c|--eval|-p)\s+(?P<q>['"])(?P<code>.+?)(?P=q)""", re.S)
PS_ENC_RE = re.compile(r"powershell(?:\.exe)?\b[^\n]*?\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{20,})", re.I)
B64_PIPE_RE = re.compile(r"base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(ba|z)?sh|echo\s+['\"]?([A-Za-z0-9+/=]{24,})['\"]?\s*\|\s*base64\s+(-d|--decode)", re.I)
RECON_SUBST_RE = re.compile(r"\$\((whoami|hostname|id|uname[^)]*|pwd|cat\s+[^)]*)\)|`(whoami|hostname|id|pwd)`|%USERNAME%|%COMPUTERNAME%|\$env:(USERNAME|COMPUTERNAME)", re.I)
NET_TOOL_RE = re.compile(r"(?:^|[|;&`(]\s*|\$\(\s*|\b(?:sudo|exec|then|do|else)\s+)(?:/\S*/)?(curl|wget|nc|ncat|nslookup|dig|host|"
                         r"ping|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|certutil|bitsadmin)(?:\.exe)?(?=\s|$|[|;&)])",
                         re.I | re.M)
ENV_DUMP_RE = re.compile(r"\b(env|printenv|set)\b\s*(\||>)|\$\(\s*(env|printenv)\s*\)|Get-ChildItem\s+env:", re.I)


def analyze(path: str, text: str, context: str, col: Collector, depth: int = 0, line: int | None = None) -> list[str]:
    """Analyze shell text. Returns script files it references (for reachability)."""
    referenced: list[str] = []
    snippet = text.strip()[:240]

    for rule, m in P.string_indicators(text):
        col.hit(rule, context, path, line, snippet, 0.85, detail=m)
    for ind, kind in P.ioc_match(text):
        if kind not in P.WEAK_IOC:
            col.hit("NET-IOC", context, path, line, snippet, 0.85, target=ind, detail=kind)

    net = NET_TOOL_RE.search(text)
    if net:
        url = P.URL_RE.search(text)
        ip = P.public_ip(text)
        if ip:
            col.hit("NET-RAW-IP", context, path, line, snippet, 0.8, target=ip)
        col.hit("NET-CALL", context, path, line, snippet, 0.8, target=net.group(1),
                host=P.url_host(url.group(0)) if url else None, detail=url.group(0)[:200] if url else None)
        if RECON_SUBST_RE.search(text) or ENV_DUMP_RE.search(text):
            col.hit("EXFIL-FLOW", context, path, line, snippet, 0.85,
                    labels=["recon" if RECON_SUBST_RE.search(text) else "env"], target=net.group(1))
    elif ENV_DUMP_RE.search(text):
        col.hit("COLLECT-ENV-DUMP", context, path, line, snippet, 0.6)

    for m in INLINE_RE.finditer(text):
        code = m.group("code")
        lang = "js" if m.group(1).startswith("node") else "py"
        col.hit("HOOK-INLINE", context, path, line, snippet, 0.8, detail=code[:200])
        if col.recurse and depth < 3:
            col.recurse(f"{path} -> inline", code, lang, context, depth + 1)

    for m in PS_ENC_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(1) + "==").decode("utf-16-le", errors="replace")
        except Exception:
            decoded = ""
        col.hit("OBF-EXEC-DECODED", context, path, line, snippet, 0.9, target="powershell -EncodedCommand")
        if decoded:
            col.payload(path, line, "powershell UTF-16 base64", decoded.encode(), context, depth)

    for m in B64_PIPE_RE.finditer(text):
        col.hit("OBF-EXEC-DECODED", context, path, line, snippet, 0.85, target="base64 -d | sh")
        blob = m.group(4)
        if blob:
            dec = P.try_decode(blob, min_len=20)
            if dec:
                col.payload(path, line, dec[1], dec[0], context, depth)

    for tok in re.findall(r"(?:^|[\s;&|(])((?:\.{0,2}/)?[\w./@-]+\.(?:js|cjs|mjs|sh|py|ps1|bat|cmd|exe))\b", text):
        referenced.append(tok)
    for m in re.finditer(r"\b(?:node|nodejs)\s+(?:--?[\w-]+(?:=\S+)?\s+)*([\w./@-]+)", text):
        tok = m.group(1)
        if not tok.startswith("-"):
            referenced.append(tok)
    for m in re.finditer(r"\b(?:python3?|py)\s+(?:-\w+\s+)*([\w./-]+\.py)\b", text):
        referenced.append(m.group(1))
    for m in re.finditer(r"(?:^|[\s;&|])(?:sh|bash)\s+([\w./-]+)", text):
        referenced.append(m.group(1))
    for m in re.finditer(r"(?:^|[\s;&|])\./([\w./-]+)", text):
        referenced.append(m.group(1))
    return referenced
