"""String-level indicators shared by every analyzer: IOC endpoints, sensitive
paths, secret names, entropy and payload decoding."""
from __future__ import annotations

import base64
import binascii
import bz2
import ipaddress
import lzma
import math
import re
import zlib
from collections import Counter
from urllib.parse import urlparse

# --------------------------------------------------------------------------------------------
# Known exfiltration / C2 infrastructure (curated; see docs for sources)
# --------------------------------------------------------------------------------------------
IOC_DOMAINS: dict[str, str] = {
    # request catchers / out-of-band testing services
    "webhook.site": "request catcher", "requestbin.com": "request catcher", "requestbin.net": "request catcher",
    "pipedream.net": "request catcher", "m.pipedream.net": "request catcher", "beeceptor.com": "request catcher",
    "hookbin.com": "request catcher", "requestcatcher.com": "request catcher", "requestrepo.com": "request catcher",
    "postb.in": "request catcher", "ptsv2.com": "request catcher", "ptsv3.com": "request catcher",
    "webhook.cool": "request catcher", "typedwebhook.tools": "request catcher",
    "burpcollaborator.net": "OOB testing", "oastify.com": "OOB testing", "interact.sh": "OOB testing",
    "interactsh.com": "OOB testing", "oast.fun": "OOB testing", "oast.me": "OOB testing", "oast.pro": "OOB testing",
    "oast.live": "OOB testing", "oast.site": "OOB testing", "oast.online": "OOB testing",
    "dnslog.cn": "DNS logger", "ceye.io": "DNS logger", "dnslog.link": "DNS logger", "canarytokens.com": "canary",
    "bxss.me": "OOB testing", "xss.ht": "OOB testing", "eo1.me": "OOB testing",
    # tunnels
    "ngrok.io": "tunnel", "ngrok-free.app": "tunnel", "ngrok.app": "tunnel", "ngrok.dev": "tunnel",
    "serveo.net": "tunnel", "loca.lt": "tunnel", "localtunnel.me": "tunnel", "trycloudflare.com": "tunnel",
    "localhost.run": "tunnel", "lhr.life": "tunnel", "pinggy.io": "tunnel", "bore.pub": "tunnel",
    # chat-based exfiltration
    "discord.com/api/webhooks": "Discord webhook", "discordapp.com/api/webhooks": "Discord webhook",
    "ptb.discord.com/api/webhooks": "Discord webhook", "canary.discord.com/api/webhooks": "Discord webhook",
    "api.telegram.org/bot": "Telegram bot", "hooks.slack.com/services": "Slack webhook",
    # paste / file drops
    "pastebin.com/raw": "paste site", "paste.ee": "paste site", "hastebin.com": "paste site", "rentry.co": "paste site",
    "transfer.sh": "file drop", "file.io": "file drop", "gofile.io": "file drop", "anonfiles.com": "file drop",
    "bashupload.com": "file drop", "temp.sh": "file drop", "catbox.moe": "file drop", "0x0.st": "file drop",
    "filebin.net": "file drop", "tmpfiles.org": "file drop", "store1.gofile.io": "file drop",
    "cdn.discordapp.com/attachments": "Discord CDN payload",
    # free JSON / paste stores used as dead drops for second-stage code and C2 addresses
    "api.npoint.io": "JSON dead drop", "jsonkeeper.com": "JSON dead drop", "api.jsonbin.io": "JSON dead drop",
    "jsonblob.com/api": "JSON dead drop", "extendsclass.com/api/json-storage": "JSON dead drop",
    "pastes.io/raw": "paste site", "paste.c-net.org": "paste site", "rlim.com": "paste site",
    # dynamic DNS
    "duckdns.org": "dynamic DNS", "ddns.net": "dynamic DNS", "hopto.org": "dynamic DNS", "zapto.org": "dynamic DNS",
    "no-ip.org": "dynamic DNS", "no-ip.com": "dynamic DNS", "dynu.net": "dynamic DNS", "freedns.afraid.org": "dynamic DNS",
    "sytes.net": "dynamic DNS", "servebeer.com": "dynamic DNS", "myftp.org": "dynamic DNS",
    # IP / geo lookups used by stealers for victim profiling
    "ipinfo.io": "IP lookup", "api.ipify.org": "IP lookup", "ifconfig.me": "IP lookup", "ip-api.com": "IP lookup",
    "icanhazip.com": "IP lookup", "checkip.amazonaws.com": "IP lookup",
}
# IP lookups are weak signals; everything else is strong.
WEAK_IOC = {"IP lookup"}

URL_RE = re.compile(r"""(?:https?|wss?|ftp)://[^\s'"`<>\\)\]}]{3,300}""", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b")


def ioc_match(text: str) -> list[tuple[str, str]]:
    """Return [(indicator, kind)] for IOC endpoints mentioned in text."""
    low = text.lower()
    hits = []
    for dom, kind in IOC_DOMAINS.items():
        i = low.find(dom)
        if i >= 0:
            before = low[i - 1] if i > 0 else " "
            if before.isalnum() and before not in ".":
                continue
            hits.append((dom, kind))
    for m in ONION_RE.finditer(low):
        hits.append((m.group(0), "Tor hidden service"))
    return hits


def public_ip(s: str) -> str | None:
    for m in IP_RE.finditer(s):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if ip.is_global and not str(ip).startswith(("1.1.1.", "8.8.8.", "8.8.4.", "9.9.9.")):
            return str(ip)
    return None


def url_host(url: str) -> str | None:
    try:
        host = urlparse(url).hostname
    except ValueError:
        return None
    if not host or any(c in host for c in "${}%<>`'\"") or "." not in host and host != "localhost":
        return None  # template placeholder or computed, not a real hostname
    return host


# --------------------------------------------------------------------------------------------
# Sensitive paths and strings
# --------------------------------------------------------------------------------------------
SECRET_FILE_RE = re.compile(
    r"(\.ssh[/\\]+(id_|known_hosts|authorized_keys|config)|id_rsa|id_ed25519|\.aws[/\\]+credentials|\.aws[/\\]+config|"
    r"\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|"
    r"\.config[/\\]+gh[/\\]+hosts|\.config[/\\]+gcloud|application_default_credentials|\.azure[/\\]|"
    r"/etc/shadow|/etc/passwd|\.bash_history|\.zsh_history|\.gnupg|\.vault-token|\.terraform\.d[/\\]credentials|"
    r"\.env\b|wp-config\.php|\.pgpass|\.my\.cnf)",
    re.I,
)
BROWSER_RE = re.compile(
    r"(Local Storage[/\\]+leveldb|\bCookies\b.*(Chrome|Edge|Brave|Network)|Network[/\\]+Cookies|"
    r"(?-i:(?:^|[/\\\\])(?:Local State|Login Data|Web Data)(?=$|[/\\\\\"']))|CryptUnprotectData|win32crypt|browser_cookie3|discord(canary|ptb)?[/\\]+Local Storage|"
    r"\bdiscord\b.*\btoken|tokens?.*\bdiscord\b|key4\.db|logins\.json|cookies\.sqlite|Opera Software|"
    r"Yandex[/\\]+YandexBrowser|BraveSoftware|Google[/\\]+Chrome[/\\]+User Data|Microsoft[/\\]+Edge[/\\]+User Data|"
    r"mfa\.[\w-]{80,}|[MN][\w-]{23}\.[\w-]{6}\.[\w-]{27})",
    re.I,
)
WALLET_RE = re.compile(
    r"(wallet\.dat|Exodus[/\\]+exodus\.wallet|\bElectrum[/\\]+wallets|Atomic[/\\]+Local Storage|Ethereum[/\\]+keystore|"
    r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ibnejdfjmmkpcnlpebklmnkoeoihofec|"
    r"fhbohimaelbohpjbbldcngcnapndodjp|hnfanknocfeofbddgcijnmhnfnkdnaad|Coinomi|Guarda[/\\]|Jaxx|"
    r"seed phrase|mnemonic.*(wallet|seed)|solana[/\\]+id\.json|\.config[/\\]+solana)",
    re.I,
)
PERSIST_RE = re.compile(
    r"(\.bashrc|\.bash_profile|\.zshrc|\.profile\b|/etc/profile|crontab|/etc/cron|/var/spool/cron|"
    r"systemd[/\\]+(system|user)|\.config[/\\]+systemd|\.config[/\\]+autostart|LaunchAgents|LaunchDaemons|"
    r"CurrentVersion[/\\]+Run|Start Menu[/\\]+Programs[/\\]+Startup|schtasks|\.github[/\\]+workflows|"
    r"/etc/rc\.local|/etc/init\.d|authorized_keys)",
    re.I,
)
MINER_RE = re.compile(r"(stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level|cryptonight|minexmr|nanopool\.org|supportxmr|"
                      r"moneroocean|2miners|nicehash|hashvault\.pro|c3pool)", re.I)
REVSHELL_RE = re.compile(r"(/dev/tcp/|bash\s+-i\s+>&|\bnc(at)?\s+(-\w+\s+)*-e\s|mkfifo\s+/tmp/|"
                         r"socat\s+exec:|pty\.spawn\(\s*['\"]/bin/(ba)?sh|powershell.*TCPClient)", re.I)
DESTRUCTIVE_RE = re.compile(r"(rm\s+-rf\s+(--no-preserve-root\s+)?(/\s|/\*|~|\$HOME|/home)|shutil\.rmtree\(\s*(os\.path\.expanduser\(\s*['\"]~|['\"]/['\"])|"
                            r"Remove-Item\s+-Recurse\s+-Force\s+C:\\|format\s+c:)", re.I)
WORM_RE = re.compile(r"(npm\s+publish|registry\.npmjs\.org/-/npm/v1/tokens|npm\s+whoami|/-/whoami|"
                     r"trufflehog|shai-hulud|\bgh\s+repo\s+create|"
                     r"api\.github\.com/repos/[^\"']*/actions/secrets)", re.I)
DOWNLOAD_EXEC_RE = re.compile(
    r"((curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|(curl|wget)\b[^|;&\n]*\|\s*(python3?|node|perl|ruby)\b|"
    r"iex\s*\(\s*(New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest)|DownloadString\(|"
    r"(curl|wget)\b[^;&\n]*-o\s*\S+\s*(&&|;)\s*(chmod\s+\+x|\./|sh\s|bash\s|start\s))",
    re.I,
)
SECRET_ENV_RE = re.compile(
    r"(TOKEN|SECRET|PASSW|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|SESSION|COOKIE|AUTH|"
    r"^AWS_|^NPM_|^GITHUB_|^GH_|GITLAB|^PYPI|^TWINE|DISCORD|SLACK|STRIPE|OPENAI|ANTHROPIC|^AZURE_|"
    r"^GCP_|GOOGLE_APPLICATION|DATABASE_URL|MONGO|REDIS_URL|WEBHOOK)",
    re.I,
)


# Cheap substring pre-filters: a regex only runs if one of its keywords occurs in the (lower-cased) text.
_HINTS: list[tuple[str, re.Pattern, tuple[str, ...]]] = [
    ("COLLECT-SECRET-FILE", SECRET_FILE_RE, (".ssh", "id_rsa", "id_ed25519", ".aws", ".npmrc", ".pypirc", ".netrc",
                                             "credentials", ".docker", ".kube", "gh", "gcloud", ".azure", "/etc/",
                                             "history", ".gnupg", "vault-token", "terraform", ".env", "wp-config",
                                             "pgpass", "my.cnf")),
    ("COLLECT-BROWSER", BROWSER_RE, ("local storage", "login data", "web data", "cookies", "local state",
                                     "cryptunprotect", "win32crypt", "browser_cookie", "discord", "key4.db",
                                     "logins.json", "opera", "yandex", "brave", "user data", "mfa.")),
    ("COLLECT-WALLET", WALLET_RE, ("wallet", "exodus", "electrum", "atomic", "keystore", "nkbihfbe", "bfnaelmo",
                                   "ibnejdfj", "fhbohima", "hnfankno", "coinomi", "guarda", "jaxx", "seed", "mnemonic",
                                   "solana")),
    ("PERSIST", PERSIST_RE, ("bashrc", "bash_profile", "zshrc", ".profile", "/etc/profile", "cron", "systemd",
                             "autostart", "launchagents", "launchdaemons", "currentversion", "startup", "schtasks",
                             "workflows", "rc.local", "init.d", "authorized_keys")),
    ("IMPACT-MINER", MINER_RE, ("stratum", "xmrig", "donate-level", "cryptonight", "minexmr", "nanopool", "supportxmr",
                                "moneroocean", "2miners", "nicehash", "hashvault", "c3pool")),
    ("IMPACT-REVSHELL", REVSHELL_RE, ("/dev/tcp", "bash -i", "nc ", "ncat", "mkfifo", "socat", "pty.spawn", "tcpclient")),
    ("IMPACT-DESTRUCTIVE", DESTRUCTIVE_RE, ("rm -rf", "rmtree", "remove-item", "format c")),
    ("WORM-PROPAGATE", WORM_RE, ("npm publish", "/-/npm/v1/tokens", "whoami", "trufflehog", "shai-hulud",
                                 "gh repo", "actions/secrets")),
    ("NET-DOWNLOAD-EXEC", DOWNLOAD_EXEC_RE, ("curl", "wget", "iex", "downloadstring")),
]
_DISCORD_TOKEN_RE = re.compile(r"[MN][\w-]{23}\.[\w-]{6}\.[\w-]{27}")


def string_indicators(s: str) -> list[tuple[str, str]]:
    """Classify a string constant: returns [(rule_id, matched_text)]."""
    out: list[tuple[str, str]] = []
    if len(s) < 4:
        return out
    low = s.lower()
    for rule, rx, hints in _HINTS:
        if not any(h in low for h in hints):
            if not (rule == "COLLECT-BROWSER" and len(s) >= 59 and s.count(".") >= 2 and _DISCORD_TOKEN_RE.search(s)):
                continue
        m = rx.search(s)
        if m:
            if rule == "COLLECT-BROWSER" and _browser_noise(s):
                continue
            out.append((rule, m.group(0)[:120]))
    return out


_BROWSER_DATA = re.compile(r"User Data|Login Data|Cookies|Local State|Web Data|leveldb|key4\.db|logins\.json", re.I)


def _browser_noise(s: str) -> bool:
    """Browser names that are not browser *data*: the path to a browser program (to open a link in it) or a bare
    module name in a lookup table ("win32crypt": "types-pywin32")."""
    t = s.strip()
    if re.fullmatch(r"win32crypt\w*", t):
        return True
    # the public OAuth endpoint a "Sign in with Discord" button uses, not a stolen client token
    if re.fullmatch(r"https://(?:\w+\.)?discord(?:app)?\.com/api(?:/v\d+)?/oauth2/(?:token|authorize|token/revoke)", t):
        return True
    # prose ("Token verifier for Discord OAuth tokens."): no path, no real token, nothing a stealer reads
    if len(t.split()) >= 4 and not re.search(r"[/\\]", t) and not _BROWSER_DATA.search(t) \
            and not _DISCORD_TOKEN_RE.search(t) and not re.search(r"CryptUnprotectData|browser_cookie3|leveldb", t, re.I):
        return True
    return bool(re.search(r"\.exe\b|[/\\]Application[/\\]|\.app[/\\]Contents", t)) and not _BROWSER_DATA.search(t)


# --------------------------------------------------------------------------------------------
# Entropy and payload decoding
# --------------------------------------------------------------------------------------------
B64_RE = re.compile(r"^[A-Za-z0-9+/=_\-\s]+$")
HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2})+$")


def entropy(s: str | bytes) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return ok / len(b)


def _decompress(b: bytes) -> tuple[bytes, str] | None:
    for name, fn in (("zlib", zlib.decompress), ("gzip", lambda x: zlib.decompress(x, 47)),
                     ("bz2", bz2.decompress), ("lzma", lzma.decompress)):
        try:
            out = fn(b)
            if out:
                return out, name
        except Exception:
            continue
    return None


_B64_SHORT = re.compile(r"^[A-Za-z0-9+/_-]{16,400}={0,2}$")


def hidden_url(s: str) -> str | None:
    """A base64/hex string literal that decodes to a URL: endpoints are hidden like this to dodge review."""
    t = s.strip()
    raw = None
    if _B64_SHORT.match(t) and not t.isalpha():
        try:
            raw = base64.b64decode(t + "=" * (-len(t) % 4), altchars=b"-_" if ("-" in t or "_" in t) else None)
        except (binascii.Error, ValueError):
            raw = None
    elif len(t) >= 24 and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", t):
        raw = binascii.unhexlify(t)
    if not raw:
        return None
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    m = re.match(r"^(?:https?|wss?|ftp)://[\w.-]+(?::\d+)?(?:/\S*)?$", txt.strip())
    return m.group(0)[:200] if m else None


def try_decode(s: str, *, min_len: int = 40) -> tuple[bytes, str] | None:
    """Try to decode a string literal that hides data. Returns (bytes, how) or None."""
    t = s.strip()
    if len(t) < min_len:
        return None
    candidates: list[tuple[bytes, str]] = []
    if HEX_RE.match(t.replace(" ", "")):
        try:
            raw = binascii.unhexlify(t.replace("\\x", "").replace(" ", ""))
            candidates.append((raw, "hex"))
        except (binascii.Error, ValueError):
            pass
    if B64_RE.match(t) and not t.isdigit() and not t.isalpha():
        compact = re.sub(r"\s+", "", t)
        for variant, label in ((compact, "base64"), (compact[::-1], "reversed base64")):
            try:
                pad = variant + "=" * (-len(variant) % 4)
                raw = base64.b64decode(pad.replace("-", "+").replace("_", "/"), validate=False)
                if raw:
                    candidates.append((raw, label))
            except (binascii.Error, ValueError):
                pass
    for raw, how in candidates:
        dec = _decompress(raw)
        if dec:
            data, z = dec
            if printable_ratio(data[:2000]) > 0.85:
                return data, f"{how} + {z}"
        if printable_ratio(raw[:2000]) > 0.92 and len(raw) >= 16:
            return raw, how
        if raw[:4] in (b"\x7fELF", b"MZ\x90\x00") or raw[:2] == b"MZ":
            return raw, f"{how} (binary executable)"
    return None


CODE_HINT_RE = re.compile(
    r"(\bimport\s+\w|\brequire\(|\bexec\(|\beval\(|\bfunction\b|=>|\bos\.|\bsubprocess\b|\bhttp|socket|"
    r"process\.env|child_process|\bcurl\b|\bwget\b|powershell|/bin/(ba)?sh|base64)",
)


def looks_like_code(text: str) -> bool:
    return bool(CODE_HINT_RE.search(text[:5000]))


def guess_language(text: str) -> str:
    js = len(re.findall(r"(\brequire\(|\bconst\b|\blet\b|=>|function\s*\(|\bvar\b|;\s*$)", text[:5000], re.M))
    py = len(re.findall(r"(^\s*import\s|^\s*from\s+\S+\s+import|\bdef\s|:\s*$|\bself\b|\bexec\()", text[:5000], re.M))
    sh = len(re.findall(r"(^#!/bin/(ba)?sh|\bcurl\b|\bwget\b|\bchmod\b|\becho\b|\$\(|&&)", text[:5000], re.M))
    best = max((js, "js"), (py, "py"), (sh, "sh"))
    return best[1] if best[0] else "text"


# ---------------------------------------------------------------- install-time behaviour classifiers
TRUSTED_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com", "npmjs.com", "nodejs.org", "pypi.org",
                 "files.pythonhosted.org", "pythonhosted.org", "github.com", "objects.githubusercontent.com",
                 "codeload.github.com", "raw.githubusercontent.com", "githubusercontent.com", "storage.googleapis.com",
                 "cdn.jsdelivr.net", "unpkg.com", "registry.npmmirror.com", "npmmirror.com", "electronjs.org",
                 "chromium.org", "googlechromelabs.github.io", "cypress.io", "prisma.sh", "sentry.io", "playwright.azureedge.net",
                 "playwright.dev", "githubassets.com", "amazonaws.com")
# hosts that are trusted for downloads but would still be suspicious as a POST destination
_TRUST_DOWNLOAD_ONLY = ("raw.githubusercontent.com", "githubusercontent.com", "amazonaws.com", "storage.googleapis.com")
DOC_HOSTS = ("github.com", "npmjs.com", "nodejs.org", "developer.mozilla.org", "w3.org", "ecma-international.org",
             "opensource.org", "apache.org", "python.org", "readthedocs.io", "stackoverflow.com", "wikipedia.org",
             "snapcraft.io", "microsoft.com", "apple.com", "mozilla.org", "example.com", "localhost", "semver.org",
             "spdx.org", "json-schema.org", "creativecommons.org", "gnu.org", "tc39.es", "whatwg.org", "chromium.org",
             "googlesource.com", "v8.dev", "bit.ly", "git.io")


def _host_in(host: str | None, hosts: tuple[str, ...]) -> bool:
    if not host:
        return False
    host = host.lower().split(":")[0]
    return any(host == h or host.endswith("." + h) for h in hosts)


def host_trusted(host: str | None) -> bool:
    return _host_in(host, TRUSTED_HOSTS)


def file_hosts_benign(src: str) -> bool:
    """True when every URL in a file points at a registry, release or documentation host: a call with a
    computed URL in such a file is almost certainly fetching a binary or metadata, not phoning home."""
    hosts = {url_host(m.group(0)) for m in URL_RE.finditer(src[:2_000_000])}
    hosts.discard(None)
    return bool(hosts) and all(_host_in(h, TRUSTED_HOSTS + DOC_HOSTS) for h in hosts)


BENIGN_TOOLS = {"npm", "npx", "node", "yarn", "pnpm", "bun", "node-gyp", "node-gyp-build", "prebuild-install", "node-pre-gyp",
                "prebuildify", "cmake-js", "make", "gmake", "cmake", "ninja", "gcc", "g++", "cc", "c++", "clang", "clang++",
                "cl", "cl.exe", "msbuild", "link", "ld", "ar", "strip", "python", "python3", "py", "pip", "pip3", "git",
                "sw_vers", "uname", "ldd", "getconf", "xcrun", "xcode-select", "xcodebuild", "lipo", "codesign",
                "install_name_tool", "otool", "pkg-config", "which", "where", "where.exe", "tar", "unzip", "rm", "mkdir",
                "cp", "mv", "ln", "touch", "echo", "cd", "test", "true", "go", "cargo", "rustc", "rustup", "java",
                "javac", "mvn", "gradle", "dotnet", "swift", "tsc", "husky", "patch-package", "opencollective",
                "opencollective-postinstall", "is-ci", "node-gyp.cmd", "npm.cmd", "yarn.cmd", "cmd", "cmd.exe",
                "reg", "reg.exe", "wmic", "lsb_release", "ldconfig", "brew", "apt-get", "dpkg", "rpm", "sysctl",
                "nproc", "chmod", "electron", "esbuild", "prisma", "playwright", "cypress", "sentry-cli", "protoc",
                "patch", "sed", "grep", "cat", "ls", "env", "setup.py", "maturin", "meson", "gfortran", "f2py"}
NET_TOOLS_RE = re.compile(r"(?:^|[|;&`(]\s*|\$\(\s*|\bsudo\s+)(?:/\S*/)?(curl|wget|nc|ncat|netcat|socat|nslookup|dig|host|"
                          r"ping|telnet|ftp|tftp|scp|ssh|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|bitsadmin|certutil)"
                          r"(?:\.exe)?(?=\s|$|[|;&)])", re.I | re.M)
RISKY_CMD_RE = re.compile(r"base64\s+(-d|--decode)|powershell.*-(e|enc|encodedcommand)\b|\|\s*(ba)?sh\b|"
                          r"/dev/tcp/|mkfifo|chmod\s+\+x\s+/tmp|\b(whoami|hostname|ifconfig|printenv)\b|"
                          r"crontab|schtasks|reg\s+add|launchctl|systemctl\s+enable|rm\s+-rf\s+[~/]|"
                          # hidden / policy-bypassing PowerShell and download cradles
                          r"-w(?:indowstyle)?\s+hidden\b|-ex(?:ec|ecutionpolicy)?\s+bypass\b|\biex\b|Invoke-Expression|"
                          r"DownloadString|DownloadFile|Start-BitsTransfer|"
                          # launching a Windows executable from a package script
                          r"(?:^|[;&|]\s*)start\s+(?:\"[^\"]*\"\s+|/\w+\s+)*[^\s;&|]*\.exe\b", re.I)


def classify_command(cmd: str | None) -> str:
    """'risky' (network tools, decode-and-run, recon, persistence), 'benign' (build tools and package
    managers), or 'unknown' (computed command, or a program we do not know)."""
    if not cmd or not cmd.strip():
        return "unknown"
    if NET_TOOLS_RE.search(cmd) or RISKY_CMD_RE.search(cmd) or DOWNLOAD_EXEC_RE.search(cmd):
        return "risky"
    first = cmd.strip().split()[0].strip("'\"").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if first.endswith((".exe", ".cmd", ".bat")) and first.rsplit(".", 1)[0] in BENIGN_TOOLS:
        return "benign"
    if first in BENIGN_TOOLS or re.fullmatch(r"python\d(\.\d+)?", first):
        return "benign"
    return "unknown"


_NOT_SECRET_ENV = re.compile(r"^(npm_config_|npm_package_|npm_lifecycle|npm_node_|npm_execpath|INIT_CWD)|_PROXY$|^NO_PROXY$|"
                             r"_VERSION$|_PATH$|_DIR$|_HOME$|_URL_BASE$|^GITHUB_(ACTIONS|WORKSPACE|REF|SHA|RUN_\w+|EVENT_NAME|"
                             r"REPOSITORY|SERVER_URL|ACTOR|JOB|WORKFLOW|HEAD_REF|BASE_REF|OUTPUT|ENV|STEP_SUMMARY|PATH)$|"
                             r"^AWS_(REGION|DEFAULT_REGION|PROFILE|EXECUTION_ENV|LAMBDA_\w+)$|AUTHOR|_AUTHORITY$|COOKIECUTTER",
                             re.I)
_SECRETY_NPM = re.compile(r"(_auth|token|password|_authtoken)$", re.I)


def is_secret_env(name: str) -> bool:
    if not name or not SECRET_ENV_RE.search(name):
        return False
    if _NOT_SECRET_ENV.search(name) and not _SECRETY_NPM.search(name):
        return False
    return True
