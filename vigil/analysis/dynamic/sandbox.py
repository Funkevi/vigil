"""Dynamic analysis: detonate a package inside a gVisor sandbox and interpret
what it did.

The host never runs package code. It talks to Docker (locally, or through a
command prefix such as `wsl -d VigilLab -u root -- docker`) and runs two
containers that share a scratch volume:

  1. deps      network on, scripts off: fetch dependencies without executing them
  2. detonate  --network none: honeytokens + fake internet + strace, install then import

Both run under the gVisor runtime (runsc) with all capabilities dropped except
the few the root monitor needs, no-new-privileges, a read-only root
filesystem, and CPU/memory/PID limits. Package code always runs as an
unprivileged user.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import re
import secrets
import shlex
import string
import tarfile
import time
import uuid
from pathlib import Path

from ...config import REPO_ROOT, settings
from ...models import DynamicReport, Finding, PackageMeta, Severity
from .. import rules

SANDBOX_DIR = REPO_ROOT / "sandbox"
EXPECTED_HOSTS = ("registry.npmjs.org", "nodejs.org", "pypi.org", "files.pythonhosted.org", "github.com",
                  "objects.githubusercontent.com", "registry.yarnpkg.com", "unofficial-builds.nodejs.org")
SUSPICIOUS_BINS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "nslookup", "dig", "host", "ping", "whoami", "hostname",
                   "ifconfig", "ip", "env", "printenv", "base64", "crontab", "systemctl", "ssh", "scp",
                   "powershell", "pwsh", "chmod", "xxd", "openssl", "python", "python3", "perl", "ruby", "tor", "xmrig"}
BENIGN_EXEC = re.compile(r"(^|/)(node|npm|npx|sh|bash|dash|pip|pip3|node-gyp|make|cc|gcc|g\+\+|c\+\+|ld|as|cc1|cc1plus|collect2|"
                         r"git|tar|gzip|uname|which|true|python3?\.\d+|cmake|ninja|pkg-config|rm|mkdir|cp|mv|ln|cat|sed|"
                         r"grep|ldconfig|strip)$")


def docker_cmd() -> list[str]:
    return shlex.split(os.environ.get("VIGIL_DOCKER", "docker"), posix=os.name != "nt")


async def docker(*args: str, stdin: bytes | None = None, timeout: float = 120) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *docker_cmd(), *args, stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(stdin), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return -1, b"", b"timeout"
    return proc.returncode or 0, out, err


_status_cache: tuple[float, dict] | None = None


async def status(refresh: bool = False) -> dict:
    """Is dynamic analysis available, and with which runtime?"""
    global _status_cache
    if _status_cache and not refresh and time.monotonic() - _status_cache[0] < (60 if _status_cache[1].get("available") else 10):
        return _status_cache[1]
    mode = settings.sandbox.lower()
    st = {"available": False, "backend": None, "image": settings.sandbox_image, "image_ready": False, "message": ""}
    if mode == "off":
        st["message"] = "Dynamic analysis is turned off (VIGIL_SANDBOX=off)."
    else:
        try:
            rc, out, err = await docker("info", "--format", "{{json .Runtimes}}", timeout=25)
        except FileNotFoundError:
            rc, out, err = 127, b"", b"docker not found"
        try:
            runtimes = json.loads(out.decode() or "null") if rc == 0 else None
        except ValueError:
            runtimes = None
        if not isinstance(runtimes, dict):
            # the docker CLI can exit 0 and print "null" when it cannot talk to the daemon
            detail = err.decode(errors="replace").strip().splitlines()[-1:] if err else []
            hint = " The Docker socket exists but this user may not have permission (check the docker group / DOCKER_GID)." \
                if detail and "permission denied" in detail[0].lower() else ""
            st["message"] = "Docker is not reachable. Install Docker and gVisor (see README) or set VIGIL_DOCKER." + hint
        else:
            if "runsc" in runtimes and mode in ("auto", "gvisor"):
                st["backend"] = "gvisor"
            elif mode == "runc" or os.environ.get("VIGIL_ALLOW_RUNC") == "1":
                st["backend"] = "runc"
            else:
                st["message"] = "gVisor (runsc) is not installed. Install it, or set VIGIL_SANDBOX=runc to accept weaker isolation."
            if st["backend"]:
                rc2, _, _ = await docker("image", "inspect", settings.sandbox_image, timeout=20)
                st["image_ready"] = rc2 == 0
                st["available"] = True
                st["message"] = (f"Sandbox ready ({'gVisor' if st['backend'] == 'gvisor' else 'runc, weaker isolation'})"
                                 if rc2 == 0 else "Sandbox image not built yet: run `vigil sandbox build`.")
    _status_cache = (time.monotonic(), st)
    return st


async def build_image() -> tuple[bool, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name in ("Dockerfile", "detonate.py"):
            data = (SANDBOX_DIR / name).read_bytes().replace(b"\r\n", b"\n")
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    rc, out, err = await docker("build", "-t", settings.sandbox_image, "-", stdin=buf.getvalue(), timeout=1200)
    global _status_cache
    _status_cache = None
    return rc == 0, (err or out).decode("utf-8", "replace")[-3000:]


def make_honeytokens() -> dict:
    a = string.ascii_uppercase + string.digits
    al = string.ascii_letters + string.digits

    def r(n: int, alphabet: str = al) -> str:
        return "".join(secrets.choice(alphabet) for _ in range(n))

    return {
        "aws_key": "AKIA" + r(16, a), "aws_secret": r(40), "github": "ghp_" + r(36), "npm": "npm_" + r(36),
        "pypi": "pypi-AgEIcHlwaS5vcmc" + r(40), "openai": "sk-proj-" + r(40), "docker": base64.b64encode(f"runner:{r(20)}".encode()).decode(),
        "kube": "eyJhbGciOiJSUzI1NiIs" + r(40), "generic": r(24), "ssh": r(64), "hostname": "ci-runner-" + r(8, "abcdef0123456789"),
    }


def _variants(value: str) -> list[str]:
    v = value.encode()
    out = {value, v.hex(), base64.b64encode(v).decode().rstrip("="), base64.b32encode(v).decode().rstrip("=").lower(),
           base64.urlsafe_b64encode(v).decode().rstrip("=")}
    return [x for x in out if len(x) >= 10]


def _tar(files: dict[str, tuple[bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, (data, mode) in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = int(time.time())
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _flags(backend: str, network: str, hostname: str | None = None) -> list[str]:
    f = ["--network", network, "--read-only", "--tmpfs", "/tmp:rw,exec,size=512m", "--tmpfs", "/home/runner:rw,exec,size=512m",
         "--memory", "1536m", "--cpus", "1.5", "--pids-limit", "512", "--security-opt", "no-new-privileges",
         "--cap-drop", "ALL"]
    for cap in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL", "SYS_PTRACE", "NET_BIND_SERVICE"):
        f += ["--cap-add", cap]
    if backend == "gvisor":
        f += ["--runtime", "runsc"]
    if hostname:
        f += ["--hostname", hostname]
    if network == "none":
        f += ["--dns", "127.0.0.1"]  # resolv.conf -> the in-sandbox fake DNS server
    return f


async def _run_stage(stage: str, vol: str, backend: str, network: str, timeout: int, files: dict | None,
                     hostname: str | None = None) -> tuple[dict | None, str]:
    name = f"vigil-{stage}-{uuid.uuid4().hex[:10]}"
    rc, out, err = await docker("create", "--name", name, "-v", f"{vol}:/work", *_flags(backend, network, hostname),
                                settings.sandbox_image, stage, timeout=60)
    if rc != 0:
        return None, f"create failed: {err.decode(errors='replace')[-300:]}"
    try:
        if files:
            rc, _, err = await docker("cp", "-", f"{name}:/work", stdin=_tar(files), timeout=120)
            if rc != 0:
                return None, f"copy failed: {err.decode(errors='replace')[-300:]}"
        rc, out, err = await docker("start", "-a", name, timeout=timeout)
        if rc == -1:
            await docker("kill", name, timeout=30)
        rc2, tar_bytes, err2 = await docker("cp", f"{name}:/work/out/report-{stage}.json", "-", timeout=60)
        if rc2 != 0 or not tar_bytes:
            return None, f"no report ({'timeout' if rc == -1 else 'exit ' + str(rc)}): {(err or err2).decode(errors='replace')[-300:]}"
        with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
            member = tf.getmembers()[0]
            data = tf.extractfile(member).read()  # type: ignore[union-attr]
        rep = json.loads(data)
        if rc == -1:
            rep["timed_out"] = True
        return rep, ""
    finally:
        await docker("rm", "-f", name, timeout=60)


WHEEL_OK = re.compile(r"-(py3|py2\.py3|cp3\d*|cp311|abi3)-(none|abi3|cp311)-(any|manylinux[\w.]*x86_64[\w.]*|linux_x86_64)\.whl$")


def _pick_artifact(eco: str, raw: list[tuple[str, bytes]], static_res=None) -> tuple[str, bytes]:
    """npm: the tarball. PyPI: the wheel pip would install, unless the source distribution has
    install-time code worth watching (setup.py hooks) or there is no usable wheel."""
    if eco != "pypi":
        return raw[0]
    sdists = [x for x in raw if x[0].endswith((".tar.gz", ".zip", ".tar.bz2"))]
    wheels = [x for x in raw if x[0].endswith(".whl") and (WHEEL_OK.search(x[0]) or x[0].endswith("-none-any.whl"))]
    risky_sdist = bool(static_res) and any(
        f.file and f.file.startswith("sdist/") and f.context == "install" and f.severity.rank >= Severity.medium.rank
        for f in static_res.findings)
    if sdists and (risky_sdist or not wheels):
        return sdists[0]
    return (wheels or raw)[0]


async def detonate(eco: str, meta: PackageMeta, raw_artifacts: list[tuple[str, bytes]], static_res, rep) -> tuple[DynamicReport, list[Finding]]:
    st = await status()
    if not st["available"] or not st["image_ready"]:
        return DynamicReport(status="unavailable", message=st["message"]), []
    backend = st["backend"]
    filename, data = _pick_artifact(eco, raw_artifacts, static_res)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    tokens = make_honeytokens()
    reqs = [f"{n}{'' if s in ('*', '') else s}" if eco == "pypi" else n for n, s in (meta.dependencies or {}).items()]
    build_requires = []
    bs = (static_res.manifest or {}).get("build-system") if static_res else None
    if isinstance(bs, dict):
        build_requires = [r for r in bs.get("requires") or [] if isinstance(r, str)][:10]
    job = {"ecosystem": eco, "name": meta.name, "version": meta.version, "artifact": safe_name, "requirements": reqs[:60],
           "build_requires": build_requires, "modules": (static_res.top_level_modules if static_res else []) or [],
           "honeytokens": tokens, "install_timeout": 90, "import_timeout": 25, "deps_timeout": 120}
    files = {"in/job.json": (json.dumps(job).encode(), 0o600), f"in/{safe_name}": (data, 0o644)}
    vol = f"vigil-{uuid.uuid4().hex[:12]}"
    t0 = time.monotonic()
    rc, _, err = await docker("volume", "create", vol, timeout=30)
    if rc != 0:
        return DynamicReport(status="error", backend=backend, message=f"volume: {err.decode(errors='replace')[-200:]}"), []
    try:
        await rep.log(f"sandbox: fetching dependencies with scripts disabled ({backend})")
        deps_rep, msg = await _run_stage("deps", vol, backend, "bridge", 200, files)
        if deps_rep is None:
            await rep.log(f"sandbox: dependency stage failed ({msg}); detonating without dependencies", "warn")
        await rep.log("sandbox: detonating with network cut, honeytokens planted, syscalls traced")
        det, msg = await _run_stage("detonate", vol, backend, "none", settings.sandbox_timeout, None, tokens["hostname"])
    finally:
        await docker("volume", "rm", "-f", vol, timeout=60)
    if det is None:
        return DynamicReport(status="error", backend=backend, message=f"Detonation failed: {msg}",
                             duration_s=round(time.monotonic() - t0, 1)), []
    report, findings = interpret(det, tokens, meta, backend)
    report.duration_s = round(time.monotonic() - t0, 1)
    if det.get("timed_out"):
        report.status = "timeout"
        report.message = "The package was still running when the sandbox time limit hit. " + report.message
    return report, findings


# ------------------------------------------------------------------------------------------------ interpretation
def interpret(det: dict, tokens: dict, meta: PackageMeta, backend: str) -> tuple[DynamicReport, list[Finding]]:
    findings: list[Finding] = []
    out = DynamicReport(status="completed" if det.get("ok") else "error", backend=backend)
    if not det.get("ok"):
        out.message = f"Monitor error: {det.get('error')}"
        return out, findings
    events = det.get("sinkhole") or []
    phases = det.get("phases") or []
    name = meta.name

    # ---- processes (attributed per phase) ----
    pid_exec: dict[int, list[str]] = {}
    for ph in phases:
        tr = ph.get("trace") or {}
        for p in tr.get("processes", []):
            if not p.get("ok") or any("vigil-harness" in a for a in p.get("argv", [])):
                continue  # failed exec, or the harness's own import command
            pid_exec[p["pid"]] = [p["path"]] + p.get("argv", [])
            out.processes.append({"phase": ph["phase"], "pid": p["pid"], "path": p["path"], "argv": p.get("argv", [])[:12],
                                  "ts": p.get("ts")})
        out.phases.append({"phase": ph["phase"], "rc": ph.get("rc"), "status": ph.get("status"), "duration": ph.get("duration"),
                           "stdout": (ph.get("stdout") or "")[-1500:], "stderr": (ph.get("stderr") or "")[-1500:]})
    sus_procs = []
    for p in out.processes:
        base = os.path.basename(p["path"])
        cmdline = " ".join(p["argv"])
        if base in SUSPICIOUS_BINS and not (base in ("python", "python3") and re.search(r"(setup\.py|pip|-m pip|egg_info|bdist|build)", cmdline)):
            sus_procs.append(p)
        elif p["path"].startswith(("/tmp/", "/home/runner/", "/dev/shm/")):
            sus_procs.append(p)
        elif re.search(r"curl|wget|/dev/tcp|base64 -d|nslookup|whoami", cmdline) and not BENIGN_EXEC.search(p["path"]):
            sus_procs.append(p)
        elif base in ("sh", "bash", "dash") and re.search(r"curl|wget|nc |/dev/tcp|base64|nslookup|printenv|\benv\b", cmdline):
            sus_procs.append(p)
    if sus_procs:
        p = sus_procs[0]
        findings.append(rules.make("DYN-PROCESS", p["phase"] if p["phase"] != "import" else "import", source="dynamic",
                                   confidence=0.85, evidence={"target": " ".join(p["argv"])[:200] or p["path"],
                                                              "count": len(sus_procs)}))

    # ---- network ----
    loopback_ports = {80, 443, 8080, 8443}
    for ph in phases:
        tr = ph.get("trace") or {}
        for c in tr.get("connects", []):
            if c.get("unix"):
                findings.append(rules.make("DYN-PROCESS", "install", source="dynamic", confidence=0.9, severity=Severity.critical,
                                           title="Tried to reach the container runtime socket",
                                           evidence={"target": c["unix"], "detail": "possible sandbox escape attempt"}))
                continue
            if c["ip"] in ("127.0.0.1", "::1") and c["port"] in loopback_ports | {53}:
                continue
            out.network.append({"phase": ph["phase"], "ip": c["ip"], "port": c["port"], "result": c.get("result")})
    for ev in events:
        if ev["type"] == "dns":
            out.dns.append({"qname": ev["qname"], "qtype": ev.get("qtype"), "t": ev.get("t")})
        elif ev["type"] in ("http", "https", "tls", "tls-data", "tcp"):
            out.http.append(ev)
    contacted = []
    for ev in out.http:
        host = ev.get("host") or ev.get("sni")
        contacted.append(host or f"port {ev.get('port')}")
    hosts = [d["qname"] for d in out.dns] + [h for h in contacted if h]
    unexpected = [h for h in hosts if h and not any(h == e or h.endswith("." + e) for e in EXPECTED_HOSTS)]
    raw_ips = [f"{n['ip']}:{n['port']}" for n in out.network if n["ip"] not in ("127.0.0.1", "::1", "0.0.0.0")]
    if unexpected or raw_ips:
        tgt = (unexpected or raw_ips)[0]
        ph = "install"
        findings.append(rules.make("DYN-NETWORK", ph, source="dynamic", confidence=0.85,
                                   evidence={"target": tgt, "hosts": sorted(set(unexpected))[:15], "ips": raw_ips[:15]}))
    elif hosts:
        findings.append(rules.make("DYN-NETWORK", "runtime", source="dynamic", confidence=0.5, severity=Severity.low,
                                   title="Contacted package registries during install",
                                   evidence={"target": hosts[0], "hosts": sorted(set(hosts))[:10],
                                             "detail": "expected for packages that download build headers or binaries"}))

    # ---- honeytokens / data leaks ----
    blobs: list[tuple[str, str]] = []
    for ev in events:
        where = ev.get("host") or ev.get("sni") or ev.get("qname") or f"127.0.0.1:{ev.get('port')}"
        text = " ".join(str(ev.get(k, "")) for k in ("qname", "path", "body", "data", "sni")) + " " + json.dumps(ev.get("headers") or {})
        blobs.append((f"{ev['type'].upper()} {where}", text))
    for p in out.processes:
        blobs.append((f"command {os.path.basename(p['path'])}", " ".join(p["argv"])))
    hit_seen = set()
    for key, value in tokens.items():
        if key == "hostname":
            continue
        for variant in _variants(value):
            for where, text in blobs:
                compact = text.replace(".", "").replace("-", "")
                if variant in text or (len(variant) >= 16 and variant.lower() in compact.lower()):
                    k = (key, where)
                    if k in hit_seen:
                        continue
                    hit_seen.add(k)
                    out.honeytoken_hits.append({"token": key, "where": where, "encoding": "plain" if variant == value else "encoded"})
    if out.honeytoken_hits:
        h = out.honeytoken_hits[0]
        findings.append(rules.make("DYN-HONEYTOKEN", "sandbox", source="dynamic", confidence=0.99,
                                   evidence={"target": h["where"], "detail": f"{h['token']} ({h['encoding']})",
                                             "hits": out.honeytoken_hits[:10]}))
    hostname = tokens.get("hostname", "")
    leaked_host = [w for w, t in blobs if hostname and (hostname in t or hostname.encode().hex() in t.replace(".", ""))
                   and not w.startswith("command")]
    if leaked_host:
        findings.append(rules.make("EXFIL-FLOW", "sandbox", source="dynamic", confidence=0.9,
                                   title="Sent the machine's hostname to the internet (observed in sandbox)",
                                   evidence={"labels": ["recon"], "target": leaked_host[0]}))

    # ---- file access ----
    secret_paths = (".aws/credentials", ".npmrc", ".pypirc", ".git-credentials", ".ssh/id_rsa", "gh/hosts.yml",
                    ".docker/config.json", ".kube/config", ".bash_history", "/home/runner/.env", "/etc/shadow")
    for ph in phases:
        tr = ph.get("trace") or {}
        for o in tr.get("opens", []):
            if not any(s in o["path"] for s in secret_paths):
                continue
            argv = " ".join(pid_exec.get(o["pid"], []))
            if o["path"].endswith(".npmrc") and (not argv or re.search(r"npm-cli\.js|/npm($|\s)|npm rebuild", argv)
                                                 or not o["path"].startswith("/home/runner/")):
                continue  # npm itself (or one of its threads) reads its config
            out.file_reads.append({"phase": ph["phase"], "path": o["path"], "process": argv[:160]})
    if out.file_reads:
        fr = out.file_reads[0]
        findings.append(rules.make("DYN-SECRET-READ", fr["phase"] if fr["phase"] != "import" else "import", source="dynamic",
                                   confidence=0.9, evidence={"target": fr["path"], "count": len(out.file_reads)}))
    persist_re = re.compile(r"/home/runner/(\.bashrc|\.profile|\.bash_profile|\.zshrc|\.ssh/authorized_keys|\.config/autostart|"
                            r"\.config/systemd|\.local/share/systemd)|/etc/(cron|profile|systemd|rc\.local)|/\.github/workflows/")
    ignore_re = re.compile(r"/tmp/\.vigil-|/home/runner/(\.npm|\.cache|\.node-gyp|\.local/lib|\.config/(pip|configstore))|/tmp/(pip-|npm-|node-compile|"
                           r"tmp\w*/|\.st$|v8-compile)|/__pycache__/|\.pyc$")
    own = f"/work/app/node_modules/{name}/"
    for ch in det.get("fs_changes") or []:
        p = ch["path"]
        if ignore_re.search(p) or p.startswith(own):
            continue
        if persist_re.search(p):
            out.file_writes.append({**ch, "kind": "persistence"})
        elif p.startswith("/work/app/node_modules/") and ch["change"] == "modified":
            out.file_writes.append({**ch, "kind": "tampering"})
        elif p.startswith(("/home/runner/", "/tmp/")) or (p.startswith("/work/app/") and "/node_modules/" not in p):
            out.file_writes.append({**ch, "kind": "dropped"})
    pers = [w for w in out.file_writes if w["kind"] == "persistence"]
    tamper = [w for w in out.file_writes if w["kind"] == "tampering"]
    dropped = [w for w in out.file_writes if w["kind"] == "dropped"]
    if pers:
        findings.append(rules.make("DYN-PERSIST", "install", source="dynamic", confidence=0.9,
                                   evidence={"target": pers[0]["path"], "count": len(pers)}))
    if tamper:
        findings.append(rules.make("DYN-DROP", "install", source="dynamic", confidence=0.8, severity=Severity.high,
                                   title="Modified other installed packages",
                                   evidence={"target": tamper[0]["path"], "count": len(tamper)}))
    if dropped:
        findings.append(rules.make("DYN-DROP", "install", source="dynamic", confidence=0.6,
                                   evidence={"target": dropped[0]["path"], "count": len(dropped)}))

    trace_note = "" if det.get("strace") else " (syscall tracing unavailable; sinkhole and filesystem evidence only)"
    bits = []
    if out.honeytoken_hits:
        bits.append(f"STOLE {len({h['token'] for h in out.honeytoken_hits})} planted secret(s)")
    if unexpected:
        bits.append(f"contacted {len(set(unexpected))} host(s)")
    if raw_ips:
        bits.append(f"tried {len(raw_ips)} direct IP connection(s)")
    if out.file_reads:
        bits.append(f"opened {len(out.file_reads)} credential file(s)")
    if sus_procs:
        bits.append(f"ran {len(sus_procs)} suspicious command(s)")
    if pers:
        bits.append("modified start-up files")
    out.message = (("; ".join(bits).capitalize() + ".") if bits else "Nothing suspicious happened during install or import.") + trace_note
    return out, findings
