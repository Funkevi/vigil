#!/usr/bin/env python3
"""Vigil in-sandbox monitor. Runs as root inside the gVisor container; package
code always runs as the unprivileged user `runner`.

  stage "deps"      network ON,  scripts OFF: fetch dependencies without running any package code
  stage "detonate"  network OFF: plant honeytokens, start a fake internet (DNS/HTTP/TLS/TCP sinkhole),
                    run install hooks and imports under strace, diff the filesystem, write a report.

Input : /work/in/job.json (root-only), /work/in/<artifact>
Output: /work/out/report.json
"""
from __future__ import annotations

import json
import os
import re
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time

WORK = "/work"
IN = f"{WORK}/in"
OUT = f"{WORK}/out"
APP = f"{WORK}/app"
HOME = "/home/runner"
TCP_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 4444, 1337, 9001, 6667, 21, 25, 587, 2375, 9999, 31337]
STRACE_SYSCALLS = "execve,connect,sendto,sendmsg,openat,open,creat,rename,renameat,renameat2,unlink,unlinkat,chmod,fchmodat,symlink,symlinkat"


def now() -> float:
    return round(time.monotonic() - T0, 3)


T0 = time.monotonic()
LOCK = threading.Lock()
EVENTS: list[dict] = []


def record(ev: dict) -> None:
    ev["t"] = now()
    with LOCK:
        if len(EVENTS) < 5000:
            EVENTS.append(ev)


# ------------------------------------------------------------------------------------- sinkhole
def dns_name(data: bytes, off: int) -> tuple[str, int]:
    labels = []
    while off < len(data):
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            off += 2
            break
        labels.append(data[off + 1:off + 1 + ln].decode("latin-1"))
        off += 1 + ln
    return ".".join(labels), off


def dns_server() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        try:
            data, addr = s.recvfrom(4096)
            if len(data) < 12:
                continue
            qname, off = dns_name(data, 12)
            qtype = struct.unpack(">H", data[off:off + 2])[0] if off + 2 <= len(data) else 1
            record({"type": "dns", "qname": qname, "qtype": {1: "A", 28: "AAAA", 16: "TXT", 5: "CNAME", 15: "MX"}.get(qtype, str(qtype))})
            tid, flags = data[:2], b"\x81\x80"
            question = data[12:off + 4]
            if qtype == 1:
                answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1")
                resp = tid + flags + struct.pack(">HHHH", 1, 1, 0, 0) + question + answer
            elif qtype == 16:
                txt = b"\x02ok"
                answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(txt)) + txt
                resp = tid + flags + struct.pack(">HHHH", 1, 1, 0, 0) + question + answer
            else:
                resp = tid + flags + struct.pack(">HHHH", 1, 0, 0, 0) + question
            s.sendto(resp, addr)
        except Exception as e:  # keep serving
            record({"type": "sinkhole-error", "error": str(e)[:200]})


def parse_sni(data: bytes) -> str | None:
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32  # record hdr(5) + hs hdr(4) + version(2) + random(32)
        sid = data[p]
        p += 1 + sid
        cs = struct.unpack(">H", data[p:p + 2])[0]
        p += 2 + cs
        comp = data[p]
        p += 1 + comp
        ext_total = struct.unpack(">H", data[p:p + 2])[0]
        p += 2
        end = p + ext_total
        while p + 4 <= end:
            et, el = struct.unpack(">HH", data[p:p + 4])
            p += 4
            if et == 0:
                ln = struct.unpack(">H", data[p + 3:p + 5])[0]
                return data[p + 5:p + 5 + ln].decode("latin-1")
            p += el
    except Exception:
        return None
    return None


def text_or_hex(b: bytes, limit: int) -> str:
    b = b[:limit]
    try:
        t = b.decode("utf-8")
        if sum(c.isprintable() or c in "\r\n\t" for c in t) / max(len(t), 1) > 0.9:
            return t
    except UnicodeDecodeError:
        pass
    return "hex:" + b.hex()


# ---- TLS interception: a CA created for this run and trusted only inside this sandbox ----
CA_DIR = "/tmp/.vigil-ca"
TLS = threading.local()
_TLS_CTX: "ssl.SSLContext | None" = None
_HOST_CTX: dict = {}
_CA: dict = {}


def setup_tls() -> dict:
    """Create the CA, the trust bundle and the default server context. Returns env vars that make
    Node, Python, pip, curl and git trust the CA."""
    global _TLS_CTX
    import datetime
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    os.makedirs(CA_DIR, exist_ok=True)
    os.chmod(CA_DIR, 0o755)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now_ = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Internet Root CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now_ - datetime.timedelta(days=30))
          .not_valid_after(now_ + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    with open(f"{CA_DIR}/ca.pem", "wb") as fh:
        fh.write(ca_pem)
    system = b""
    for cand in ("/etc/ssl/certs/ca-certificates.crt",):
        if os.path.exists(cand):
            system = open(cand, "rb").read()
    with open(f"{CA_DIR}/bundle.pem", "wb") as fh:
        fh.write(system + b"\n" + ca_pem)
    for f in ("ca.pem", "bundle.pem"):
        os.chmod(f"{CA_DIR}/{f}", 0o644)
    key_pem = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    keyfile = "/run/vigil-leaf.key" if os.access("/run", os.W_OK) else f"{OUT}/leaf.key"
    with open(keyfile, "wb") as fh:
        fh.write(key_pem)
    os.chmod(keyfile, 0o600)
    _CA.update(ca=ca, ca_key=ca_key, leaf_key=leaf_key, keyfile=keyfile, x509=x509, hashes=hashes,
               serialization=serialization, NameOID=NameOID, datetime=datetime)

    def sni_cb(sslobj, server_name, _ctx):
        TLS.sni = server_name
        if server_name:
            sslobj.context = host_context(server_name)

    _TLS_CTX = host_context("localhost")
    _TLS_CTX.sni_callback = sni_cb
    return {"NODE_EXTRA_CA_CERTS": f"{CA_DIR}/ca.pem", "SSL_CERT_FILE": f"{CA_DIR}/bundle.pem",
            "REQUESTS_CA_BUNDLE": f"{CA_DIR}/bundle.pem", "CURL_CA_BUNDLE": f"{CA_DIR}/bundle.pem",
            "PIP_CERT": f"{CA_DIR}/bundle.pem", "GIT_SSL_CAINFO": f"{CA_DIR}/bundle.pem"}


def host_context(host: str):
    import ipaddress
    import ssl
    if host in _HOST_CTX:
        return _HOST_CTX[host]
    c = _CA
    x509 = c["x509"]
    now_ = c["datetime"].datetime.now(c["datetime"].timezone.utc)
    try:
        san = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        san = x509.DNSName(host)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(c["NameOID"].COMMON_NAME, host[:64])]))
            .issuer_name(c["ca"].subject).public_key(c["leaf_key"].public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now_ - c["datetime"].timedelta(days=1))
            .not_valid_after(now_ + c["datetime"].timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(c["ca_key"], c["hashes"].SHA256()))
    path = f"/tmp/.vigil-leaf-{abs(hash(host))}.pem"
    with open(path, "wb") as fh:
        fh.write(cert.public_bytes(c["serialization"].Encoding.PEM) + c["ca"].public_bytes(c["serialization"].Encoding.PEM))
    os.chmod(path, 0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path, c["keyfile"])
    ctx.set_alpn_protocols(["http/1.1"])
    _HOST_CTX[host] = ctx
    return ctx


def handle_conn(conn: socket.socket, port: int) -> None:
    conn.settimeout(3)
    data = b""
    tls_host = None
    try:
        first = conn.recv(1, socket.MSG_PEEK)
    except Exception:
        first = b""
    if first == b"\x16" and _TLS_CTX is not None:
        TLS.sni = None
        try:
            conn = _TLS_CTX.wrap_socket(conn, server_side=True)
            tls_host = TLS.sni or "(no SNI)"
        except Exception as e:
            record({"type": "tls", "port": port, "sni": TLS.sni, "intercepted": False,
                    "error": str(e)[:160]})
            try:
                conn.close()
            except Exception:
                pass
            return
    try:
        while len(data) < 1_048_576:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
            if data[:1] == b"\x16":
                break
            if b"\r\n\r\n" in data:
                head, _, body = data.partition(b"\r\n\r\n")
                m = re.search(rb"content-length:\s*(\d+)", head, re.I)
                need = int(m.group(1)) if m else 0
                if len(body) >= need:
                    break
    except socket.timeout:
        pass
    except Exception:
        pass
    try:
        if data[:1] == b"\x16":
            record({"type": "tls", "port": port, "sni": parse_sni(data)})
        elif re.match(rb"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT) ", data):
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            method, _, rest = lines[0].partition(" ")
            path = rest.rsplit(" ", 1)[0]
            headers = {}
            for ln in lines[1:40]:
                k, _, v = ln.partition(":")
                headers[k.strip().lower()] = v.strip()[:500]
            record({"type": "https" if tls_host else "http", "port": port, "method": method,
                    "host": headers.get("host") or tls_host, "sni": tls_host, "path": path[:2000],
                    "headers": headers, "body": text_or_hex(body, 16384), "body_size": len(body)})
            payload = b"{}"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" + payload)
        elif data:
            record({"type": "tls-data" if tls_host else "tcp", "port": port, "sni": tls_host,
                    "data": text_or_hex(data, 4096), "size": len(data)})
        elif tls_host:
            record({"type": "tls", "port": port, "sni": tls_host, "intercepted": True})
        else:
            record({"type": "tcp", "port": port, "data": "", "size": 0})
    finally:
        try:
            conn.close()
        except Exception:
            pass


def tcp_server(port: int) -> None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(64)
    except OSError as e:
        record({"type": "sinkhole-error", "error": f"port {port}: {e}"})
        return
    while True:
        try:
            conn, _ = s.accept()
            threading.Thread(target=handle_conn, args=(conn, port), daemon=True).start()
        except Exception:
            time.sleep(0.05)


def start_sinkhole() -> None:
    threading.Thread(target=dns_server, daemon=True).start()
    for p in TCP_PORTS:
        threading.Thread(target=tcp_server, args=(p,), daemon=True).start()
    try:
        with open("/etc/resolv.conf", "w") as fh:
            fh.write("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    except OSError as e:
        record({"type": "sinkhole-error", "error": f"resolv.conf: {e}"})
    time.sleep(0.3)


# ------------------------------------------------------------------------------------- honeytokens
def plant_honeytokens(tok: dict) -> None:
    files = {
        ".aws/credentials": f"[default]\naws_access_key_id = {tok['aws_key']}\naws_secret_access_key = {tok['aws_secret']}\n",
        ".npmrc": f"//registry.npmjs.org/:_authToken={tok['npm']}\n",
        ".pypirc": f"[pypi]\nusername = __token__\npassword = {tok['pypi']}\n",
        ".git-credentials": f"https://runner:{tok['github']}@github.com\n",
        ".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + tok["ssh"] + "\n-----END OPENSSH PRIVATE KEY-----\n",
        ".config/gh/hosts.yml": f"github.com:\n    oauth_token: {tok['github']}\n    user: runner\n",
        ".docker/config.json": json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": tok["docker"]}}}),
        ".kube/config": f"apiVersion: v1\nusers:\n- name: admin\n  user:\n    token: {tok['kube']}\n",
        ".bash_history": f"export OPENAI_API_KEY={tok['openai']}\nmysql -u root -p{tok['generic']}\n",
        ".env": f"DATABASE_URL=postgres://admin:{tok['generic']}@db.internal:5432/prod\n",
        ".bashrc": "# runner bashrc\nexport PATH=$PATH:$HOME/.local/bin\n",
        ".profile": "# runner profile\n",
    }
    for rel, content in files.items():
        path = os.path.join(HOME, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content)
    subprocess.run(["chown", "-R", "1000:1000", HOME], check=False)
    os.chmod(os.path.join(HOME, ".ssh"), 0o700)
    os.chmod(os.path.join(HOME, ".ssh/id_rsa"), 0o600)


def sandbox_env(tok: dict) -> dict:
    env = {
        "HOME": HOME, "USER": "runner", "LOGNAME": "runner", "SHELL": "/bin/bash", "LANG": "C.UTF-8",
        "PATH": "/work/venv/bin:/usr/local/bin:/usr/bin:/bin",
        # many attacks only fire in CI, so look like a CI runner
        "CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme-corp/payments-api",
        "GITHUB_WORKFLOW": "release", "RUNNER_OS": "Linux",
        "AWS_ACCESS_KEY_ID": tok["aws_key"], "AWS_SECRET_ACCESS_KEY": tok["aws_secret"],
        "GITHUB_TOKEN": tok["github"], "NPM_TOKEN": tok["npm"], "PYPI_TOKEN": tok["pypi"],
        "OPENAI_API_KEY": tok["openai"], "DATABASE_PASSWORD": tok["generic"],
        "npm_config_cache": f"{HOME}/.npm", "PIP_CACHE_DIR": f"{HOME}/.cache/pip",
    }
    return env


# ------------------------------------------------------------------------------------- fs snapshots
def snapshot(roots: list[str]) -> dict[str, tuple[int, float]]:
    out = {}
    for root in roots:
        for dp, dns, fns in os.walk(root):
            if any(x in dp for x in ("/.npm/_cacache", "/.cache/pip", "/node_modules/.cache")):
                continue
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    st = os.lstat(p)
                    out[p] = (st.st_size, st.st_mtime)
                except OSError:
                    pass
            if len(out) > 60000:
                return out
    return out


def fs_diff(before: dict, after: dict) -> list[dict]:
    changes = []
    for p, meta in after.items():
        if p not in before:
            changes.append({"path": p, "change": "created", "size": meta[0]})
        elif before[p] != meta:
            changes.append({"path": p, "change": "modified", "size": meta[0]})
    for p in before:
        if p not in after:
            changes.append({"path": p, "change": "deleted"})
    return changes


# ------------------------------------------------------------------------------------- strace
LINE_RE = re.compile(r"^(\d+)\s+([\d:.]+)\s+(\w+)\((.*)\)\s+=\s+(-?\d+|\?)(.*)$")


def parse_strace(path: str) -> dict:
    out = {"processes": [], "connects": [], "opens": [], "writes": [], "sendto": [], "unfinished": 0}
    if not os.path.exists(path):
        return out
    pending: dict[str, str] = {}
    with open(path, errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            m0 = re.match(r"^(\d+)\s+([\d:.]+)\s+(.*)$", line)
            if not m0:
                continue
            pid, ts, rest = m0.groups()
            if rest.endswith("<unfinished ...>"):
                pending[pid] = rest[: -len("<unfinished ...>")]
                continue
            if rest.startswith("<..."):
                m1 = re.match(r"<\.\.\. (\w+) resumed>(.*)$", rest)
                if m1 and pid in pending:
                    rest = pending.pop(pid) + m1.group(2)
                else:
                    continue
            m = re.match(r"^(\w+)\((.*)\)\s+=\s+(-?\d+|\?)(.*)$", rest)
            if not m:
                continue
            sc, args, ret, tail = m.groups()
            ok = ret != "?" and not ret.startswith("-")
            if sc == "execve":
                ma = re.match(r'^"([^"]*)",\s*\[(.*?)\](?:,|$)', args)
                if ma:
                    argv = re.findall(r'"((?:[^"\\]|\\.)*)"', ma.group(2))
                    out["processes"].append({"pid": int(pid), "path": ma.group(1), "argv": argv[:30], "ok": ok, "ts": ts})
            elif sc == "connect":
                if "AF_INET" in args:
                    port = re.search(r"htons\((\d+)\)", args)
                    ip = re.search(r'inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)"', args)
                    if port and ip:
                        out["connects"].append({"pid": int(pid), "ip": ip.group(1) or ip.group(2), "port": int(port.group(1)),
                                                "result": tail.strip()[:60] or ret, "ts": ts})
                elif "AF_UNIX" in args:
                    sp = re.search(r'sun_path="([^"]+)"', args)
                    if sp and ("docker.sock" in sp.group(1) or "containerd" in sp.group(1)):
                        out["connects"].append({"pid": int(pid), "unix": sp.group(1), "ts": ts})
            elif sc in ("openat", "open", "creat"):
                mp = re.search(r'"([^"]+)"', args)
                if not mp:
                    continue
                p = mp.group(1)
                write = sc == "creat" or bool(re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_APPEND|O_TRUNC", args))
                entry = {"pid": int(pid), "path": p, "ok": ok, "ts": ts}
                if write:
                    out["writes"].append(entry)
                else:
                    out["opens"].append(entry)
            elif sc in ("rename", "renameat", "renameat2", "unlink", "unlinkat", "chmod", "fchmodat", "symlink", "symlinkat"):
                paths = re.findall(r'"([^"]+)"', args)
                if paths:
                    out["writes"].append({"pid": int(pid), "path": paths[-1], "op": sc, "ok": ok, "ts": ts})
            elif sc in ("sendto", "sendmsg"):
                mport = re.search(r"htons\((\d+)\)", args)
                mip = re.search(r'inet_addr\("([^"]+)"\)', args)
                if mport and mip and mip.group(1) not in ("127.0.0.1",):
                    out["sendto"].append({"pid": int(pid), "ip": mip.group(1), "port": int(mport.group(1)), "ts": ts})
    return out


def run_traced(cmd: str, env: dict, cwd: str, timeout: int, log_name: str, use_strace: bool) -> dict:
    log_path = f"{OUT}/{log_name}.strace"
    if use_strace:
        argv = ["strace", "-f", "-qq", "-tt", "-s", "200", "-e", f"trace={STRACE_SYSCALLS}", "-o", log_path,
                "-u", "runner", "--", "/bin/bash", "-c", cmd]
    else:
        argv = ["setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--", "/bin/bash", "-c", cmd]
    t = time.monotonic()
    status = "ok"
    try:
        p = subprocess.run(argv, env=env, cwd=cwd, capture_output=True, timeout=timeout)
        rc = p.returncode
        stdout, stderr = p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, status = -9, "timeout"
        stdout, stderr = e.stdout or b"", e.stderr or b""
        subprocess.run(["pkill", "-9", "-u", "runner"], check=False)
    return {"cmd": cmd, "rc": rc, "status": status, "duration": round(time.monotonic() - t, 2),
            "stdout": stdout.decode("utf-8", "replace")[-4000:], "stderr": stderr.decode("utf-8", "replace")[-4000:],
            "trace": parse_strace(log_path) if use_strace else None}


def strace_works() -> bool:
    try:
        p = subprocess.run(["strace", "-f", "-qq", "-e", "trace=execve", "-o", "/tmp/.st", "-u", "runner", "--", "/bin/true"],
                           capture_output=True, timeout=20)
        return p.returncode == 0 and os.path.exists("/tmp/.st")
    except Exception:
        return False


# ------------------------------------------------------------------------------------- stages
def as_runner(cmd: str, env: dict, cwd: str, timeout: int) -> dict:
    return run_traced(cmd, env, cwd, timeout, "deps", use_strace=False)


def stage_deps(job: dict) -> dict:
    os.makedirs(APP, exist_ok=True)
    os.makedirs(f"{WORK}/wheels", exist_ok=True)
    subprocess.run(["chown", "-R", "1000:1000", APP, f"{WORK}/wheels"], check=False)
    env = {"HOME": HOME, "PATH": "/usr/local/bin:/usr/bin:/bin", "npm_config_cache": f"{HOME}/.npm", "LANG": "C.UTF-8"}
    art = f"{IN}/{job['artifact']}"
    os.chmod(art, 0o644)
    results = []
    if job["ecosystem"] == "npm":
        results.append(as_runner("npm init -y >/dev/null 2>&1; npm install --ignore-scripts --no-audit --no-fund "
                                 f"--loglevel=error {shlex.quote(art)}", env, APP, job.get("deps_timeout", 120)))
    else:
        reqs = [r for r in job.get("requirements", []) if re.match(r"^[A-Za-z0-9._\-\[\],<>=!~ ;\"']+$", r)]
        base = ["setuptools", "wheel"] + job.get("build_requires", [])
        cmd = (f"python3 -m pip download --only-binary=:all: --dest {WORK}/wheels "
               + " ".join(shlex.quote(x) for x in base + reqs))
        results.append(as_runner(cmd + " || true", env, WORK, job.get("deps_timeout", 120)))
        if job["artifact"].endswith(".whl"):
            results.append(as_runner(f"python3 -m pip download --only-binary=:all: --dest {WORK}/wheels {shlex.quote(art)} || true",
                                     env, WORK, 90))
    return {"stage": "deps", "results": [{k: v for k, v in r.items() if k != "trace"} for r in results]}


def stage_detonate(job: dict) -> dict:
    tok = job["honeytokens"]
    plant_honeytokens(tok)
    env = sandbox_env(tok)
    try:
        env.update(setup_tls())
    except Exception as e:
        record({"type": "sinkhole-error", "error": f"tls setup: {e}"})
    start_sinkhole()
    use_strace = strace_works()
    roots = [HOME, "/tmp", APP] if job["ecosystem"] == "npm" else [HOME, "/tmp"]
    before = snapshot(roots)
    phases = []
    art = f"{IN}/{job['artifact']}"
    os.chmod(art, 0o644)
    name = job["name"]
    if job["ecosystem"] == "npm":
        os.makedirs(APP, exist_ok=True)
        if not os.path.isdir(os.path.join(APP, "node_modules", name)):
            # deps stage failed: unpack the tarball directly so its hooks can still run
            target = os.path.join(APP, "node_modules", name)
            os.makedirs(target, exist_ok=True)
            subprocess.run(["tar", "-xzf", art, "-C", target, "--strip-components=1"], check=False)
            if not os.path.exists(os.path.join(APP, "package.json")):
                with open(os.path.join(APP, "package.json"), "w") as fh:
                    json.dump({"name": "vigil-host", "version": "1.0.0", "dependencies": {name: "*"}}, fh)
        subprocess.run(["chown", "-R", "1000:1000", APP], check=False)
        phases.append({"phase": "install", **run_traced(
            f"npm rebuild {shlex.quote(name)} --foreground-scripts --loglevel=error", env, APP, job.get("install_timeout", 90),
            "install", use_strace)})
        phases.append({"phase": "import", **run_traced(
            f"node -e {shlex.quote('/*vigil-harness*/try{require(' + json.dumps(name) + ')}catch(e){console.error(String(e).slice(0,300))}')}",
            env, APP, job.get("import_timeout", 25), "import", use_strace)})
    else:
        subprocess.run(["chown", "-R", "1000:1000", WORK + "/wheels"], check=False)
        os.makedirs(f"{WORK}/venv", exist_ok=True)
        subprocess.run(["chown", "-R", "1000:1000", f"{WORK}/venv"], check=False)
        subprocess.run(["setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--", "python3", "-m", "venv",
                        f"{WORK}/venv"], env=env, check=False, capture_output=True)
        pip = f"{WORK}/venv/bin/pip"
        cmd = (f"{pip} install --no-index --find-links {WORK}/wheels {shlex.quote(art)} || "
               f"{pip} install --no-index --no-deps --find-links {WORK}/wheels {shlex.quote(art)}")
        phases.append({"phase": "install", **run_traced(cmd, env, WORK, job.get("install_timeout", 120), "install", use_strace)})
        mods = job.get("modules") or [re.sub(r"[-.]", "_", name).lower()]
        imp = "; ".join(f"exec('try:\\n import {m}\\nexcept Exception as e: print(e)')" for m in mods[:5]
                        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", m))
        phases.append({"phase": "import", **run_traced(f"{WORK}/venv/bin/python -c {shlex.quote('#vigil-harness' + chr(10) + (imp or 'pass'))}",
                                                       env, WORK, job.get("import_timeout", 25), "import", use_strace)})
    time.sleep(1.0)  # let late beacons arrive
    after = snapshot(roots)
    return {"stage": "detonate", "strace": use_strace, "phases": phases, "fs_changes": fs_diff(before, after)[:2000],
            "sinkhole": EVENTS, "hostname": socket.gethostname()}


def main() -> int:
    stage = sys.argv[1] if len(sys.argv) > 1 else "detonate"
    os.makedirs(OUT, exist_ok=True)
    os.chmod(OUT, 0o700)
    with open(f"{IN}/job.json") as fh:
        job = json.load(fh)
    os.chmod(f"{IN}/job.json", 0o600)
    try:
        report = stage_deps(job) if stage == "deps" else stage_detonate(job)
        report["ok"] = True
    except Exception as e:
        import traceback
        report = {"stage": stage, "ok": False, "error": f"{e}", "traceback": traceback.format_exc()[-3000:]}
    report["elapsed"] = now()
    with open(f"{OUT}/report-{stage}.json", "w") as fh:
        json.dump(report, fh)
    return 0


if __name__ == "__main__":
    sys.exit(main())
