"""Vigil HTTP API and web UI.

Scans run as background jobs; clients follow progress over Server-Sent Events
(`GET /api/jobs/{id}/events`) and fetch the finished result from `/api/results/{id}`.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__, project as project_mod, reports, store
from ..analysis import names
from ..config import REPO_ROOT, settings
from ..diff import diff_versions
from ..models import ScanResult
from ..registry import http
from ..scanner import STAGE_LABELS, STAGES, PackageNotFound, scan_package, scan_upload

log = logging.getLogger("vigil.server")
WEB_DIST = Path(__file__).resolve().parent.parent / "web"  # packaged UI
if not (WEB_DIST / "index.html").exists():
    WEB_DIST = REPO_ROOT / "web" / "dist"
NPM_NAME = re.compile(r"^(@[a-z0-9][\w.~-]*/)?[a-zA-Z0-9][\w.~-]*$")
PYPI_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
VERSION_RE = re.compile(r"^[\w.+~^<>=!*, |-]{1,100}$")
MAX_PROJECT_BYTES = 20 * 1024 * 1024

app = FastAPI(title="Vigil", version=__version__, description="Supply-chain attack detector for npm and PyPI",
              docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
if settings.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["GET", "POST", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if not request.url.path.startswith("/api/docs"):
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                "script-src 'self'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; "
                                "base-uri 'none'; form-action 'self'")
    return resp


def require_token(request: Request) -> None:
    if not settings.api_token:
        return
    supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip() or \
        request.query_params.get("token", "")  # EventSource cannot set headers
    if not hmac.compare_digest(supplied.encode(), settings.api_token.encode()):
        raise HTTPException(401, "A valid API token is required (Authorization: Bearer <token>).")


# ------------------------------------------------------------------------------------------------ jobs
class Job:
    def __init__(self, kind: str, label: str) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.label = label
        self.status: Literal["queued", "running", "done", "error"] = "queued"
        self.events: list[dict] = []
        self.error: str | None = None
        self.created = time.time()
        self.subscribers: set[asyncio.Queue] = set()
        self.task: asyncio.Task | None = None

    async def emit(self, ev: dict) -> None:
        self.events.append(ev)
        if len(self.events) > 2000:
            del self.events[100:600]  # keep the start and the tail
        for q in list(self.subscribers):
            q.put_nowait(ev)

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "label": self.label, "status": self.status, "error": self.error,
                "events": self.events[-400:], "created": self.created}


JOBS: OrderedDict[str, Job] = OrderedDict()
SLOTS = asyncio.Semaphore(settings.max_concurrent_scans)


def _new_job(kind: str, label: str) -> Job:
    job = Job(kind, label)
    JOBS[job.id] = job
    while len(JOBS) > 300:
        old_id, old = next(iter(JOBS.items()))
        if old.status in ("done", "error"):
            JOBS.pop(old_id)
        else:
            break
    return job


def _run(job: Job, coro_factory) -> None:
    async def runner() -> None:
        await job.emit({"type": "queued", "message": "Waiting for a free scanner slot" if SLOTS.locked() else "Starting"})
        async with SLOTS:
            job.status = "running"
            try:
                res, extra = await coro_factory(job)
                store.save(res, extra)
                job.status = "done"
                await job.emit({"type": "done", "result_id": res.id, "kind": res.kind, "verdict": getattr(res, "verdict", None)})
            except PackageNotFound as e:
                job.status, job.error = "error", str(e)
                await job.emit({"type": "error", "message": str(e), "code": "not_found"})
            except (ValueError, http.RegistryError) as e:
                job.status, job.error = "error", str(e)
                await job.emit({"type": "error", "message": str(e)})
            except Exception as e:  # pragma: no cover
                log.exception("job %s failed", job.id)
                job.status, job.error = "error", f"Internal error: {type(e).__name__}"
                await job.emit({"type": "error", "message": job.error})
    job.task = asyncio.create_task(runner())


project_mod._DEEP_SINK = lambda r: store.save(r)


# ------------------------------------------------------------------------------------------------ models
class ScanRequest(BaseModel):
    ecosystem: Literal["npm", "pypi"]
    name: str = Field(min_length=1, max_length=214)
    version: str | None = Field(default=None, max_length=100)
    dynamic: bool = False
    deps: bool = True
    fresh: bool = False


class DiffRequest(BaseModel):
    ecosystem: Literal["npm", "pypi"]
    name: str = Field(min_length=1, max_length=214)
    from_version: str | None = Field(default=None, max_length=100)
    to_version: str | None = Field(default=None, max_length=100)


class ProjectFile(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    text: str


class ProjectRequest(BaseModel):
    files: list[ProjectFile] = Field(min_length=1, max_length=20)
    deep: int = Field(default=10, ge=0, le=40)
    cooldown_days: int = Field(default=7, ge=0, le=90)
    name: str | None = Field(default=None, max_length=200)


def _check_name(eco: str, name: str, version: str | None) -> tuple[str, str | None]:
    name = name.strip()
    version = version.strip() if version else None
    if eco == "npm" and not NPM_NAME.match(name) or eco == "pypi" and not PYPI_NAME.match(name):
        raise HTTPException(422, f"'{name}' is not a valid {eco} package name.")
    if version and not VERSION_RE.match(version):
        raise HTTPException(422, "Invalid version or range.")
    return name, version


# ------------------------------------------------------------------------------------------------ routes
@app.get("/api/health")
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.get("/api/system")
async def system() -> dict:
    from ..analysis.dynamic import sandbox
    try:
        sb = await asyncio.wait_for(sandbox.status(), 30)
    except Exception as e:
        sb = {"available": False, "message": f"Sandbox check failed: {e}"}
    return {"version": __version__, "sandbox": sb, "auth_required": bool(settings.api_token), "offline": settings.offline,
            "stats": store.stats(), "stages": [{"id": s, "label": STAGE_LABELS[s]} for s in STAGES],
            "project_stages": [{"id": s, "label": project_mod.PROJECT_STAGE_LABELS[s]} for s in project_mod.PROJECT_STAGES],
            "limits": {"max_artifact_mb": settings.max_artifact_mb, "max_project_deps": settings.max_project_deps,
                       "concurrent_scans": settings.max_concurrent_scans},
            "internal_scopes": len(settings.internal_scopes)}


@app.post("/api/scan", dependencies=[Depends(require_token)])
async def start_scan(req: ScanRequest) -> dict:
    name, version = _check_name(req.ecosystem, req.name, req.version)
    if not req.fresh and version and re.fullmatch(r"[\w.+-]+", version):
        cached = store.latest_for(req.ecosystem, name if req.ecosystem == "npm" else name.lower(), version, 3600)
        if cached and (not req.dynamic or cached.dynamic.status == "completed"):
            return {"job_id": None, "result_id": cached.id, "cached": True}
    job = _new_job("package", f"{req.ecosystem}/{name}" + (f"@{version}" if version else ""))

    async def work(j: Job):
        r = await scan_package(req.ecosystem, name, version, dynamic=req.dynamic, deps=req.deps, progress=j.emit, scan_id=j.id)
        return r, None
    _run(job, work)
    return {"job_id": job.id}


@app.post("/api/upload", dependencies=[Depends(require_token)])
async def upload(file: UploadFile = File(...), ecosystem: Literal["npm", "pypi"] = Form(...), dynamic: bool = Form(False)) -> dict:
    limit = settings.max_artifact_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File is larger than {settings.max_artifact_mb} MB.")
    fname = re.sub(r"[^\w.@+-]", "_", (file.filename or "upload.tgz"))[-150:]
    if not re.search(r"\.(tgz|tar\.gz|whl|zip|tar\.bz2)$", fname, re.I):
        raise HTTPException(422, "Upload an npm .tgz, a Python .whl, or a source .tar.gz / .zip.")
    job = _new_job("package", f"upload {fname}")

    async def work(j: Job):
        r = await scan_upload(ecosystem, fname, data, dynamic=dynamic, progress=j.emit, scan_id=j.id)
        return r, None
    _run(job, work)
    return {"job_id": job.id}


@app.post("/api/project", dependencies=[Depends(require_token)])
async def start_project(req: ProjectRequest) -> dict:
    total = sum(len(f.text) for f in req.files)
    if total > MAX_PROJECT_BYTES:
        raise HTTPException(413, "Lockfiles are larger than 20 MB in total.")
    files = [(re.sub(r"[^\w./@+-]", "_", f.name)[-200:], f.text) for f in req.files]
    job = _new_job("project", req.name or ", ".join(f for f, _ in files)[:80])

    async def work(j: Job):
        r = await project_mod.scan_project(files, deep=req.deep, progress=j.emit, scan_id=j.id, name=req.name,
                                           cooldown_days=req.cooldown_days)
        texts = {f: t for f, t in files if len(t) < 2_000_000}
        return r, {"lockfiles": texts}
    _run(job, work)
    return {"job_id": job.id}


@app.post("/api/project/upload", dependencies=[Depends(require_token)])
async def project_upload(files: list[UploadFile] = File(...), deep: int = Form(10)) -> dict:
    items, total = [], 0
    for f in files[:20]:
        data = await f.read(MAX_PROJECT_BYTES + 1)
        total += len(data)
        if total > MAX_PROJECT_BYTES:
            raise HTTPException(413, "Lockfiles are larger than 20 MB in total.")
        items.append(ProjectFile(name=f.filename or "lockfile", text=data.decode("utf-8", errors="replace")))
    return await start_project(ProjectRequest(files=items, deep=max(0, min(deep, 40))))


@app.post("/api/diff", dependencies=[Depends(require_token)])
async def start_diff(req: DiffRequest) -> dict:
    name, _ = _check_name(req.ecosystem, req.name, None)
    for v in (req.from_version, req.to_version):
        if v and not VERSION_RE.match(v):
            raise HTTPException(422, "Invalid version.")
    job = _new_job("diff", f"{req.ecosystem}/{name} {req.from_version or 'previous'} -> {req.to_version or 'latest'}")

    async def work(j: Job):
        r = await diff_versions(req.ecosystem, name, req.from_version, req.to_version, progress=j.emit, scan_id=j.id)
        return r, None
    _run(job, work)
    return {"job_id": job.id}


@app.get("/api/jobs/{job_id}", dependencies=[Depends(require_token)])
async def job_status(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if not job:
        if store.get(job_id):
            return {"id": job_id, "status": "done", "events": [{"type": "done", "result_id": job_id}]}
        raise HTTPException(404, "Unknown job.")
    return job.public()


@app.get("/api/jobs/{job_id}/events", dependencies=[Depends(require_token)])
async def job_events(job_id: str, request: Request):
    job = JOBS.get(job_id)
    if not job:
        if store.get(job_id):
            async def done_only():
                yield f"data: {json.dumps({'type': 'done', 'result_id': job_id})}\n\n"
            return StreamingResponse(done_only(), media_type="text/event-stream")
        raise HTTPException(404, "Unknown job.")

    async def stream():
        q: asyncio.Queue = asyncio.Queue()
        job.subscribers.add(q)
        try:
            for ev in list(job.events):
                yield f"data: {json.dumps(ev, default=str)}\n\n"
            if job.status in ("done", "error"):
                return
            while True:
                if await request.is_disconnected():
                    return
                try:
                    ev = await asyncio.wait_for(q.get(), 15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield f"data: {json.dumps(ev, default=str)}\n\n"
                if ev.get("type") in ("done", "error"):
                    return
        finally:
            job.subscribers.discard(q)
    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/results/{result_id}", dependencies=[Depends(require_token)])
async def result(result_id: str) -> Response:
    got = store.get(result_id)
    if not got:
        raise HTTPException(404, "Unknown result.")
    return Response(got[0].model_dump_json(), media_type="application/json")


@app.get("/api/results/{result_id}/export", dependencies=[Depends(require_token)])
async def export(result_id: str, format: str = "cyclonedx") -> Response:
    got = store.get(result_id)
    if not got:
        raise HTTPException(404, "Unknown result.")
    res, extra = got
    if res.kind == "diff" and format not in ("md", "markdown", "json"):
        raise HTTPException(422, "Diffs export as md or json.")
    try:
        body, media, fname = reports.render(res, format, (extra or {}).get("lockfiles"))
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.delete("/api/results/{result_id}", dependencies=[Depends(require_token)])
async def delete_result(result_id: str) -> dict:
    return {"deleted": store.delete(result_id)}


@app.get("/api/history", dependencies=[Depends(require_token)])
async def history(limit: int = 100, kind: str | None = None, q: str | None = None) -> list[dict]:
    return store.history(limit, kind, q)


@app.get("/api/suggest")
async def suggest(ecosystem: Literal["npm", "pypi"], q: str, limit: int = 8) -> list[dict]:
    q = q.strip().lower()
    if not q or len(q) > 100:
        return []
    downloads, rank, pool = names.popular(ecosystem)
    starts = [n for n in pool if n.startswith(q)][:limit]
    if len(starts) < limit:
        starts += [n for n in pool if q in n and n not in starts][:limit - len(starts)]
    return [{"name": n, "rank": rank.get(n)} for n in starts[:limit]]


@app.get("/api/eval")
async def evaluation() -> Response:
    path = REPO_ROOT / "eval" / "results" / "latest.json"
    if not path.exists():
        return JSONResponse({"available": False})
    return Response(path.read_text(encoding="utf-8"), media_type="application/json")


@app.post("/api/sandbox/build", dependencies=[Depends(require_token)])
async def sandbox_build() -> dict:
    from ..analysis.dynamic import sandbox
    ok, log_tail = await sandbox.build_image()
    return {"ok": ok, "log": log_tail[-2000:]}


@app.on_event("shutdown")
async def _shutdown() -> None:
    await http.close()


# ------------------------------------------------------------------------------------------------ web UI
if WEB_DIST.exists():
    app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets", check_dir=False), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> Response:
        if path.startswith("api/"):
            raise HTTPException(404)
        f = (WEB_DIST / path).resolve()
        if path and f.is_file() and WEB_DIST.resolve() in f.parents:
            return FileResponse(f)
        return FileResponse(WEB_DIST / "index.html", headers={"Cache-Control": "no-cache"})
