"""Vigil command line.

  vigil scan express            vigil scan pypi:requests==2.32.3 --dynamic
  vigil project                 (finds lockfiles in the current folder)
  vigil diff npm:event-stream --from 3.3.4 --to 3.3.6
  vigil serve                   (web UI on http://127.0.0.1:8000)
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich",
                  help="[bold]Vigil[/] — catch malicious npm and PyPI packages before they run.")
sandbox_app = typer.Typer(help="Manage the gVisor detonation sandbox.", no_args_is_help=True)
app.add_typer(sandbox_app, name="sandbox")
con = Console(stderr=True)
out = Console()
COLORS = {"malicious": "bold white on red", "suspicious": "bold black on dark_orange", "low": "bold black on yellow",
          "clean": "bold black on green"}
SEV_COLORS = {"critical": "red", "high": "dark_orange", "medium": "yellow", "low": "cyan", "info": "dim"}
ORDER = ["clean", "low", "suspicious", "malicious"]
LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Pipfile.lock", "requirements.txt", "requirements-dev.txt", "pyproject.toml", "package.json"]


def parse_spec(spec: str, eco: str | None) -> tuple[str, str, str | None]:
    s = spec.strip()
    m = re.match(r"^(npm|pypi|pip|py)[:/](.+)$", s, re.I)
    if m:
        eco, s = ("npm" if m.group(1).lower() == "npm" else "pypi"), m.group(2)
    version = None
    if "==" in s:
        s, version = s.split("==", 1)
        eco = eco or "pypi"
    elif "@" in s[1:]:
        i = s.rfind("@")
        s, version = s[:i], s[i + 1:]
    if not eco:
        from .analysis import names
        n = s.lower()
        in_npm, in_py = n in names.popular("npm")[1], re.sub(r"[-_.]+", "-", n) in names.popular("pypi")[1]
        eco = "pypi" if in_py and not in_npm else "npm"
        if in_py and in_npm:
            con.print(f"[dim]'{s}' exists on npm and PyPI; scanning npm (use pypi:{s} for PyPI).[/]")
    return eco, s, version or None


def _progress_printer(stage_labels: dict[str, str]):
    async def progress(ev: dict) -> None:
        if ev.get("type") == "stage":
            st = ev.get("status")
            label = stage_labels.get(ev.get("stage", ""), ev.get("stage", ""))
            icon = {"running": "[cyan]…[/]", "done": "[green]✓[/]", "skipped": "[dim]–[/]", "error": "[red]✗[/]"}.get(st, " ")
            if st != "running":
                con.print(f"  {icon} {label:<28} [dim]{ev.get('message', '')[:100]}[/]")
        elif ev.get("type") == "log" and ev.get("level") == "warn":
            con.print(f"      [yellow]![/] [dim]{ev.get('message', '')[:140]}[/]")
    return progress


def _verdict_panel(title: str, verdict: str, score: int, headline: str, story: list[str], recommendation: str) -> Panel:
    t = Text()
    t.append(f" {verdict.upper()} ", style=COLORS[verdict])
    t.append(f"  risk {score}/100\n\n", style="bold")
    t.append(headline + "\n", style="bold")
    for s in story[:10]:
        t.append(f"\n • {s}")
    if recommendation:
        t.append("\n\n→ ", style="bold cyan")
        t.append(recommendation)
    return Panel(t, title=f"[bold]{title}[/]", border_style={"malicious": "red", "suspicious": "dark_orange", "low": "yellow"}.get(verdict, "green"))


def _write_exports(res, sarif: Optional[Path], sbom: Optional[Path], sbom_format: str, md: Optional[Path],
                   json_out: Optional[Path], lock_texts: dict | None = None) -> None:
    from . import reports
    for path, fmt in ((sarif, "sarif"), (sbom, sbom_format), (md, "md"), (json_out, "json")):
        if path:
            body, _, _ = reports.render(res, fmt, lock_texts)
            path.write_text(body, encoding="utf-8")
            con.print(f"  [dim]wrote {fmt} → {path}[/]")


def _exit(verdict: str, fail_on: str) -> None:
    if fail_on != "never" and ORDER.index(verdict) >= ORDER.index(fail_on):
        raise typer.Exit(1)


@app.command()
def scan(spec: str = typer.Argument(..., help="Package, e.g. express, express@4.18.2, pypi:requests==2.32.3"),
         eco: Optional[str] = typer.Option(None, "--eco", "-e", help="npm or pypi (guessed if omitted)"),
         dynamic: bool = typer.Option(False, "--dynamic", "-d", help="Also detonate it in the gVisor sandbox"),
         deps: bool = typer.Option(True, "--deps/--no-deps", help="Resolve and check the dependency tree"),
         file: Optional[Path] = typer.Option(None, "--file", "-f", help="Scan a local .tgz/.whl/.tar.gz instead"),
         json_flag: bool = typer.Option(False, "--json", help="Print the full JSON result to stdout"),
         sarif: Optional[Path] = typer.Option(None, help="Write SARIF to this file"),
         sbom: Optional[Path] = typer.Option(None, help="Write an SBOM to this file"),
         sbom_format: str = typer.Option("cyclonedx", help="cyclonedx or spdx"),
         md: Optional[Path] = typer.Option(None, help="Write a Markdown report"),
         fail_on: str = typer.Option("malicious", help="Exit 1 at this verdict or worse: malicious|suspicious|low|never")) -> None:
    """Scan one package."""
    from .scanner import STAGE_LABELS, PackageNotFound, scan_package, scan_upload
    ecosystem, name, version = parse_spec(spec, eco and eco.lower())
    con.print(f"[bold]Vigil {__version__}[/] scanning [cyan]{ecosystem}/{name}{'@' + version if version else ''}[/]"
              + (" [magenta](with sandbox)[/]" if dynamic else ""))

    async def go():
        from .registry import http
        try:
            if file:
                return await scan_upload(ecosystem, file.name, file.read_bytes(), dynamic=dynamic, progress=_progress_printer(STAGE_LABELS))
            return await scan_package(ecosystem, name, version, dynamic=dynamic, deps=deps, progress=_progress_printer(STAGE_LABELS))
        finally:
            await http.close()
    try:
        res = asyncio.run(go())
    except PackageNotFound as e:
        con.print(f"[red]{e}[/]")
        raise typer.Exit(2)
    except Exception as e:
        con.print(f"[red]Scan failed:[/] {e}")
        raise typer.Exit(2)
    if json_flag:
        out.print_json(res.model_dump_json())
    else:
        out.print(_verdict_panel(f"{res.name}@{res.version} ({res.ecosystem})", res.verdict, res.score, res.headline, res.story, res.recommendation))
        fs = [f for f in res.findings if f.severity.rank >= 1]
        if fs:
            t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
            t.add_column("sev")
            t.add_column("finding")
            t.add_column("where", overflow="fold")
            for f in sorted(fs, key=lambda f: -f.severity.rank)[:25]:
                where = (f.file or f.context or "") + (f":{f.line}" if f.line else "")
                tgt = f.evidence.get("target")
                t.add_row(Text(f.severity.value, style=SEV_COLORS[f.severity.value]), f.title + (f" [dim]({str(tgt)[:60]})[/]" if tgt else ""), where[-70:])
            out.print(t)
        p = res.provenance
        out.print(f"[bold]Provenance:[/] {p.status}" + (f" · SLSA L{p.slsa_level}" if p.slsa_level else "") + (f" · {p.summary}" if p.summary else ""))
        if res.dynamic.status not in ("skipped",):
            out.print(f"[bold]Sandbox:[/] {res.dynamic.status} · {res.dynamic.message}")
        for w in res.warnings:
            out.print(f"[yellow]note:[/] {w}")
    _write_exports(res, sarif, sbom, sbom_format, md, None)
    _exit(res.verdict, fail_on)


@app.command()
def project(paths: list[Path] = typer.Argument(None, help="Lockfiles/manifests or a folder (default: current folder)"),
            deep: int = typer.Option(10, help="How many risky packages to analyse in full"),
            cooldown: int = typer.Option(7, help="Flag versions released within this many days"),
            json_flag: bool = typer.Option(False, "--json"),
            sarif: Optional[Path] = typer.Option(None), sbom: Optional[Path] = typer.Option(None),
            sbom_format: str = typer.Option("cyclonedx"), md: Optional[Path] = typer.Option(None),
            fail_on: str = typer.Option("malicious")) -> None:
    """Scan every dependency of a project from its lockfiles."""
    from .project import PROJECT_STAGE_LABELS, scan_project
    paths = paths or [Path.cwd()]
    files: list[tuple[str, str]] = []
    for p in paths:
        if p.is_dir():
            found = [p / n for n in LOCKFILES if (p / n).is_file()]
            # a lockfile makes the matching manifest redundant
            names_ = {f.name for f in found}
            if names_ & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"}:
                found = [f for f in found if f.name != "package.json"]
            if names_ & {"poetry.lock", "uv.lock", "Pipfile.lock"}:
                found = [f for f in found if f.name not in ("pyproject.toml",)]
            files += [(str(f.relative_to(p)) if f.is_relative_to(p) else f.name, f.read_text(encoding="utf-8", errors="replace")) for f in found]
        elif p.is_file():
            files.append((p.name, p.read_text(encoding="utf-8", errors="replace")))
        else:
            con.print(f"[red]{p} not found[/]")
            raise typer.Exit(2)
    if not files:
        con.print("[red]No lockfiles or manifests found.[/] Looked for: " + ", ".join(LOCKFILES))
        raise typer.Exit(2)
    con.print(f"[bold]Vigil {__version__}[/] scanning project files: [cyan]{', '.join(f for f, _ in files)}[/]")

    async def go():
        from .registry import http
        try:
            return await scan_project(files, deep=deep, cooldown_days=cooldown, progress=_progress_printer(PROJECT_STAGE_LABELS))
        finally:
            await http.close()
    res = asyncio.run(go())
    if json_flag:
        out.print_json(res.model_dump_json())
    else:
        out.print(_verdict_panel(res.name, res.verdict, res.score, res.headline, res.story, res.recommendation))
        flagged = [d for d in res.deps if d.verdict != "clean"]
        if flagged:
            t = Table(box=None, header_style="bold")
            for c in ("verdict", "package", "why"):
                t.add_column(c, overflow="fold")
            for d in flagged[:40]:
                t.add_row(Text(f"{d.verdict} {d.score}", style=COLORS[d.verdict]), f"{d.name}@{d.version}" + (" [dim](direct)[/]" if d.direct else ""),
                          "; ".join(d.reasons[:2])[:160])
            out.print(t)
        for w in res.warnings:
            out.print(f"[yellow]note:[/] {w}")
    _write_exports(res, sarif, sbom, sbom_format, md, None, dict(files))
    _exit(res.verdict, fail_on)


@app.command()
def diff(spec: str = typer.Argument(..., help="Package, e.g. npm:event-stream"),
         from_version: Optional[str] = typer.Option(None, "--from", help="Older version (default: the release before --to)"),
         to_version: Optional[str] = typer.Option(None, "--to", help="Newer version (default: latest)"),
         eco: Optional[str] = typer.Option(None, "--eco", "-e"),
         patches: bool = typer.Option(False, "--patches", help="Print the code diff of risky files"),
         md: Optional[Path] = typer.Option(None)) -> None:
    """Show what changed between two releases, and whether the change is risky."""
    from .diff import diff_versions
    ecosystem, name, v = parse_spec(spec, eco)
    to_version = to_version or v

    async def go():
        from .registry import http
        try:
            return await diff_versions(ecosystem, name, from_version, to_version)
        finally:
            await http.close()
    try:
        res = asyncio.run(go())
    except Exception as e:
        con.print(f"[red]Diff failed:[/] {e}")
        raise typer.Exit(2)
    out.print(_verdict_panel(f"{res.name} {res.from_version} → {res.to_version}", res.verdict, res.score_to, res.headline, res.summary, ""))
    for c in res.files[:30]:
        style = "red" if c.flagged else {"added": "green", "removed": "red", "modified": "yellow"}[c.change]
        out.print(f"  [{style}]{c.change:8}[/] {c.path} [dim]+{c.added_lines}/-{c.removed_lines} {c.context or ''}[/]")
        if patches and c.patch and (c.flagged or c.context in ("install", "startup")):
            out.print(c.patch[:4000], markup=False, highlight=False)
    if md:
        from . import reports
        md.write_text(reports.markdown(res), encoding="utf-8")


@app.command()
def sbom(spec: str = typer.Argument(..., help="A package (npm:express) or a lockfile path"),
         format: str = typer.Option("cyclonedx", "--format", help="cyclonedx or spdx"),
         output: Optional[Path] = typer.Option(None, "-o", help="Write to a file instead of stdout")) -> None:
    """Generate a CycloneDX or SPDX SBOM (with Vigil verdicts and provenance)."""
    from . import reports
    from .project import scan_project
    from .scanner import scan_package

    async def go():
        from .registry import http
        try:
            p = Path(spec)
            if p.exists():
                files = [(f.name, f.read_text(encoding="utf-8", errors="replace")) for f in ([p] if p.is_file() else
                                                                                          [p / n for n in LOCKFILES if (p / n).is_file()])]
                return await scan_project(files, deep=0)
            e, n, v = parse_spec(spec, None)
            return await scan_package(e, n, v)
        finally:
            await http.close()
    res = asyncio.run(go())
    body, _, _ = reports.render(res, format)
    if output:
        output.write_text(body, encoding="utf-8")
        con.print(f"wrote {format} SBOM → {output}")
    else:
        sys.stdout.write(body + "\n")


@app.command()
def serve(host: str = typer.Option("127.0.0.1", help="Use 0.0.0.0 only behind auth (set VIGIL_API_TOKEN)"),
          port: int = typer.Option(8000), reload: bool = typer.Option(False)) -> None:
    """Start the web UI and API."""
    import os
    import uvicorn
    if host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("VIGIL_API_TOKEN"):
        con.print("[yellow]Warning:[/] listening on a public interface without VIGIL_API_TOKEN; anyone who can reach "
                  "this port can start scans.")
    con.print(f"[bold]Vigil {__version__}[/] → [link=http://{host}:{port}]http://{'localhost' if host in ('0.0.0.0', '127.0.0.1') else host}:{port}[/link]")
    uvicorn.run("vigil.server.app:app", host=host, port=port, reload=reload, log_level="info", proxy_headers=True)


@sandbox_app.command("check")
def sandbox_check() -> None:
    """Is Docker + gVisor available, and is the image built?"""
    from .analysis.dynamic import sandbox
    st = asyncio.run(sandbox.status(refresh=True))
    out.print_json(json.dumps(st))
    raise typer.Exit(0 if st.get("available") and st.get("image_ready") else 1)


@sandbox_app.command("build")
def sandbox_build() -> None:
    """Build the detonation image."""
    from .analysis.dynamic import sandbox
    con.print("Building the sandbox image (first build takes a minute)…")
    ok, log = asyncio.run(sandbox.build_image())
    con.print("[green]Sandbox image ready.[/]" if ok else f"[red]Build failed:[/]\n{log}")
    raise typer.Exit(0 if ok else 1)


@app.command("eval")
def eval_cmd(malicious: Optional[Path] = typer.Option(None, help="Folder of password-protected malware sample zips "
                                                                  "(<npm|pypi>/<name>/<version>/*.zip, password 'infected')"),
             benign: int = typer.Option(100, help="How many top packages per ecosystem to use as the benign set"),
             benign_skip: int = typer.Option(0, help="Skip this many of the most popular first (for a fresh held-out set)"),
             limit: Optional[int] = typer.Option(None, help="At most this many malicious samples per ecosystem"),
             concurrency: int = typer.Option(4),
             timeout: float = typer.Option(180, help="Seconds per package before it counts as an error"),
             out_path: Path = typer.Option(Path("eval/results/latest.json"), "--out"),
             cache: Path = typer.Option(Path("eval/results/cache.jsonl"), help="Per-package results; reruns resume from it"),
             source: list[str] = typer.Option([], help="Describe where the samples came from (shown in the report)")) -> None:
    """Measure precision and recall on known-malicious and popular benign packages."""
    from .evaluation import run_eval
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

    with Progress(TextColumn("[bold]{task.description}"), BarColumn(), MofNCompleteColumn(), TimeElapsedColumn(),
                  TextColumn("{task.fields[last]}"), console=con) as bar:
        task = bar.add_task("Evaluating", total=None, last="")

        def tick(done: int, total: int, s) -> None:
            mark = "[red]err[/]" if s.error else f"{s.score:>3}"
            bar.update(task, completed=done, total=total, last=f"{mark} {'MAL' if s.label else 'ok '} {s.ecosystem}:{s.name}"[:70])

        res = asyncio.run(run_eval(malicious_dir=malicious, benign_per_eco=benign, malicious_per_eco=limit, timeout=timeout,
                                   concurrency=concurrency, cache_path=cache, progress=tick, benign_skip=benign_skip,
                                   sources_note=source or (["DataDog malicious-software-packages-dataset"] if malicious else [])
                                   + [f"{'top' if not benign_skip else f'popularity ranks {benign_skip + 1}-{benign_skip + benign} of the'} {benign if not benign_skip else 'most-downloaded'} packages per ecosystem (benign)"]))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    o = res["overall"]
    t = Table(title=f"{res['config']} · threshold {res['threshold']}")
    for c in ("", "precision", "recall", "F1", "TP", "FP", "FN", "TN"):
        t.add_column(c, justify="right" if c else "left")
    rows = [("overall", o)] + list(res["by_ecosystem"].items()) + list(res["by_split"].items())
    for k, m in rows:
        t.add_row(k, f"{m['precision']:.1%}", f"{m['recall']:.1%}", f"{m['f1']:.1%}", str(m["tp"]), str(m["fp"]), str(m["fn"]), str(m["tn"]))
    out.print(t)
    a = Table(title="Ablations")
    for c in ("configuration", "precision", "recall", "F1"):
        a.add_column(c)
    for r in res["ablations"]:
        a.add_row(r["name"], f"{r['precision']:.1%}", f"{r['recall']:.1%}", f"{r['f1']:.1%}")
    out.print(a)
    con.print(f"Saved {out_path} ({res['dataset']['malicious']} malicious, {res['dataset']['benign']} benign, "
              f"{res['dataset']['errors']} errors)")


@app.command()
def version() -> None:
    """Print the version."""
    out.print(__version__)


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
