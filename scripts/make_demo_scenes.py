"""Build the home page's terminal demo from REAL scans (no invented output).

    python -I scripts/make_demo_scenes.py

1. a real package on npm that squats on a popular name (registry lookup)
2. a real worm sample from the DataDog malicious-packages dataset (read in memory, never written out or run)
3. Vigil's own web/package-lock.json, scanned as a project

Writes web/src/data/demo-scenes.json; the page replays exactly these lines.
"""
from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from vigil.evaluation import read_sample  # noqa: E402
from vigil.project import scan_project  # noqa: E402
from vigil.scanner import scan_package, scan_upload  # noqa: E402

SEV = {"critical": "bad", "high": "bad", "medium": "wn", "low": "dm", "info": "dm"}


def verdict_lines(score: int, verdict: str, recommendation: str) -> list[dict]:
    c = {"malicious": "bad", "suspicious": "wn"}.get(verdict, "ok")
    out = [{"t": ""}, {"t": f"  {verdict.upper()}  {score}/100", "c": c, "wait": 450}]
    if recommendation:
        first = recommendation.split(". ")[0].rstrip(".") + "."
        out.append({"t": "  " + first[:110], "c": "ok" if verdict in ("clean", "low") else "dm"})
    return out


def finding_lines(findings, n: int = 4) -> list[dict]:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    seen, out = set(), []
    for f in sorted(findings, key=lambda f: (-order[f.severity.value], -f.confidence)):
        key = (f.rule, f.context)
        if key in seen:
            continue
        seen.add(key)
        tgt = f.evidence.get("target")
        out.append({"t": f"! {f.title}" + (f" ({tgt})" if tgt and len(str(tgt)) < 40 else "") + f" · {f.context}",
                    "c": SEV[f.severity.value]})
        if len(out) >= n:
            break
    return out


async def main() -> None:
    scenes = []

    r = await scan_package("npm", "lodahs", None, deps=False)
    scenes.append({"title": "a real squat on npm", "source": "npm registry, live",
                   "lines": [{"t": "vigil scan npm:lodahs", "type": True, "c": "p"},
                             {"t": f"✓ resolved {r.name}@{r.version}", "c": "dm"}]
                   + finding_lines(r.findings, 3) + verdict_lines(r.score, r.verdict, r.recommendation)})

    man = json.loads((ROOT / "eval/data/malicious/manifest.json").read_text(encoding="utf-8"))
    m = next(x for x in man if x["name"] == "url-encode-decode")
    fname, data = read_sample(ROOT / "eval/data/malicious" / m["file"])
    r = await scan_upload("npm", f"{m['name']}-{m['version']}.tgz", data)
    hooks = ", ".join(f"{k}: {v}" for k, v in (r.meta.scripts if r.meta else {}).items() if "install" in k)[:80]
    scenes.append({"title": "a real worm sample (DataDog dataset)", "source": f"DataDog dataset · {m['source']}",
                   "lines": [{"t": f"vigil scan --file {m['name']}-{m['version']}.tgz", "type": True, "c": "p"},
                             {"t": f"✓ {len(data) // 1024:,} KB archive read in memory · not executed", "c": "dm"}]
                   + ([{"t": f"✓ install hook  {hooks}", "c": "dm"}] if hooks else [])
                   + finding_lines(r.findings, 4)
                   + verdict_lines(r.score, r.verdict, r.recommendation)})

    lock = (ROOT / "web/package-lock.json").read_text(encoding="utf-8")
    p = await scan_project([("package-lock.json", lock)], deep=5)
    top = sorted(p.deps, key=lambda d: -d.score)[:2]
    scenes.append({"title": "checking a whole project (Vigil's own lockfile)", "source": "web/package-lock.json",
                   "lines": [{"t": "vigil project web/ --fail-on suspicious", "type": True, "c": "p"},
                             {"t": f"✓ package-lock.json  {len(p.deps)} packages", "c": "dm"},
                             {"t": "✓ deep-scanned the 5 riskiest", "c": "dm"}]
                   + [{"t": f"· {d.name}@{d.version}  score {d.score}", "c": "dm"} for d in top]
                   + verdict_lines(p.score, p.verdict, p.headline)})

    out = {"generated_at": datetime.now(timezone.utc).isoformat(), "scenes": scenes}
    (ROOT / "web/src/data/demo-scenes.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    for s in scenes:
        print("##", s["title"])
        for ln in s["lines"]:
            print("  ", ln["t"])


asyncio.run(main())
