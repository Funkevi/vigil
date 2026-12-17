"""Manual check: detonate a fixture in the sandbox and print what was observed."""
import asyncio
import sys
import time

sys.path.insert(0, "tests")
from helpers import load_fixture, pack_fixture  # noqa: E402

from vigil.analysis.dynamic import sandbox  # noqa: E402
from vigil.analysis.static.engine import analyze_package  # noqa: E402
from vigil.models import PackageMeta  # noqa: E402
from vigil.scanner import Reporter  # noqa: E402

FIXTURES = {
    "npm-exfil": ("npm", "vigil-fixture-exfil", "1.0.0", ""),
    "npm-obfuscated": ("npm", "vigil-fixture-obf", "2.0.0", ""),
    "npm-benign": ("npm", "vigil-fixture-benign", "1.2.3", ""),
    "py-steal": ("pypi", "vigil-fixture-steal", "0.1.0", "sdist"),
}


async def main(name: str) -> None:
    eco, pkg, ver, prefix = FIXTURES[name]
    fname, data = pack_fixture(name)
    meta = PackageMeta(ecosystem=eco, name=pkg, version=ver)
    st = analyze_package(load_fixture(name, prefix), eco)

    async def prog(ev):
        print("   ", ev.get("message"))

    t = time.time()
    rep, findings = await sandbox.detonate(eco, meta, [(fname, data)], st, Reporter(prog))
    print(f"[{name}] status={rep.status} backend={rep.backend} {time.time() - t:.1f}s | {rep.message}")
    for ph in rep.phases:
        print(f"  phase {ph['phase']}: rc={ph['rc']} {ph['status']} {ph['duration']}s stderr={ph['stderr'][-200:]!r}")
    print("  processes:", [(p['phase'], ' '.join(p['argv'])[:70]) for p in rep.processes if p['path'].split('/')[-1] not in ('bash', 'npm')][:8])
    print("  dns:", [d['qname'] for d in rep.dns][:8])
    print("  captured:", [(h.get('type'), h.get('host') or h.get('sni'), h.get('method'), (h.get('body') or '')[:100]) for h in rep.http][:6])
    print("  reads:", rep.file_reads[:4])
    print("  honeytokens:", rep.honeytoken_hits[:6])
    for f in findings:
        print(f"  FINDING {f.severity.value:8} {f.rule:16} {f.title} :: {f.evidence.get('target')}")


if __name__ == "__main__":
    for n in sys.argv[1:] or ["npm-exfil"]:
        asyncio.run(main(n))
