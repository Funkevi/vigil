"""Export formats: CycloneDX 1.6 and SPDX 2.3 SBOMs, SARIF 2.1.0, Markdown and JSON."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .analysis.rules import RULES
from .lockfiles import purl as make_purl
from .models import DiffResult, Finding, ProjectDep, ProjectResult, ScanResult, Severity

TOOL = {"type": "application", "name": "vigil", "version": __version__, "publisher": "Vigil",
        "externalReferences": [{"type": "website", "url": "https://github.com/Funkevi/vigil"}]}
SEV_CVSS = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "3.0", "info": "0.0"}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _split_scope(name: str) -> tuple[str | None, str]:
    if name.startswith("@") and "/" in name:
        g, n = name.split("/", 1)
        return g, n
    return None, name


def _sri_to_hex(sri: str | None) -> tuple[str, str] | None:
    import base64
    if not sri or "-" not in sri:
        return None
    alg, b64 = sri.split("-", 1)
    try:
        return {"sha512": "SHA-512", "sha256": "SHA-256", "sha1": "SHA-1", "sha384": "SHA-384"}[alg], base64.b64decode(b64).hex()
    except Exception:
        return None


def _license(lic: str | None) -> list[dict]:
    if not lic or lic in ("UNKNOWN", "NOASSERTION"):
        return []
    if re.fullmatch(r"[A-Za-z0-9.+-]+", lic):
        return [{"license": {"id": lic}}] if lic in SPDX_IDS else [{"license": {"name": lic}}]
    if re.search(r"\b(AND|OR|WITH)\b", lic) and len(lic) < 120:
        return [{"expression": lic}]
    return [{"license": {"name": lic[:120]}}]


SPDX_IDS = {"MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only", "GPL-2.0-or-later",
            "GPL-3.0-or-later", "LGPL-2.1-only", "LGPL-3.0-only", "LGPL-2.1-or-later", "LGPL-3.0-or-later", "MPL-2.0",
            "0BSD", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "Python-2.0", "PSF-2.0", "Zlib", "Artistic-2.0", "EPL-2.0",
            "AGPL-3.0-only", "AGPL-3.0-or-later", "CC-BY-4.0", "BSL-1.0", "WTFPL"}


def _props(**kw) -> list[dict]:
    return [{"name": f"vigil:{k}", "value": str(v)} for k, v in kw.items() if v not in (None, "", [], {})]


# --------------------------------------------------------------------------------------------- CycloneDX
def cyclonedx(res: ScanResult | ProjectResult) -> dict:
    bom: dict = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
                 "metadata": {"timestamp": _now(), "tools": {"components": [TOOL]}}}
    comps, deps_graph, vulns = [], [], []
    if isinstance(res, ScanResult):
        root_purl = make_purl(res.ecosystem, res.name, res.version)
        g, n = _split_scope(res.name)
        root = {"type": "library", "bom-ref": root_purl, "name": n, "version": res.version, "purl": root_purl}
        if g:
            root["group"] = g
        m = res.meta
        if m:
            if m.description:
                root["description"] = m.description[:500]
            root["licenses"] = _license(m.license)
            refs = []
            if m.repository:
                refs.append({"type": "vcs", "url": m.repository})
            if m.homepage:
                refs.append({"type": "website", "url": m.homepage})
            if m.registry_url:
                refs.append({"type": "distribution", "url": m.registry_url})
            if refs:
                root["externalReferences"] = refs
            if m.publisher:
                root["publisher"] = m.publisher
        hashes = []
        for a in res.artifacts:
            if a.sha512:
                hashes.append({"alg": "SHA-512", "content": a.sha512})
            if a.sha256:
                hashes.append({"alg": "SHA-256", "content": a.sha256})
        if hashes:
            root["hashes"] = hashes[:4]
        p = res.provenance
        root["properties"] = _props(verdict=res.verdict, score=res.score, provenance=p.status, slsa_level=p.slsa_level or None,
                                    source_repo=p.source_repo, source_commit=p.source_commit, rekor_log_index=p.rekor_log_index,
                                    builder=p.builder, sandbox=res.dynamic.status)
        bom["metadata"]["component"] = root
        children = []
        for d in res.dependencies:
            if not d.version:
                continue
            pu = make_purl(res.ecosystem, d.name, d.version)
            g, n = _split_scope(d.name)
            c = {"type": "library", "bom-ref": pu, "name": n, "version": d.version, "purl": pu,
                 "scope": "required", "licenses": _license(d.license), "properties": _props(flags=",".join(d.flags), depth=d.depth)}
            if g:
                c["group"] = g
            comps.append(c)
            parent = make_purl(res.ecosystem, d.parent, None) if d.parent and d.parent != res.name else root_purl
            children.append((parent, pu))
        graph: dict[str, list[str]] = {root_purl: []}
        by_name = {c["purl"].split("@")[0]: c["purl"] for c in comps}
        for parent, child in children:
            parent_ref = by_name.get(parent.split("@")[0], root_purl) if parent != root_purl else root_purl
            graph.setdefault(parent_ref, []).append(child)
        deps_graph = [{"ref": k, "dependsOn": sorted(set(v))} for k, v in graph.items()]
        vulns = [_cdx_vuln(v, root_purl) for v in res.vulnerabilities]
    else:
        root_ref = f"project:{res.name}"
        bom["metadata"]["component"] = {"type": "application", "bom-ref": root_ref, "name": res.name,
                                        "properties": _props(verdict=res.verdict, score=res.score, files=", ".join(res.files))}
        direct = []
        for d in res.deps:
            if not d.version:
                continue
            g, n = _split_scope(d.name)
            c = {"type": "library", "bom-ref": d.purl, "name": n, "version": d.version, "purl": d.purl,
                 "scope": "optional" if d.dev or d.optional else "required", "licenses": _license(d.license),
                 "properties": _props(verdict=d.verdict, score=d.score, direct=d.direct, dev=d.dev,
                                      install_script=d.install_script, source_file=d.source_file, remote=d.remote,
                                      lookalike_of=d.lookalike_of)}
            if g:
                c["group"] = g
            h = _sri_to_hex(d.integrity)
            if h:
                c["hashes"] = [{"alg": h[0], "content": h[1]}]
            comps.append(c)
            if d.direct:
                direct.append(d.purl)
            vulns += [_cdx_vuln(v, d.purl) for v in d.vulnerabilities]
        deps_graph = [{"ref": root_ref, "dependsOn": sorted(set(direct))}]
    bom["components"] = comps
    bom["dependencies"] = deps_graph
    if vulns:
        merged: dict[str, dict] = {}
        for v in vulns:
            if v["id"] in merged:
                merged[v["id"]]["affects"] += v["affects"]
            else:
                merged[v["id"]] = v
        bom["vulnerabilities"] = list(merged.values())
    return bom


def _cdx_vuln(v, ref: str) -> dict:
    out = {"bom-ref": f"{v.id}:{ref}", "id": v.id, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{v.id}"},
           "description": v.summary[:1000] if v.summary else None, "affects": [{"ref": ref}]}
    if v.malicious:
        out["ratings"] = [{"severity": "critical", "method": "other", "justification": "malicious package"}]
        out["cwes"] = [506]
    elif v.severity:
        sev = v.severity.lower() if v.severity.lower() in ("critical", "high", "medium", "low") else "unknown"
        out["ratings"] = [{"severity": sev, "method": "other"}]
    if v.fixed:
        out["recommendation"] = f"Upgrade to {v.fixed} or later."
    if v.aliases:
        out["references"] = [{"id": a, "source": {"name": "alias"}} for a in v.aliases[:10]]
    return {k: val for k, val in out.items() if val is not None}


# --------------------------------------------------------------------------------------------- SPDX
def spdx(res: ScanResult | ProjectResult) -> dict:
    def sid(s: str) -> str:
        return "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", s)[:200]

    name = res.name if isinstance(res, ProjectResult) else f"{res.name}@{res.version}"
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": f"vigil-{name}",
           "documentNamespace": f"https://github.com/Funkevi/vigil/spdx/{uuid.uuid4()}",
           "creationInfo": {"created": _now(), "creators": [f"Tool: vigil-{__version__}"]}, "packages": [], "relationships": []}

    def pkg(eco: str, n: str, v: str | None, lic: str | None, *, checksum: tuple[str, str] | None = None,
            comment: str | None = None, download: str | None = None, supplier: str | None = None) -> dict:
        p = {"SPDXID": sid(f"{eco}-{n}-{v}"), "name": n, "versionInfo": v or "NOASSERTION",
             "downloadLocation": download or "NOASSERTION", "filesAnalyzed": False,
             "licenseConcluded": "NOASSERTION",
             "licenseDeclared": lic if lic and re.fullmatch(r"[A-Za-z0-9.+\- ()]+", lic) and len(lic) < 100 and
             all(t in SPDX_IDS or t in ("AND", "OR", "WITH", "(", ")") for t in re.findall(r"[A-Za-z0-9.+-]+|[()]", lic))
             else "NOASSERTION",
             "copyrightText": "NOASSERTION",
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": make_purl(eco, n, v)}]}
        if checksum:
            p["checksums"] = [{"algorithm": checksum[0].replace("-", ""), "checksumValue": checksum[1]}]
        if comment:
            p["comment"] = comment
        if supplier:
            p["supplier"] = f"Person: {supplier}"
        return p

    if isinstance(res, ScanResult):
        sha = next(((("SHA-512", a.sha512) if a.sha512 else ("SHA-256", a.sha256)) for a in res.artifacts if a.sha512 or a.sha256), None)
        root = pkg(res.ecosystem, res.name, res.version, res.meta.license if res.meta else None, checksum=sha,
                   comment=f"Vigil verdict: {res.verdict} ({res.score}/100). Provenance: {res.provenance.status}.",
                   download=res.artifacts[0].url if res.artifacts and res.artifacts[0].url else None,
                   supplier=res.meta.publisher if res.meta and res.meta.publisher else None)
        doc["packages"].append(root)
        doc["relationships"].append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root["SPDXID"]})
        for d in res.dependencies:
            if not d.version:
                continue
            p = pkg(res.ecosystem, d.name, d.version, d.license)
            if p["SPDXID"] in {x["SPDXID"] for x in doc["packages"]}:
                continue
            doc["packages"].append(p)
            parent = root["SPDXID"]
            if d.parent and d.parent != res.name:
                parent = next((x["SPDXID"] for x in doc["packages"] if x["name"] == d.parent), root["SPDXID"])
            doc["relationships"].append({"spdxElementId": parent, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": p["SPDXID"]})
    else:
        root = {"SPDXID": sid(f"project-{res.name}"), "name": res.name, "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
                "primaryPackagePurpose": "APPLICATION",
                "comment": f"Vigil verdict: {res.verdict} ({res.score}/100) from {', '.join(res.files)}"}
        doc["packages"].append(root)
        doc["relationships"].append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root["SPDXID"]})
        seen = set()
        for d in res.deps:
            if not d.version:
                continue
            p = pkg(d.ecosystem, d.name, d.version, d.license, checksum=_sri_to_hex(d.integrity),
                    comment=f"Vigil verdict: {d.verdict} ({d.score}/100)" + (f"; {d.reasons[0]}" if d.reasons else ""))
            if p["SPDXID"] in seen:
                continue
            seen.add(p["SPDXID"])
            doc["packages"].append(p)
            rel = "DEV_DEPENDENCY_OF" if d.dev else "DEPENDENCY_OF"
            doc["relationships"].append({"spdxElementId": p["SPDXID"], "relationshipType": rel, "relatedSpdxElement": root["SPDXID"]})
    return doc


# --------------------------------------------------------------------------------------------- SARIF
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def sarif(res: ScanResult | ProjectResult, lockfile_texts: dict[str, str] | None = None) -> dict:
    used_rules: dict[str, dict] = {}
    results = []

    def rule_entry(f: Finding) -> dict:
        r = RULES.get(f.rule)
        return {"id": f.rule, "name": re.sub(r"[^A-Za-z0-9]", "", (r.title if r else f.title).title()),
                "shortDescription": {"text": r.title if r else f.title},
                "fullDescription": {"text": r.description if r else f.description},
                "help": {"text": (r.description if r else f.description) + " See https://github.com/Funkevi/vigil#detection-rules"},
                "properties": {"security-severity": SEV_CVSS[f.severity.value], "tags": ["security", "supply-chain", f.category]}}

    def line_of(text: str | None, name: str) -> int:
        if not text:
            return 1
        m = re.search(r'["\'/\s]' + re.escape(name) + r'["\'@=<>~!\s:]', text)
        return text.count("\n", 0, m.start() + 1) + 1 if m else 1

    if isinstance(res, ScanResult):
        for f in res.findings:
            if f.severity == Severity.info:
                continue
            used_rules.setdefault(f.rule, rule_entry(f))
            loc = {"physicalLocation": {"artifactLocation": {"uri": (f.file or f"{res.name}@{res.version}").split(" -> ")[0]}}}
            if f.line:
                loc["physicalLocation"]["region"] = {"startLine": f.line}
            results.append({"ruleId": f.rule, "level": LEVEL[f.severity.value],
                            "message": {"text": f"{res.name}@{res.version}: {f.title}" + (f" ({f.evidence.get('target')})" if f.evidence.get("target") else "")},
                            "locations": [loc], "properties": {"confidence": f.confidence, "context": f.context}})
    else:
        texts = lockfile_texts or {}
        for d in res.deps:
            if d.verdict == "clean" and not any(v for v in d.vulnerabilities):
                continue
            for f in d.findings:
                if f.severity.rank < Severity.low.rank or (d.verdict == "clean" and f.rule != "INTEL-VULN"):
                    continue
                used_rules.setdefault(f.rule, rule_entry(f))
                results.append({
                    "ruleId": f.rule, "level": LEVEL[f.severity.value],
                    "message": {"text": f"{d.name}@{d.version}: {f.title}. {d.reasons[0] if d.reasons else ''}".strip()},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": d.source_file or "dependencies"},
                                                        "region": {"startLine": line_of(texts.get(d.source_file), d.name)}}}],
                    "partialFingerprints": {"vigil/v1": f"{d.ecosystem}:{d.name}:{d.version}:{f.rule}"},
                    "properties": {"verdict": d.verdict, "score": d.score, "purl": d.purl}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Vigil", "version": __version__, "informationUri": "https://github.com/Funkevi/vigil",
                                          "rules": list(used_rules.values())}},
                      "results": results}]}


# --------------------------------------------------------------------------------------------- Markdown
EMOJI = {"malicious": "🔴", "suspicious": "🟠", "low": "🟡", "clean": "🟢"}


def markdown(res: ScanResult | ProjectResult | DiffResult) -> str:
    L: list[str] = []
    if isinstance(res, ScanResult):
        L += [f"# Vigil report: {res.name}@{res.version} ({res.ecosystem})", "",
              f"**Verdict: {EMOJI[res.verdict]} {res.verdict.upper()}** · risk score **{res.score}/100**", "",
              f"> {res.headline}", ""]
        if res.story:
            L += ["## What it does", ""] + [f"- {s}" for s in res.story] + [""]
        L += ["## Recommendation", "", res.recommendation, ""]
        p = res.provenance
        L += ["## Provenance", "", f"- Status: **{p.status}**" + (f" (SLSA level {p.slsa_level})" if p.slsa_level else ""),
              *([f"- Built from: {p.source_repo}" + (f" @ `{p.source_commit[:12]}`" if p.source_commit else "")] if p.source_repo else []),
              *([f"- Transparency log: {p.rekor_url}"] if p.rekor_url else []), f"- {p.summary}" if p.summary else "", ""]
        if res.dynamic.status not in ("skipped", "unavailable"):
            d = res.dynamic
            L += ["## Sandbox", "", f"- {d.status} on {d.backend} in {d.duration_s}s: {d.message}"]
            for h in d.honeytoken_hits[:10]:
                L.append(f"- Stolen honeytoken **{h['token']}** seen in {h['where']} ({h['encoding']})")
            for x in d.http[:10]:
                L.append(f"- {x.get('type', '').upper()} {x.get('method') or ''} {x.get('host') or x.get('sni') or ''}{x.get('path') or ''}")
            L.append("")
        fs = [f for f in res.findings if f.severity.rank >= Severity.low.rank]
        if fs:
            L += ["## Findings", "", "| Severity | Rule | Where | Evidence |", "|---|---|---|---|"]
            for f in sorted(fs, key=lambda f: -f.severity.rank)[:60]:
                where = f"`{f.file}`" + (f":{f.line}" if f.line else "") if f.file else f.context or ""
                ev = str(f.evidence.get("target") or f.evidence.get("detail") or "")[:80].replace("|", "\\|")
                L.append(f"| {f.severity.value} | {f.rule} — {f.title} | {where} | {ev} |")
            L.append("")
        if res.vulnerabilities:
            L += ["## Advisories", ""] + [f"- [{v.id}](https://osv.dev/vulnerability/{v.id}) {'**MALWARE** ' if v.malicious else ''}{v.summary}"
                                          + (f" (fixed in {v.fixed})" if v.fixed else "") for v in res.vulnerabilities[:30]] + [""]
        if res.decoded_payloads:
            L += ["## Decoded hidden payloads", ""]
            for p in res.decoded_payloads[:5]:
                L += [f"`{p.file}`:{p.line} ({p.encoding}, {p.size} bytes)", "```", p.preview[:800], "```", ""]
    elif isinstance(res, ProjectResult):
        L += [f"# Vigil project report: {res.name}", "", f"**Verdict: {EMOJI[res.verdict]} {res.verdict.upper()}** · {res.counts.get('total', 0)} dependencies", "",
              f"> {res.headline}", ""] + [f"- {s}" for s in res.story] + ["", "## Recommendation", "", res.recommendation, ""]
        flagged = [d for d in res.deps if d.verdict != "clean"]
        if flagged:
            L += ["## Dependencies that need attention", "", "| Verdict | Package | Why |", "|---|---|---|"]
            for d in flagged[:100]:
                why = "; ".join(d.reasons[:2])[:200].replace("|", "\\|")
                L.append(f"| {EMOJI[d.verdict]} {d.verdict} ({d.score}) | `{d.name}@{d.version}` ({d.ecosystem}{', direct' if d.direct else ''}) | {why} |")
            L.append("")
        vulns = [(d, v) for d in res.deps for v in d.vulnerabilities if not v.malicious]
        if vulns:
            L += ["## Known vulnerabilities", ""] + [f"- `{d.name}@{d.version}`: [{v.id}](https://osv.dev/vulnerability/{v.id}) {v.summary[:120]}"
                                                     + (f" → fixed in {v.fixed}" if v.fixed else "") for d, v in vulns[:80]] + [""]
    else:
        L += [f"# Vigil diff: {res.name} {res.from_version} → {res.to_version}", "", f"**{EMOJI[res.verdict]} {res.verdict.upper()}**", "",
              f"> {res.headline}", ""] + [f"- {s}" for s in res.summary] + [""]
        if res.new_findings:
            L += ["## New behaviour", ""] + [f"- **{f.severity.value}** {f.title}: `{f.file or ''}`" for f in res.new_findings[:40]] + [""]
        for c in [c for c in res.files if c.patch][:15]:
            L += [f"### {c.change}: `{c.path}`" + (" ⚠" if c.flagged else ""), "```diff", c.patch[:6000], "```", ""]
    L.append(f"_Generated by Vigil {__version__} on {_now()}_")
    return "\n".join(x for x in L if x is not None)


def to_json(res) -> str:
    return res.model_dump_json(indent=2)


def render(res, fmt: str, lockfile_texts: dict[str, str] | None = None) -> tuple[str, str, str]:
    """Returns (body, media_type, file extension)."""
    fmt = fmt.lower()
    base = getattr(res, "name", "report").replace("/", "_").replace("@", "")
    if fmt in ("cyclonedx", "cdx"):
        return json.dumps(cyclonedx(res), indent=2), "application/vnd.cyclonedx+json", f"{base}.cdx.json"
    if fmt == "spdx":
        return json.dumps(spdx(res), indent=2), "application/spdx+json", f"{base}.spdx.json"
    if fmt == "sarif":
        return json.dumps(sarif(res, lockfile_texts), indent=2), "application/sarif+json", f"{base}.sarif"
    if fmt in ("md", "markdown"):
        return markdown(res), "text/markdown; charset=utf-8", f"{base}.md"
    if fmt == "json":
        return to_json(res), "application/json", f"{base}.json"
    raise ValueError(f"Unknown format {fmt}")
