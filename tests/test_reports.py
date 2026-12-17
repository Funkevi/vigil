"""SBOM / SARIF exports must validate against the official schemas (offline)."""
import json
from datetime import datetime, timezone

import pytest

from vigil import reports
from vigil.analysis import rules
from vigil.models import Artifact, DepNode, PackageMeta, ProjectDep, ProjectResult, ScanResult, Vulnerability


def _scan() -> ScanResult:
    meta = PackageMeta(ecosystem="npm", name="@acme/widget", version="1.2.3", license="MIT", repository="https://github.com/acme/widget",
                       homepage="https://acme.example", publisher="alice", registry_url="https://registry.npmjs.org/@acme/widget/-/widget-1.2.3.tgz")
    return ScanResult(
        id="t1", created_at=datetime.now(timezone.utc), ecosystem="npm", name="@acme/widget", version="1.2.3", score=99,
        verdict="malicious", headline="bad", meta=meta,
        artifacts=[Artifact(filename="widget-1.2.3.tgz", kind="npm-tarball", sha512="ab" * 64, sha256="cd" * 32)],
        findings=[rules.make("EXFIL-FLOW", "install", file="package/setup.js", line=4, evidence={"target": "x.invalid"}),
                  rules.make("HOOK-NPM", "install", file="package/package.json", evidence={"target": "postinstall"})],
        vulnerabilities=[Vulnerability(id="MAL-2026-1", summary="Malicious code", malicious=True),
                         Vulnerability(id="GHSA-xxxx-yyyy-zzzz", summary="Prototype pollution", severity="HIGH", fixed="1.2.4")],
        dependencies=[DepNode(name="lodash", version="4.17.21", depth=1, parent="@acme/widget", license="MIT"),
                      DepNode(name="left-pad", version="1.3.0", depth=2, parent="lodash", license="WTFPL")])


def _project() -> ProjectResult:
    deps = [ProjectDep(ecosystem="npm", name="express", version="4.18.2", purl="pkg:npm/express@4.18.2", direct=True, license="MIT",
                       integrity="sha512-" + "A" * 86 + "==", source_file="package-lock.json"),
            ProjectDep(ecosystem="pypi", name="colourama", version="0.4.6", purl="pkg:pypi/colourama@0.4.6", direct=True,
                       verdict="suspicious", score=70, reasons=["imitates colorama"], source_file="requirements.txt",
                       findings=[rules.make("NAME-TYPOSQUAT", "metadata", evidence={"target": "colorama"})],
                       vulnerabilities=[Vulnerability(id="MAL-2026-2", malicious=True)]),
            ProjectDep(ecosystem="npm", name="jest", version="29.7.0", purl="pkg:npm/jest@29.7.0", dev=True, license="MIT OR Apache-2.0")]
    return ProjectResult(id="p1", created_at=datetime.now(timezone.utc), name="demo", files=["package-lock.json", "requirements.txt"],
                         ecosystems=["npm", "pypi"], deps=deps, verdict="suspicious", score=70)


@pytest.mark.parametrize("make", [_scan, _project])
def test_cyclonedx_valid(make):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    body = json.dumps(reports.cyclonedx(make()))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(body) is None


@pytest.mark.parametrize("make", [_scan, _project])
def test_spdx_valid(make, tmp_path):
    from spdx_tools.spdx.parser.parse_anything import parse_file
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
    p = tmp_path / "x.spdx.json"
    p.write_text(json.dumps(reports.spdx(make())), encoding="utf-8")
    msgs = validate_full_spdx_document(parse_file(str(p)))
    assert not msgs, [m.validation_message for m in msgs]


def test_sarif_shape():
    s = reports.sarif(_scan())
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "Vigil"
    assert {r["ruleId"] for r in run["results"]} == {"EXFIL-FLOW", "HOOK-NPM"}
    assert all("security-severity" in r["properties"] for r in run["tool"]["driver"]["rules"])
    p = reports.sarif(_project(), {"requirements.txt": "requests==1\ncolourama==0.4.6\n"})
    loc = p["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "requirements.txt" and loc["region"]["startLine"] == 2


def test_markdown():
    md = reports.markdown(_scan())
    assert "MALICIOUS" in md and "EXFIL-FLOW" in md and "MAL-2026-1" in md
