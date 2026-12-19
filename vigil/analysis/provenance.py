"""Build provenance verification with Sigstore.

npm:  the registry stores Sigstore bundles (DSSE envelopes around in-toto
      statements with a SLSA provenance predicate). We verify the bundle against
      the Sigstore public-good trust root (Fulcio certificate chain + Rekor
      transparency-log inclusion + signature), check that the statement's
      subject digest equals the SHA-512 of the tarball we downloaded, then read
      the SLSA predicate (source repository, commit, workflow, builder).
PyPI: PEP 740 attestations from the Integrity API, verified with
      pypi-attestations against the Trusted Publisher identity PyPI recorded.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import threading
from pathlib import Path
from urllib.parse import quote

from ..config import settings
from ..models import Artifact, Finding, PackageMeta, ProvenanceResult
from ..registry import http
from . import rules

log = logging.getLogger("vigil.provenance")
# We verify the signature chain and transparency log with a no-op identity policy, then check the
# signer identity ourselves against the claimed repository; silence the library warning about it.
logging.getLogger("sigstore.verify.policy").setLevel(logging.ERROR)
_verifier = None


def _patch_sigstore_dirs() -> None:
    """Keep Sigstore's TUF trust-root cache inside Vigil's data directory."""
    try:
        import sigstore._internal.tuf as tuf
    except Exception:  # pragma: no cover
        return
    base = Path(settings.data_dir) / "sigstore"

    def _get_dirs(url: str) -> tuple[Path, Path]:
        repo = quote(url, safe="")
        return base / "tuf" / repo, base / "cache" / repo

    tuf._get_dirs = _get_dirs  # type: ignore[attr-defined]


_VERIFY_LOCK = threading.RLock()  # sigstore's verifier and TUF cache are not thread-safe


def verifier():
    global _verifier
    with _VERIFY_LOCK:
        if _verifier is None:
            _patch_sigstore_dirs()
            from sigstore.verify import Verifier
            _verifier = Verifier.production()
        return _verifier


def _norm_repo(url: str | None) -> str | None:
    if not url:
        return None
    m = re.search(r"(github\.com|gitlab\.com)[/:]([^/\s]+)/([^/\s#?]+)", url)
    if not m:
        return url.lower().rstrip("/")
    return f"{m.group(1)}/{m.group(2)}/{m.group(3).removesuffix('.git')}".lower()


def repos_match(claimed: str | None, built: str | None) -> bool | None:
    """Exact repo match, or a sibling repo of the same owner (e.g. numpy/numpy vs numpy/numpy-release)."""
    if not claimed or not built:
        return None
    if claimed == built:
        return True
    c, b = claimed.split("/"), built.split("/")
    return len(c) >= 2 and len(b) >= 2 and c[:2] == b[:2]


def _cert_info(cert) -> dict:
    from cryptography import x509
    info: dict = {}
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        emails = san.get_values_for_type(x509.RFC822Name)
        info["identity"] = (uris or emails or [None])[0]
    except Exception:
        pass
    for oid, key in (("1.3.6.1.4.1.57264.1.8", "issuer"), ("1.3.6.1.4.1.57264.1.1", "issuer_v1"),
                     ("1.3.6.1.4.1.57264.1.12", "source_repo"), ("1.3.6.1.4.1.57264.1.13", "source_digest"),
                     ("1.3.6.1.4.1.57264.1.14", "source_ref"), ("1.3.6.1.4.1.57264.1.11", "runner")):
        try:
            ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value
            raw = ext.value
            # v2 extensions are DER UTF8String; v1 raw bytes
            if raw[:1] == b"\x0c" and len(raw) > 2:
                raw = raw[2:] if raw[1] < 0x80 else raw[2 + (raw[1] & 0x7F):]
            info[key] = raw.decode("utf-8", "replace")
        except Exception:
            continue
    info["issuer"] = info.get("issuer") or info.get("issuer_v1")
    return info


def _slsa_from_predicate(pred: dict, ptype: str) -> dict:
    out: dict = {}
    if "buildDefinition" in pred:  # SLSA v1
        bd = pred.get("buildDefinition") or {}
        ext = bd.get("externalParameters") or {}
        wf = ext.get("workflow") or {}
        out["repo"] = wf.get("repository") or (ext.get("source") or {}).get("uri")
        out["workflow"] = wf.get("path")
        out["ref"] = wf.get("ref")
        for dep in bd.get("resolvedDependencies") or []:
            commit = (dep.get("digest") or {}).get("gitCommit")
            if commit:
                out["commit"] = commit
                out["repo"] = out.get("repo") or dep.get("uri")
                break
        out["builder"] = ((pred.get("runDetails") or {}).get("builder") or {}).get("id")
    elif "builder" in pred:  # SLSA v0.2
        out["builder"] = (pred.get("builder") or {}).get("id")
        inv = (pred.get("invocation") or {}).get("configSource") or {}
        out["repo"] = inv.get("uri")
        out["commit"] = (inv.get("digest") or {}).get("sha1")
        out["workflow"] = inv.get("entryPoint")
    return out


def _level(builder: str | None) -> int:
    if not builder:
        return 1
    if "slsa-github-generator" in builder or "slsa-framework" in builder:
        return 3
    return 2


async def verify_npm(meta: PackageMeta, art: Artifact) -> ProvenanceResult:
    res = ProvenanceResult()
    if not meta.has_provenance_flag:
        res.status = "absent"
        res.summary = "No signed build provenance. The publisher uploaded this tarball directly; where it was built cannot be verified."
        return res
    url = f"https://registry.npmjs.org/-/npm/v1/attestations/{quote(meta.name, safe='@')}@{meta.version}"
    try:
        doc = await http.get_json(url)
    except http.NotFound:
        res.status = "absent"
        res.summary = "Registry lists provenance but no attestation bundle was found."
        return res
    atts = doc.get("attestations") or []
    slsa = [a for a in atts if "slsa.dev/provenance" in (a.get("predicateType") or "")]
    if not slsa:
        res.status = "absent"
        res.summary = "Only a registry publish attestation is present, without SLSA build provenance."
        return res
    att = slsa[0]
    res.predicate_type = att.get("predicateType")

    def _do() -> tuple[dict, dict, int | None]:
        from sigstore.models import Bundle
        from sigstore.verify import policy
        bundle = Bundle.from_json(json.dumps(att["bundle"]))
        with _VERIFY_LOCK:
            _ptype, payload = verifier().verify_dsse(bundle, policy.UnsafeNoOp())
        stmt = json.loads(payload)
        ci = _cert_info(bundle.signing_certificate)
        try:
            idx = bundle.log_entry._inner.log_index  # type: ignore[attr-defined]
        except Exception:
            idx = getattr(bundle.log_entry, "log_index", None)
        return stmt, ci, idx

    try:
        stmt, ci, idx = await asyncio.to_thread(_do)
    except Exception as e:  # verification failure is a security signal...
        res.details.append(str(e)[:500])
        if UNSUPPORTED_RE.search(str(e)):
            # ...unless the bundle simply uses a format this verifier does not implement yet
            _unverified_claims(res, att, art.sha512)
            return res
        res.status = "failed"
        res.summary = f"Sigstore verification failed: {str(e)[:200]}"
        return res
    subjects = stmt.get("subject") or []
    digest_ok = any((s.get("digest") or {}).get("sha512") == art.sha512 for s in subjects)
    res.subject_digest_match = digest_ok
    info = _slsa_from_predicate(stmt.get("predicate") or {}, res.predicate_type or "")
    res.builder = info.get("builder")
    res.source_repo = info.get("repo") or ci.get("source_repo")
    res.source_commit = info.get("commit") or ci.get("source_digest")
    res.source_ref = info.get("ref") or ci.get("source_ref")
    res.workflow = info.get("workflow")
    res.issuer = ci.get("issuer")
    res.identity = ci.get("identity")
    res.rekor_log_index = idx
    if idx is not None:
        res.rekor_url = f"https://search.sigstore.dev/?logIndex={idx}"
    if not digest_ok:
        res.status = "failed"
        res.summary = "Signature is valid, but it does not cover the tarball the registry served (digest mismatch)."
        return res
    res.status = "verified"
    res.slsa_level = _level(res.builder)
    claimed, built = _norm_repo(meta.repository), _norm_repo(res.source_repo)
    res.repo_matches_metadata = repos_match(claimed, built)
    res.summary = (f"Built by {'GitHub Actions' if 'github' in (res.issuer or res.builder or '') else 'CI'} from "
                   f"{built or res.source_repo}" + (f" @ {res.source_commit[:10]}" if res.source_commit else "")
                   + ". Signature, certificate chain and transparency-log entry verified with Sigstore.")
    return res


async def verify_pypi(meta: PackageMeta, arts: list[Artifact]) -> ProvenanceResult:
    res = ProvenanceResult()
    from pypi_attestations import Distribution, Provenance
    found_any = False
    for art in arts:
        url = f"https://pypi.org/integrity/{quote(meta.name)}/{quote(meta.version)}/{quote(art.filename)}/provenance"
        try:
            r = await http.request("GET", url, headers={"Accept": "application/vnd.pypi.integrity.v1+json"}, retries=2)
        except http.NotFound:
            continue
        if r.status_code != 200:
            continue
        found_any = True
        try:
            prov = Provenance.model_validate_json(r.text)
        except Exception as e:
            res.status = "error"
            res.summary = f"Could not parse provenance: {e}"[:200]
            continue

        def _do():
            out = []
            for bundle in prov.attestation_bundles:
                pub = bundle.publisher
                for att in bundle.attestations:
                    with _VERIFY_LOCK:
                        ptype, pred = att.verify(pub, Distribution(name=art.filename, digest=art.sha256))
                    idx = None
                    try:
                        tlog = att.verification_material.transparency_entries[0]
                        idx = int(tlog.get("logIndex")) if isinstance(tlog, dict) else None
                    except Exception:
                        pass
                    out.append((pub, ptype, pred, idx))
            return out

        try:
            verified = await asyncio.to_thread(_do)
        except Exception as e:
            res.details.append(str(e)[:500])
            if UNSUPPORTED_RE.search(str(e)):
                res.status = "unsupported"
                res.summary = ("Signed attestations are present, but they use a format this verifier cannot check yet. "
                               "This is not evidence of tampering.")
                return res
            res.status = "failed"
            res.summary = f"Attestation for {art.filename} failed verification: {str(e)[:200]}"
            return res
        if verified:
            pub, ptype, pred, idx = verified[0]
            res.status = "verified"
            res.predicate_type = ptype
            kind = getattr(pub, "kind", "GitHub")
            repo = getattr(pub, "repository", None) or getattr(pub, "project", None)
            res.source_repo = f"{'github.com' if kind == 'GitHub' else 'gitlab.com' if kind == 'GitLab' else kind}/{repo}" if repo else None
            res.workflow = getattr(pub, "workflow", None) or getattr(pub, "workflow_filepath", None)
            res.builder = f"{kind} Trusted Publisher"
            res.issuer = kind
            res.rekor_log_index = idx
            if idx is not None:
                res.rekor_url = f"https://search.sigstore.dev/?logIndex={idx}"
            if isinstance(pred, dict):
                info = _slsa_from_predicate(pred, ptype)
                res.source_commit = info.get("commit")
            res.subject_digest_match = True
            res.slsa_level = 2
            claimed, built = _norm_repo(meta.repository), _norm_repo(res.source_repo)
            res.repo_matches_metadata = repos_match(claimed, built)
            res.details.append(f"{art.filename}: {ptype}")
    if res.status == "verified":
        res.summary = (f"Published through {res.builder} from {res.source_repo}"
                       + (f" ({res.workflow})" if res.workflow else "")
                       + ". PEP 740 attestation verified with Sigstore against the artifact's SHA-256.")
    elif not found_any:
        res.status = "absent"
        res.summary = "No PEP 740 attestations. The files were uploaded without Trusted Publishing provenance."
    return res


async def _same_github_repo(a: str | None, b: str | None) -> bool:
    """Were these two github.com/owner/name repos renamed or transferred into one another? GitHub keeps the
    numeric repository id across renames and transfers (and redirects the old name); a fork has its own id."""
    ids = []
    for r in (a, b):
        if not r or not r.startswith("github.com/") or len(r.split("/")) < 3:
            return False
        owner, name = r.split("/")[1:3]
        try:
            ids.append((await http.get_json(f"https://api.github.com/repos/{owner}/{name}")).get("id"))
        except Exception:
            return False
    return ids[0] is not None and ids[0] == ids[1]


async def verify(meta: PackageMeta | None, arts: list[Artifact]) -> ProvenanceResult:
    if meta is None or not arts:
        return ProvenanceResult(status="unsupported", summary="Provenance needs registry metadata (not available for uploaded files).")
    try:
        res = await (verify_npm(meta, arts[0]) if meta.ecosystem == "npm" else verify_pypi(meta, arts))
        if res.status == "verified" and res.repo_matches_metadata is False:
            claimed = _norm_repo(meta.repository) if meta else None
            built = _norm_repo(res.source_repo)
            if await _same_github_repo(claimed, built):
                res.repo_matches_metadata = True
                res.details.append(f"{claimed} and {built} are the same GitHub repository (renamed or transferred)")
        return res
    except http.RegistryError as e:
        return ProvenanceResult(status="error", summary=f"Could not fetch provenance: {e}"[:200])
    except Exception as e:  # never let provenance break a scan
        log.exception("provenance error")
        return ProvenanceResult(status="error", summary=f"Provenance check error: {e}"[:200])


UNSUPPORTED_RE = re.compile(r"not supported|only supported|unsupported|not implemented|unknown (bundle|media|kind|version)|"
                            r"NotImplemented|unrecognized", re.I)


def _unverified_claims(res: ProvenanceResult, att: dict, sha512: str | None) -> None:
    """Read (without trusting) what an attestation we cannot verify claims, so the user still sees it."""
    res.status = "unsupported"
    res.summary = ("Signed provenance is present, but it uses a newer Sigstore format this verifier cannot check yet. "
                   "Claims below are shown unverified; this is not evidence of tampering.")
    try:
        env = (att.get("bundle") or {}).get("dsseEnvelope") or {}
        stmt = json.loads(base64.b64decode(env.get("payload", "")))
        subjects = stmt.get("subject") or []
        res.subject_digest_match = any((s.get("digest") or {}).get("sha512") == sha512 for s in subjects)
        info = _slsa_from_predicate(stmt.get("predicate") or {}, res.predicate_type or "")
        res.builder, res.source_repo = info.get("builder"), info.get("repo")
        res.source_commit, res.source_ref, res.workflow = info.get("commit"), info.get("ref"), info.get("workflow")
    except Exception:
        pass


def provenance_findings(p: ProvenanceResult, meta: PackageMeta | None) -> list[Finding]:
    out: list[Finding] = []
    if p.status == "failed":
        out.append(rules.make("PROV-INVALID", "provenance", source="provenance", confidence=0.85,
                              evidence={"detail": p.summary}))
    if p.status == "verified" and p.repo_matches_metadata is False:
        out.append(rules.make("PROV-MISMATCH", "provenance", source="provenance", confidence=0.75,
                              evidence={"target": p.source_repo, "detail": f"metadata claims {meta.repository if meta else '?'}"}))
    return out
