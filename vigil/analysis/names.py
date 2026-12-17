"""Typosquatting and dependency-confusion analysis of package names."""
from __future__ import annotations

import re
from functools import lru_cache

from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein

from ..config import DATA_FILES, settings
from ..models import Finding, Lookalike, NameAnalysis, PackageMeta, Severity
from . import rules

TARGET_POOL = {"npm": 6000, "pypi": 6000}
AFFIXES = ["-js", "js-", ".js", "-node", "node-", "-npm", "-cli", "-dev", "-lib", "-utils", "-util", "-tools", "-core",
           "-api", "-sdk", "-plugin", "-pkg", "-package", "-official", "-latest", "-new", "-v2", "2", "3", "-2", "-3",
           "py", "py-", "-py", "python-", "-python", "python3-", "-python3", "pip-", "-pypi", "-client", "-wrapper",
           "-helper", "-secure", "-fixed", "-patch", "-update", "lib", "-x", "x-", "-lite", "-extra", "-pro"]
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("|", "l"), ("i", "l"), ("5", "s"),
              ("3", "e"), ("4", "a"), ("8", "b"), ("ii", "u")]
KEYBOARD = {
    "q": "was", "w": "qeasd", "e": "wrsdf", "r": "etdfg", "t": "ryfgh", "y": "tughj", "u": "yihjk", "i": "uojkl",
    "o": "ipkl", "p": "ol", "a": "qwszx", "s": "qweadzxc", "d": "wersfxcv", "f": "ertdgcvb", "g": "rtyfhvbn",
    "h": "tyugjbnm", "j": "yuihknm", "k": "uiojlm", "l": "iopk", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}


def normalize(name: str, eco: str) -> str:
    n = name.strip().lower()
    if eco == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def collapse(name: str) -> str:
    return re.sub(r"[-_.@/]", "", name.lower())


def deglyph(name: str) -> str:
    s = name.lower()
    for a, b in HOMOGLYPHS:
        s = s.replace(a, b)
    return s


@lru_cache(maxsize=2)
def popular(eco: str) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """Returns (downloads by name, rank by name, target pool)."""
    path = DATA_FILES / f"popular_{'npm' if eco == 'npm' else 'pypi'}.tsv"
    downloads: dict[str, int] = {}
    rank: dict[str, int] = {}
    if path.exists():
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                continue
            name, _, dl = line.partition("\t")
            key = normalize(name, eco)
            downloads.setdefault(key, int(dl or 0))
            rank.setdefault(key, i + 1)
    pool = [n for n, r in sorted(rank.items(), key=lambda kv: kv[1]) if r <= TARGET_POOL[eco] and len(n) >= 3]
    return downloads, rank, pool


def _technique(name: str, target: str) -> str:
    if collapse(name) == collapse(target):
        return "separator confusion"
    if deglyph(name) == deglyph(target):
        return "look-alike characters"
    if len(name) == len(target):
        diffs = [i for i, (a, b) in enumerate(zip(name, target)) if a != b]
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1 and name[diffs[0]] == target[diffs[1]] and name[diffs[1]] == target[diffs[0]]:
            return "swapped letters"
        if len(diffs) == 1:
            a, b = target[diffs[0]], name[diffs[0]]
            return "keyboard slip" if b in KEYBOARD.get(a, "") else "changed letter"
    if len(name) == len(target) - 1:
        return "missing letter"
    if len(name) == len(target) + 1:
        for i in range(len(name)):
            if name[:i] + name[i + 1:] == target:
                return "doubled letter" if i > 0 and name[i] == name[i - 1] else "extra letter"
        return "extra letter"
    return "near-identical spelling"


def analyze_name(eco: str, name: str, meta: PackageMeta | None = None,
                 internal_scopes: list[str] | None = None) -> tuple[NameAnalysis, list[Finding]]:
    downloads, rank, pool = popular(eco)
    n = normalize(name, eco)
    res = NameAnalysis()
    findings: list[Finding] = []
    if n in rank:
        res.is_popular = True
        res.popularity_rank = rank[n]

    own_dl = meta.downloads_last_month if meta else None
    established = res.is_popular or (own_dl is not None and own_dl > 200_000)

    # ---- dependency confusion: internal namespace match ----------------------------------
    scopes = [s.lower() for s in (internal_scopes if internal_scopes is not None else settings.internal_scopes)]
    for s in scopes:
        s_norm = s.rstrip("/")
        if (s_norm.startswith("@") and n.startswith(s_norm + "/")) or (not s_norm.startswith("@") and n.startswith(s_norm)):
            res.internal_match = s
            findings.append(rules.make("CONFUSION-INTERNAL", "name", source="name", confidence=0.85,
                                       evidence={"target": s, "detail": f"'{name}' matches internal namespace '{s}'"}))
            break

    if meta is not None:
        m = re.match(r"^(\d+)\.", meta.version or "")
        major = int(m.group(1)) if m else 0
        if major >= 99 or (major >= 40 and meta.versions_count <= 3 and not established):
            findings.append(rules.make("CONFUSION-VERSION", "name", source="name", confidence=0.6 if major < 99 else 0.75,
                                       evidence={"target": meta.version, "detail": f"{meta.versions_count} version(s) published"}))

    # ---- typosquatting ------------------------------------------------------------------
    if not established:
        bare = n.split("/", 1)[1] if n.startswith("@") and "/" in n else n
        candidates: dict[str, Lookalike] = {}
        max_d = 2 if len(n) >= 9 else 1
        for target, dist, _ in process.extract(n, pool, scorer=DamerauLevenshtein.distance, score_cutoff=max_d, limit=8):
            if target == n or dist == 0:
                continue
            if abs(len(target) - len(n)) > max_d or len(target) < 4:
                continue
            candidates[target] = Lookalike(target=target, technique=_technique(n, target), distance=int(dist),
                                           target_downloads=downloads.get(target))
        for target in pool[:12000]:
            if target == n:
                continue
            if collapse(target) == collapse(n) or (len(target) >= 4 and deglyph(target) == deglyph(n)):
                candidates.setdefault(target, Lookalike(target=target, technique=_technique(n, target), distance=1,
                                                        target_downloads=downloads.get(target)))
        if bare != n and bare in rank and rank[bare] <= 3000:
            candidates.setdefault(bare, Lookalike(target=bare, technique="scope squatting", distance=0,
                                                  target_downloads=downloads.get(bare)))
        # combosquatting: popular name + affix
        for aff in AFFIXES:
            base = None
            if aff.endswith(("-", ".")) or aff in ("py", "lib", "python-", "node-", "js-", "pip-", "x-", "py-", "python3-"):
                if n.startswith(aff) and len(n) - len(aff) >= 4:
                    base = n[len(aff):]
            if base is None and n.endswith(aff) and len(n) - len(aff) >= 4:
                base = n[: -len(aff)]
            if base and base in rank and rank[base] <= 2000 and base != n:
                candidates.setdefault(base, Lookalike(target=base, technique=f"combosquat ('{aff}' added)", distance=0,
                                                      target_downloads=downloads.get(base)))
        scored = []
        for lk in candidates.values():
            tr = rank.get(lk.target, 99999)
            weight = 1.0 if tr <= 500 else 0.85 if tr <= 2000 else 0.7
            base_score = {0: 0.55, 1: 0.9, 2: 0.65}.get(lk.distance, 0.5)
            if lk.technique in ("separator confusion", "look-alike characters", "swapped letters", "keyboard slip"):
                base_score = 0.9
            if lk.technique.startswith("combosquat") or lk.technique == "scope squatting":
                base_score = 0.55
            lk.score = round(base_score * weight, 2)
            scored.append(lk)
        scored.sort(key=lambda x: (-x.score, rank.get(x.target, 99999)))
        res.lookalikes = scored[:5]
        if scored:
            best = scored[0]
            res.suggestion = best.target
            rule = "NAME-COMBOSQUAT" if best.technique.startswith("combosquat") or best.technique == "scope squatting" else "NAME-TYPOSQUAT"
            sev = None
            if rule == "NAME-TYPOSQUAT" and best.score < 0.7:
                sev = Severity.medium
            findings.append(rules.make(rule, "name", source="name", confidence=best.score, severity=sev,
                                       title=f"Name imitates '{best.target}' ({best.technique})" if rule == "NAME-TYPOSQUAT"
                                       else f"Name wraps popular package '{best.target}'",
                                       evidence={"target": best.target, "detail": best.technique,
                                                 "target_downloads": best.target_downloads}))
    return res, findings
