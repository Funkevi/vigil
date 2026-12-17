"""Risk scoring and plain-English reporting.

Each finding contributes  weight(severity) x confidence.  Findings of the same
rule are combined with diminishing returns (so 40 network calls in a large HTTP
library do not add up to "malicious"), rules are combined with a noisy-OR, and
the score is boosted when findings form an attack chain that runs
automatically (execution + collection + exfiltration). Confirmed threat intel
and honeytoken exfiltration are hard overrides.
"""
from __future__ import annotations

from collections import defaultdict

from ..models import Finding, ScanResult, Severity, Stage

WEIGHT = {Severity.info: 0.0, Severity.low: 0.07, Severity.medium: 0.22, Severity.high: 0.5, Severity.critical: 0.85}
THRESHOLDS = {"malicious": 75, "suspicious": 45, "low": 20}
OVERRIDES = {"INTEL-MALICIOUS", "INTEL-HOLDING", "DYN-HONEYTOKEN"}
AUTO_CTX = {"install", "startup", "import", "sandbox"}
STAGE_ORDER = [Stage.delivery, Stage.execution, Stage.evasion, Stage.collection, Stage.exfiltration,
               Stage.persistence, Stage.impact, Stage.trust]


def contribution(f: Finding) -> float:
    return WEIGHT[f.severity] * max(0.05, min(1.0, f.confidence))


def score_findings(findings: list[Finding]) -> tuple[int, dict[str, int]]:
    if any(f.rule in OVERRIDES for f in findings):
        stage = {s.value: 0 for s in STAGE_ORDER}
        for f in findings:
            stage[f.stage.value] = max(stage[f.stage.value], int(round(contribution(f) * 100)))
        return 100, stage
    by_rule: dict[str, list[float]] = defaultdict(list)
    for f in findings:
        if f.rule == "INTEL-VULN":
            continue  # vulnerabilities are reported, not scored as malice
        by_rule[f.rule].append(contribution(f))
    rule_scores = []
    for vals in by_rule.values():
        vals.sort(reverse=True)
        s = vals[0]
        for extra in vals[1:4]:
            s = s + (1 - s) * extra * 0.25
        rule_scores.append(min(s, vals[0] * 1.3, 0.97))
    p_clean = 1.0
    for s in rule_scores:
        p_clean *= 1 - s
    risk = 1 - p_clean

    def present(stage: Stage, min_sev: Severity = Severity.high) -> bool:
        return any(f.stage == stage and f.severity.rank >= min_sev.rank and (f.context in AUTO_CTX or f.source == "dynamic")
                   for f in findings)

    auto_exec = any(f.context in AUTO_CTX and f.severity.rank >= Severity.medium.rank and f.stage != Stage.trust
                    for f in findings)
    chain = sum([present(Stage.collection), present(Stage.exfiltration), present(Stage.evasion),
                 present(Stage.persistence), present(Stage.impact)])
    if auto_exec and chain >= 2:
        risk = risk + (1 - risk) * 0.5
    elif auto_exec and chain == 1:
        risk = risk + (1 - risk) * 0.2
    # A typosquat alone is suspicious; a typosquat that also runs code automatically is very likely malicious.
    if any(f.rule == "NAME-TYPOSQUAT" for f in findings) and auto_exec:
        risk = risk + (1 - risk) * 0.35
    stage_scores = {s.value: 0 for s in STAGE_ORDER}
    for f in findings:
        if f.rule == "INTEL-VULN":
            continue
        stage_scores[f.stage.value] = max(stage_scores[f.stage.value], int(round(contribution(f) * 100)))
    # Calibration: many medium signals (build scripts that download, compile and read config) must not add up to an
    # alarm on their own. "suspicious" or worse needs at least one high-severity signal.
    strong = any(f.severity.rank >= Severity.high.rank and f.confidence >= 0.5 and f.rule != "INTEL-VULN" for f in findings)
    if not strong:
        risk = min(risk, (THRESHOLDS["suspicious"] - 5) / 100)
    return int(round(min(risk, 1.0) * 100)), stage_scores


def verdict(score: int) -> str:
    if score >= THRESHOLDS["malicious"]:
        return "malicious"
    if score >= THRESHOLDS["suspicious"]:
        return "suspicious"
    if score >= THRESHOLDS["low"]:
        return "low"
    return "clean"


# --------------------------------------------------------------------------------- story
def _ev(f: Finding, key: str, default: str = "") -> str:
    v = f.evidence.get(key)
    return str(v) if v not in (None, "") else default


WHEN = {"install": "as soon as it is installed", "startup": "every time Python starts", "import": "as soon as it is imported",
        "runtime": "when its functions are called", "sandbox": "in the sandbox"}


def sentence(f: Finding) -> str:
    when = WHEN.get(f.context or "", "")
    r = f.rule
    t = _ev(f, "target")
    if r == "INTEL-MALICIOUS":
        return f"It is a known malicious package ({t}): {_ev(f, 'detail', 'reported to OSV / OpenSSF')}."
    if r == "INTEL-HOLDING":
        return "npm has already removed it for being malicious and replaced it with a security placeholder."
    if r == "NAME-TYPOSQUAT":
        return f"Its name imitates the popular package '{t}' ({_ev(f, 'detail')}), a common way to trick people into installing it."
    if r == "NAME-COMBOSQUAT":
        return f"Its name wraps the popular package '{t}' with extra words, which is how combosquatting attacks look."
    if r == "CONFUSION-INTERNAL":
        return f"Its name matches your internal namespace '{t}', so your build could pull it instead of your private package."
    if r == "CONFUSION-VERSION":
        return f"It uses an unusually high version number ({t}), a trick to win over private packages with the same name."
    if r == "HOOK-NPM":
        return f"It runs a '{t}' script automatically during npm install: {_ev(f, 'detail')[:90]}."
    if r == "HOOK-SETUP-CMDCLASS":
        return "Its setup.py replaces pip's install command, so its own code runs during installation."
    if r == "HOOK-PTH":
        return "It installs a .pth file that runs code every time Python starts, in every program."
    if r == "OBF-EXEC-DECODED":
        return f"It hides code in an encoded blob and executes it {when}."
    if r == "PAYLOAD-DECODED":
        return f"Vigil decoded a hidden {_ev(f, 'encoding', 'encoded')} payload ({_ev(f, 'size')} bytes) — shown below."
    if r == "OBF-JS-OBFUSCATOR":
        return "Its code is machine-obfuscated so it cannot be read."
    if r == "EXFIL-FLOW":
        labels = f.evidence.get("labels") or []
        what = ", ".join({"env": "your environment variables", "secret": "credential files", "envsecret": "secret tokens",
                          "recon": "your hostname and username", "envpart": "data derived from your environment"}.get(x, x) for x in labels) or "sensitive data"
        return f"It sends {what} to {t or 'a remote server'} {when}."
    if r == "COLLECT-ENV-DUMP":
        return f"It collects all of your environment variables {when}."
    if r == "COLLECT-SECRET-FILE":
        return f"It reads credential files such as {t} {when}."
    if r == "COLLECT-BROWSER":
        return "It looks for browser passwords, cookies or Discord tokens."
    if r == "COLLECT-WALLET":
        return "It looks for cryptocurrency wallets."
    if r == "COLLECT-RECON":
        return f"It fingerprints your machine (hostname, username, home folder) {when}."
    if r == "NET-IOC":
        return f"It contacts {t}, a {_ev(f, 'detail', 'service')} that attackers use to receive stolen data."
    if r == "NET-DOWNLOAD-EXEC":
        return f"It downloads more code from the internet and runs it {when}."
    if r == "NET-RAW-IP":
        return f"It connects to a hard-coded IP address ({t}) {when}."
    if r == "NET-CALL":
        host = _ev(f, "host")
        return f"It makes network requests{(' to ' + host) if host else ''} {when}."
    if r == "EXEC-SHELL":
        return f"It runs shell commands {when}."
    if r == "PERSIST":
        return f"It writes to {t or 'start-up files'} so it keeps running after a restart."
    if r == "IMPACT-REVSHELL":
        return "It opens a reverse shell that gives an attacker remote control."
    if r == "IMPACT-MINER":
        return "It contains a cryptocurrency miner."
    if r == "WORM-PROPAGATE":
        return "It tries to use stolen tokens to publish more packages (worm behaviour)."
    if r == "DYN-HONEYTOKEN":
        return f"In the sandbox it stole fake credentials Vigil planted and sent them to {t}. This is proof of data theft."
    if r == "DYN-NETWORK":
        return f"In the sandbox it tried to reach {t} during installation."
    if r == "DYN-SECRET-READ":
        return f"In the sandbox it opened {t}."
    if r == "DYN-PROCESS":
        return f"In the sandbox it launched {t}."
    if r == "DYN-PERSIST":
        return f"In the sandbox it modified {t}."
    if r == "REP-PROVENANCE-LOST":
        return "Earlier releases were signed by CI but this one was not, which often means a stolen publish token."
    if r == "REP-NEW-PUBLISHER":
        return f"This release was published by a different account ({t}) than the previous one."
    if r == "MANIFEST-CONFUSION":
        return "The registry shows different metadata from what is actually inside the package."
    if r == "DEP-MALICIOUS":
        return f"It depends on {t}, a known malicious package."
    if r == "DEP-TYPOSQUAT":
        return f"It depends on {t}, which looks like a typosquat."
    if r == "CONFUSION-UNCLAIMED":
        return "Nobody has published this name on the public registry, so an attacker could claim it (dependency confusion)."
    if r == "DEP-INSTALL-SCRIPT":
        return "It runs code at install time."
    if r == "DEP-DEPRECATED":
        return f"This release is deprecated or yanked: {_ev(f, 'detail')[:120]}."
    if r == "REP-NEW-RELEASE":
        return f"This version was released very recently ({_ev(f, 'detail')})."
    if r == "DEP-REMOTE":
        return f"It is installed from {t[:80] or 'a URL'} instead of the registry, bypassing registry malware checks."
    if r == "INTEL-VULN":
        return f"It has known vulnerabilities ({t[:80]})."
    if r == "EXEC-DYNAMIC":
        return f"It evaluates dynamically built code {when}."
    if r == "PROV-INVALID":
        return "Its signed provenance failed verification."
    if r == "PROV-MISMATCH":
        return f"Its signed provenance says it was built from {t}, not the repository its metadata claims."
    if r == "REP-NEW":
        return "The package itself is brand new."
    return f"{f.title}."


def build_story(res: ScanResult) -> None:
    fs = [f for f in res.findings if f.severity.rank >= Severity.medium.rank or f.rule in ("HOOK-NPM",)]
    by_stage: dict[Stage, list[Finding]] = defaultdict(list)
    for f in fs:
        by_stage[f.stage].append(f)
    story: list[str] = []
    for st in STAGE_ORDER:
        items = sorted(by_stage.get(st, []), key=lambda f: (-f.severity.rank, -f.confidence))
        seen_rules = set()
        for f in items:
            if f.rule in seen_rules or len(seen_rules) >= 2:
                continue
            seen_rules.add(f.rule)
            s = sentence(f)
            if s not in story:
                story.append(s)
    res.story = story[:9]
    name = res.name
    sugg = res.name_analysis.suggestion
    inst = "npm install" if res.ecosystem == "npm" else "pip install"
    if res.verdict == "malicious":
        res.headline = f"{name} {res.version} shows clear signs of a supply-chain attack."
        res.recommendation = ("Do not install it. If it is already installed, remove it, treat the machine as compromised, "
                              "and rotate every credential it could reach (cloud keys, npm/PyPI/GitHub tokens, SSH keys).")
    elif res.verdict == "suspicious":
        res.headline = f"{name} {res.version} does risky things automatically and needs a closer look."
        res.recommendation = "Review the flagged code before installing, or install it only inside an isolated environment."
    elif res.verdict == "low":
        res.headline = f"{name} {res.version} looks mostly safe, with a few things worth knowing."
        res.recommendation = "No sign of malicious behaviour. Check the notes below, then install as usual."
    else:
        res.headline = f"No signs of malicious behaviour in {name} {res.version}."
        res.recommendation = "Safe to install based on everything Vigil checked."
    if sugg and any(f.rule in ("NAME-TYPOSQUAT", "NAME-COMBOSQUAT") for f in res.findings):
        res.recommendation += f" Did you mean '{sugg}'? Install it with: {inst} {sugg}"
    if not res.story:
        res.story = ["Nothing in this package runs automatically or touches secrets, the network or start-up files in a suspicious way."]
