"""Rule catalog: every finding Vigil can raise, with its kill-chain stage and
severity per execution context.

Contexts
  install  code that runs automatically when the package is installed
  startup  code that runs every time Python starts (.pth files)
  import   code that runs as soon as the package is imported/required
  runtime  code that only runs when your program calls it
  dormant  tests, docs, CI scripts and vendored tooling that nothing runs automatically
"""
from __future__ import annotations

from dataclasses import dataclass

from ..models import Finding, Severity, Stage

S = Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    stage: Stage
    install: Severity
    import_: Severity
    runtime: Severity
    description: str

    def severity(self, context: str | None) -> Severity:
        if context in ("install", "startup"):
            return self.install
        if context == "import":
            return self.import_
        if context in ("metadata", "name", "intel", "sandbox", "provenance", None):
            return self.install
        if context == "dormant":  # tests, docs, CI scripts, vendored tooling: never run on install or import
            return self.runtime if self.runtime.rank <= Severity.low.rank else Severity.low
        return self.runtime


_R = [
    # ---- execution / install hooks -------------------------------------------------
    Rule("HOOK-NPM", "Runs scripts automatically during install", "install-hook", Stage.execution, S.low, S.low, S.low,
         "npm runs preinstall/install/postinstall scripts with your user's permissions the moment you install the package. "
         "Most packages don't need them; attackers almost always use them."),
    Rule("HOOK-INLINE", "Install script runs inline code", "install-hook", Stage.execution, S.medium, S.medium, S.medium,
         "The install hook passes code directly to an interpreter (node -e / python -c) so the code never appears in a file."),
    Rule("HOOK-GYP-CMD", "binding.gyp runs a shell command at install", "install-hook", Stage.execution, S.medium, S.medium, S.medium,
         "node-gyp evaluates <!(...) command expansions in binding.gyp during install, which runs arbitrary commands."),
    Rule("HOOK-SETUP-CMDCLASS", "setup.py replaces the install command", "install-hook", Stage.execution, S.medium, S.medium, S.medium,
         "A custom cmdclass in setup.py lets the package run its own code during pip install. A classic malware entry point."),
    Rule("HOOK-PTH", ".pth file runs code every time Python starts", "install-hook", Stage.execution, S.high, S.high, S.high,
         "Lines in a .pth file that start with 'import' are executed on every Python start-up, for every program, forever."),
    Rule("HOOK-BUILD-BACKEND", "Package ships its own build backend", "install-hook", Stage.execution, S.medium, S.medium, S.medium,
         "pyproject.toml points pip at an in-tree build backend, so package code runs while it is being built."),
    Rule("MANIFEST-CONFUSION", "Registry metadata does not match the package contents", "manifest", Stage.evasion, S.high, S.high, S.high,
         "The scripts or dependencies the registry shows differ from the package.json inside the tarball (manifest confusion). "
         "Security tools that only read registry metadata are blind to what actually runs."),
    Rule("DEP-UNTRUSTED-URL", "Dependency downloaded from a raw IP or unencrypted address", "dependency", Stage.delivery,
         S.high, S.high, S.high,
         "A dependency is fetched from a bare IP address or over plain http instead of the registry. Published "
         "packages essentially never do this; it is how attackers pull in a payload that the registry never saw."),
    Rule("DEP-REMOTE", "Dependency is fetched from a URL or git, not the registry", "manifest", Stage.delivery, S.medium, S.medium, S.medium,
         "Dependencies pulled from arbitrary URLs bypass registry malware scanning and can change at any time."),
    Rule("BIN-EXECUTABLE", "Ships a compiled executable", "binary", Stage.execution, S.low, S.low, S.info,
         "The package contains a native executable that cannot be reviewed as source code."),
    Rule("BIN-EXEC-HOOK", "Install script runs a bundled executable", "binary", Stage.execution, S.high, S.high, S.high,
         "An opaque binary inside the package is executed during installation."),
    # ---- code execution ---------------------------------------------------------------
    Rule("EXEC-SHELL", "Runs shell commands", "process", Stage.execution, S.high, S.medium, S.info,
         "Spawns processes or shell commands. Normal for build tools; dangerous when it happens automatically at install or import."),
    Rule("EXEC-DYNAMIC", "Evaluates dynamically built code", "process", Stage.evasion, S.high, S.medium, S.low,
         "eval/exec/new Function on a value computed at run time hides what code actually executes."),
    Rule("NATIVE-SHELLCODE", "Allocates executable memory (shellcode loader)", "process", Stage.execution, S.critical, S.critical, S.high,
         "Uses VirtualAlloc/mmap with execute permission via ctypes, the standard way to run injected machine code."),
    # ---- obfuscation --------------------------------------------------------------------
    Rule("OBF-EXEC-DECODED", "Executes a hidden, encoded payload", "obfuscation", Stage.evasion, S.critical, S.critical, S.high,
         "Code is decoded (base64/hex/zlib/marshal) and immediately executed. Legitimate packages have no reason to do this."),
    Rule("OBF-BLOB", "Contains a large encoded blob", "obfuscation", Stage.evasion, S.medium, S.low, S.info,
         "A long high-entropy string that looks like base64 or hex-encoded data or code."),
    Rule("OBF-JS-OBFUSCATOR", "Code is machine-obfuscated", "obfuscation", Stage.evasion, S.high, S.high, S.medium,
         "Hex-named variables (_0x…), rotated string arrays and escaped strings: the fingerprint of javascript-obfuscator."),
    Rule("OBF-PYARMOR", "Code is encrypted with PyArmor", "obfuscation", Stage.evasion, S.high, S.medium, S.medium,
         "The source is encrypted so it cannot be reviewed. Used by commercial software and by a lot of PyPI malware."),
    Rule("OBF-CHARCODES", "Builds strings from character codes", "obfuscation", Stage.evasion, S.medium, S.medium, S.low,
         "Strings are assembled with chr()/String.fromCharCode() to hide URLs, commands or module names from scanners."),
    Rule("OBF-MINIFIED-HOOK", "Install script is minified or packed", "obfuscation", Stage.evasion, S.medium, S.low, S.info,
         "Install-time code is packed into very long lines, which makes review hard."),
    Rule("OBF-HIDDEN-URL", "Hides a web address in encoded text", "obfuscation", Stage.evasion, S.high, S.high, S.medium,
         "A URL is stored base64- or hex-encoded and decoded at run time. Legitimate code has no reason to hide where "
         "it connects; malware does it so the endpoint does not show up in a review or a simple search."),
    Rule("PAYLOAD-DECODED", "Hidden payload decoded", "obfuscation", Stage.evasion, S.medium, S.medium, S.low,
         "Vigil decoded an embedded payload. What it does is analysed and reported separately."),
    # ---- network -----------------------------------------------------------------------------
    Rule("NET-CALL", "Makes network requests", "network", Stage.exfiltration, S.high, S.medium, S.info,
         "Opens HTTP or socket connections. Expected for network libraries; a strong warning sign at install time."),
    Rule("NET-DNS", "DNS lookup of a constructed hostname", "network", Stage.exfiltration, S.high, S.high, S.low,
         "Looks up a hostname built at run time. Encoding stolen data into DNS queries is a common exfiltration trick "
         "because DNS usually passes firewalls."),
    Rule("NET-RAW-IP", "Talks to a hard-coded IP address", "network", Stage.exfiltration, S.high, S.medium, S.low,
         "Connecting to a literal IP address instead of a domain is typical of command-and-control servers."),
    Rule("NET-IOC", "Contacts a known exfiltration endpoint", "network", Stage.exfiltration, S.critical, S.critical, S.medium,
         "References a service that attackers commonly use to receive stolen data (request catchers, chat webhooks, tunnels, paste sites)."),
    Rule("NET-DOWNLOAD-EXEC", "Downloads and runs code", "network", Stage.execution, S.critical, S.critical, S.high,
         "Fetches code or a binary from the internet and executes it, so the real payload never appears in the package."),
    # ---- collection ---------------------------------------------------------------------------
    Rule("COLLECT-ENV-DUMP", "Collects all environment variables", "secrets", Stage.collection, S.high, S.high, S.low,
         "Serialises the entire environment, which usually contains cloud keys, CI tokens and passwords."),
    Rule("COLLECT-ENV-SECRET", "Reads secret environment variables", "secrets", Stage.collection, S.medium, S.low, S.info,
         "Reads environment variables whose names suggest tokens, keys or passwords."),
    Rule("COLLECT-RECON", "Fingerprints the host", "recon", Stage.collection, S.medium, S.low, S.info,
         "Collects hostname, username, home directory or network interfaces. Dependency-confusion probes send exactly this."),
    Rule("COLLECT-SECRET-FILE", "Reads credential files", "secrets", Stage.collection, S.critical, S.critical, S.medium,
         "Accesses files such as ~/.ssh keys, ~/.aws/credentials, ~/.npmrc or .git-credentials."),
    Rule("COLLECT-BROWSER", "Targets browser passwords, cookies or Discord tokens", "secrets", Stage.collection, S.critical, S.critical, S.high,
         "References browser credential stores or Discord token storage, the hallmark of info-stealer malware."),
    Rule("COLLECT-WALLET", "Targets cryptocurrency wallets", "secrets", Stage.collection, S.critical, S.critical, S.high,
         "References crypto wallet files or browser wallet extensions."),
    Rule("EXFIL-FLOW", "Sends sensitive data over the network", "exfiltration", Stage.exfiltration, S.critical, S.critical, S.high,
         "Taint analysis traced data from a sensitive source (environment, credential files, host details) into a network call."),
    # ---- persistence / impact --------------------------------------------------------------
    Rule("PERSIST", "Installs itself to survive restarts", "persistence", Stage.persistence, S.critical, S.high, S.medium,
         "Writes to shell start-up files, cron, systemd, Windows Run keys, start-up folders or CI workflows."),
    Rule("IMPACT-REVSHELL", "Opens a reverse shell", "impact", Stage.impact, S.critical, S.critical, S.critical,
         "Connects a shell to a remote machine, giving an attacker interactive control."),
    Rule("IMPACT-MINER", "Contains a cryptocurrency miner", "impact", Stage.impact, S.critical, S.critical, S.high,
         "References mining pools or miner binaries."),
    Rule("IMPACT-DESTRUCTIVE", "Deletes or wipes files", "impact", Stage.impact, S.high, S.high, S.medium,
         "Recursively deletes the home directory or system paths."),
    Rule("WORM-PROPAGATE", "Tries to republish itself with stolen tokens", "impact", Stage.impact, S.critical, S.critical, S.high,
         "Uses npm/GitHub tokens to publish packages or create repositories and workflows: worm behaviour seen in Shai-Hulud."),
    # ---- name / metadata / intel ------------------------------------------------------------------
    Rule("NAME-TYPOSQUAT", "Name imitates a popular package", "typosquatting", Stage.delivery, S.high, S.high, S.high,
         "The name is a near-copy of a much more popular package, the classic way to trick people into installing malware."),
    Rule("NAME-COMBOSQUAT", "Name adds words to a popular package", "typosquatting", Stage.delivery, S.medium, S.medium, S.medium,
         "The name wraps a popular package name with extra words (e.g. -js, python-, -utils)."),
    Rule("CONFUSION-INTERNAL", "Name matches your internal namespace", "dependency-confusion", Stage.delivery, S.critical, S.critical, S.critical,
         "A public package uses a name from your private namespace. Build tools may prefer it over your internal package."),
    Rule("CONFUSION-UNCLAIMED", "Dependency name is not claimed on the public registry", "dependency-confusion", Stage.delivery,
         S.high, S.high, S.high,
         "Your project depends on a name nobody has published publicly. If any machine resolves it against the public "
         "registry, an attacker can register the name and their code will be installed. Claim the name or use a scope."),
    Rule("REP-NEW-RELEASE", "Version released in the last few days", "reputation", Stage.trust, S.low, S.low, S.low,
         "Compromised releases of popular packages are usually caught within days. Waiting a little before adopting "
         "brand-new versions (a 'cooldown') avoids most of them."),
    Rule("DEP-INSTALL-SCRIPT", "Runs code when installed", "install", Stage.execution, S.low, S.low, S.low,
         "This dependency runs a script at install time. That is normal for native modules, and it is how most "
         "npm attacks execute."),
    Rule("DEP-DEPRECATED", "Deprecated or yanked release", "reputation", Stage.trust, S.low, S.low, S.low,
         "The maintainers marked this release as deprecated or yanked it."),
    Rule("CONFUSION-VERSION", "Suspiciously high version number", "dependency-confusion", Stage.delivery, S.medium, S.medium, S.medium,
         "Versions like 99.0.0 are used to win version resolution against a private package of the same name."),
    Rule("REP-NEW", "Very new package", "reputation", Stage.trust, S.low, S.low, S.low,
         "Most malicious packages are removed within days, so brand-new packages carry more risk."),
    Rule("REP-NEW-PUBLISHER", "Published by a different account than the previous release", "reputation", Stage.delivery, S.medium, S.medium, S.medium,
         "A change of publisher between releases is how hijacked-account attacks (ua-parser-js, coa, rc) looked."),
    Rule("REP-PROVENANCE-LOST", "Release lost its signed provenance", "provenance", Stage.delivery, S.high, S.high, S.high,
         "Earlier releases were built and signed by CI, this one was not: typical when a publish token is stolen."),
    Rule("REP-NO-SOURCE", "No source repository", "reputation", Stage.trust, S.info, S.info, S.info,
         "The package does not link to source code, so its contents cannot be compared with a public repository."),
    Rule("REP-EMPTY", "Package has almost no content or description", "reputation", Stage.trust, S.low, S.low, S.low,
         "Placeholder-like packages with an install script and little else are typical of probes and malware."),
    Rule("PROV-MISMATCH", "Provenance points at a different repository", "provenance", Stage.delivery, S.high, S.high, S.high,
         "The signed build provenance names a different source repository than the package metadata claims."),
    Rule("PROV-INVALID", "Provenance signature failed verification", "provenance", Stage.delivery, S.high, S.high, S.high,
         "The attached Sigstore bundle did not verify, or does not cover this exact artifact."),
    Rule("INTEL-MALICIOUS", "Known malicious package", "threat-intel", Stage.delivery, S.critical, S.critical, S.critical,
         "This package version is listed as malware by OSV / the OpenSSF malicious-packages feed."),
    Rule("INTEL-HOLDING", "Removed by the registry for security reasons", "threat-intel", Stage.delivery, S.critical, S.critical, S.critical,
         "npm replaced this package with a security placeholder after it was found to be malicious."),
    Rule("INTEL-VULN", "Has known vulnerabilities", "vulnerability", Stage.trust, S.low, S.low, S.low,
         "Published CVEs/GHSAs affect this version. Not malware, but worth upgrading."),
    Rule("DEP-MALICIOUS", "Depends on a known malicious package", "threat-intel", Stage.delivery, S.critical, S.critical, S.critical,
         "One of the packages this one pulls in is listed as malware by OSV / OpenSSF (the event-stream attack worked this way)."),
    Rule("DEP-TYPOSQUAT", "Depends on a package with a look-alike name", "typosquatting", Stage.delivery, S.medium, S.medium, S.medium,
         "A dependency's name imitates a popular package."),
    # ---- dynamic ---------------------------------------------------------------------------------
    Rule("DYN-HONEYTOKEN", "Stole planted fake secrets", "sandbox", Stage.exfiltration, S.critical, S.critical, S.critical,
         "In the sandbox, a fake credential Vigil planted was seen leaving the package. This is proof of data theft."),
    Rule("DYN-NETWORK", "Tried to reach the internet during install", "sandbox", Stage.exfiltration, S.high, S.medium, S.medium,
         "In the sandbox, the package attempted outbound connections or DNS lookups."),
    Rule("DYN-SECRET-READ", "Opened credential files in the sandbox", "sandbox", Stage.collection, S.critical, S.high, S.high,
         "In the sandbox, the package opened planted credential files."),
    Rule("DYN-PROCESS", "Spawned suspicious processes in the sandbox", "sandbox", Stage.execution, S.high, S.medium, S.medium,
         "In the sandbox, the package launched shells, downloaders or other unexpected programs."),
    Rule("DYN-PERSIST", "Modified start-up files in the sandbox", "sandbox", Stage.persistence, S.critical, S.high, S.high,
         "In the sandbox, the package wrote to shell start-up files, cron, or other persistence locations."),
    Rule("DYN-DROP", "Dropped files outside its install folder", "sandbox", Stage.persistence, S.medium, S.medium, S.low,
         "In the sandbox, the package created files outside its own directory."),
]

RULES: dict[str, Rule] = {r.id: r for r in _R}


def make(rule_id: str, context: str | None, *, confidence: float = 0.75, severity: Severity | None = None,
         title: str | None = None, source: str = "static", **kw) -> Finding:
    r = RULES[rule_id]
    return Finding(
        rule=rule_id,
        title=title or r.title,
        severity=severity or r.severity(context),
        stage=r.stage,
        category=r.category,
        confidence=confidence,
        description=r.description,
        context=context,
        source=source,
        **kw,
    )
