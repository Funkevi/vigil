<div align="center">

<img src="web/public/favicon.svg" width="72" alt="" />

# Vigil

### Know what an npm or PyPI package does *before* it runs.

Vigil reads a package's code, detonates it in a gVisor sandbox full of fake secrets, checks who really built it with
Sigstore, and tells you in plain English whether it is safe to install.

[![tests](https://github.com/Funkevi/vigil/actions/workflows/tests.yml/badge.svg)](https://github.com/Funkevi/vigil/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab)
![ecosystems](https://img.shields.io/badge/ecosystems-npm%20%7C%20PyPI-8b5cf6)
![sandbox](https://img.shields.io/badge/sandbox-gVisor-22d3ee)
![provenance](https://img.shields.io/badge/provenance-Sigstore%20%2F%20SLSA-2dd4bf)
[![license](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

<img src="docs/demo.gif" width="900" alt="Vigil demo: a live scan of a real typosquat, real malware from the DataDog dataset, a real sandbox run, a project audit, a version diff and the benchmark page" />

<sub>Every frame above is real: live registry packages, real malware from the public DataDog dataset (read in memory,
never run) and Vigil's own lockfile. Recorded by <a href="scripts/record_demo.py"><code>scripts/record_demo.py</code></a>.</sub>

</div>

---

## Proof, in numbers

Measured on **real malware**, not synthetic samples: 596 npm and PyPI packages from the public
[DataDog malicious-software-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset), plus
popular legitimate packages that were never used to tune Vigil.
Code and metadata analysis only; known-malware feeds are **switched off** for these numbers, so they measure what Vigil
would see on day zero.

| | Result |
|---|---|
| Malware caught (recall) | **78.4%** (467 / 596) |
| False alarms, legitimate packages never seen during development | **2.0%** (6 / 296) |
| Precision on the benchmark | **99.8%** |
| With OSV / OpenSSF malware reports switched on | recall **95.6%** |
| Median scan time per package | 13 s (home connection, 10 scans in parallel) |

Full method, per-ecosystem and per-category results, ablations and the honest caveats are in
[Evaluation](#evaluation-precision-and-recall). Everything is reproducible with two commands.

---

## See it

| | |
|---|---|
| <img src="docs/images/home.png" alt="Home page with search, sandbox status and live demo" /> **Home.** One search box, npm/PyPI toggle, upload a `.tgz` / `.whl`. | <img src="docs/images/typosquat.png" alt="Report for the real npm typosquat lodahs" /> **A real typosquat.** `lodahs` (imitating `lodash`), scanned live. |
| <img src="docs/images/malware-overview.png" alt="Report for real worm malware url-encode-decode" /> **Real worm malware** (DataDog sample `url-encode-decode@1.0.1`): verdict, headline and what to do. | <img src="docs/images/attack-flow.png" alt="Attack flow diagram reconstructed from the code" /> **How the attack works,** rebuilt from the code: gets in → gathers → hides. |
| <img src="docs/images/findings.png" alt="Findings list for the argoncrypt sample" /> **Findings** with file, line, evidence and kill-chain stage (`argoncrypt@1.2.1`). | <img src="docs/images/decoded-code.png" alt="Decoded hidden payloads" /> **Hidden payloads decoded**: base64/hex/zlib unwrapped and analysed. |
| <img src="docs/images/sandbox.png" alt="Sandbox report for is-number" /> **gVisor sandbox**: real install + import with honeytokens and a fake internet (`is-number`). | <img src="docs/images/provenance.png" alt="Sigstore provenance for express" /> **Provenance**: Sigstore-verified SLSA chain, source → build → artifact (`express`). |
| <img src="docs/images/project.png" alt="Project audit of Vigil's own lockfile" /> **Project audit** of a lockfile: 119 real dependencies, riskiest deep-scanned. | <img src="docs/images/diff.png" alt="Diff of axios 1.7.8 and 1.7.9" /> **Version diff** to spot hijacked releases (`axios` 1.7.8 → 1.7.9). |
| <img src="docs/images/accuracy.png" alt="Accuracy page with benchmark results" /> **Accuracy** page: the live benchmark behind the numbers above. | <img src="docs/images/themes.png" alt="Theme picker" /> **Eight themes**, including light, paper and high contrast. |

<details>
<summary>More screenshots: PyPI malware, light theme, mobile, history</summary>

| | |
|---|---|
| <img src="docs/images/pypi-malware.png" alt="Real PyPI malware report" /> Real PyPI malware (`pycolorlib3`) | <img src="docs/images/malware-light.png" alt="Malware report in the Paper theme" /> Paper theme |
| <img src="docs/images/theme-ocean.png" alt="Ocean theme" /> Ocean theme | <img src="docs/images/history.png" alt="Scan history" /> History |
| <img src="docs/images/clean-package.png" alt="Clean package report" /> A clean, signed package (`express`) | <img src="docs/images/mobile.png" width="240" alt="Mobile layout" /> Phone layout |

</details>

---

## What makes Vigil different

Most supply-chain scanners either match names against a blocklist or grep for scary strings. Vigil tries to
*understand* the package and *prove* what it does:

1. **It follows the code that actually runs at install time.** npm lifecycle hooks, `node -e`, scripts those hooks
   spawn (`child_process.spawn('node', ['setup_bun.js'])`, `new Worker(...)`), `binding.gyp` commands, `setup.py`
   with custom `cmdclass`, in-tree PEP 517 backends, and `.pth` files that run on every Python start. Every finding
   carries the **context** it runs in (install, startup, import, runtime, dormant), and severity depends on it. That
   is how it catches install-time attacks without flagging every library that has a `subprocess` call somewhere.
2. **Real taint tracking on real ASTs.** Python `ast` and JavaScript `tree-sitter` follow data from secret sources
   (`process.env`, `~/.npmrc`, `~/.aws/credentials`, browser stores, Discord tokens) into network sinks, including
   callbacks: code that downloads and `eval`s inside an `https.get` callback, or calls
   `Function.constructor` on a response.
3. **It unwraps what attackers hide.** Base64/hex/zlib/`marshal` payloads are decoded recursively and analysed again;
   base64 strings that decode to URLs, JSON "dead-drop" services and paste sites used as command-and-control are
   recognised.
4. **Correlation, not just alerts.** Host fingerprinting + an attacker-style endpoint + a send in the same file
   becomes one high-confidence exfiltration finding. Findings are mapped onto a kill chain and told as a story:
   *runs on install → reads your secrets → hides → sends them here*.
5. **Proof from a sandbox, not guesses.** Packages are installed and imported inside **gVisor** with no network,
   planted honeytokens (fake AWS keys, GitHub/npm tokens, SSH keys) and a fake internet that terminates DNS, HTTP and
   TLS. If a honeytoken shows up in outbound traffic, that is proof of theft, shown byte for byte.
6. **Provenance tied to the bytes.** Sigstore bundles are verified (Fulcio chain, Rekor inclusion, DSSE), the in-toto
   digest is matched to the tarball Vigil downloaded, and the build repository is compared to the one the package
   claims, resolving renamed or transferred GitHub repositories by their permanent repository id.
7. **An honest benchmark.** Real malware, held-out benign sets, a development/test split, ablations, per-category
   recall, and threat-intel excluded from the headline so the number reflects day-zero detection. Misses and false
   alarms are published, not hidden.

---

## Architecture

<p align="center"><img src="docs/architecture.svg" width="100%" alt="Vigil architecture: clients, FastAPI server, scan engine (registry, static, name, intel, provenance, scoring, SBOM) and the gVisor sandbox with honeytokens and a sinkhole" /></p>

<details>
<summary>Same diagram as Mermaid source</summary>

```mermaid
flowchart LR
    subgraph Clients
        UI["Web app<br/>React 19 · Vite"]
        CLI["CLI<br/>Typer · Rich"]
        GHA["GitHub Action<br/>SARIF upload"]
    end

    subgraph Server["FastAPI server"]
        API["REST API<br/>+ SSE progress"]
        JOBS["Job runner"]
        DB[("SQLite<br/>history + cache")]
    end

    subgraph Engine["Scan engine (Python)"]
        REG["Registry clients<br/>npm · PyPI<br/>hash-checked, in-memory unpack"]
        STATIC["Static analysis<br/>Python ast · tree-sitter JS · shell<br/>taint · decoding · correlation"]
        NAME["Name analysis<br/>typosquat · dependency confusion"]
        INTEL["Threat intel<br/>OSV / OpenSSF · IOC list · reputation"]
        PROV["Provenance<br/>Sigstore · SLSA · PEP 740"]
        SCORE["Scoring<br/>kill chain · noisy-OR"]
        SBOM["SBOM<br/>CycloneDX 1.6 · SPDX 2.3"]
    end

    subgraph Sandbox["Sandbox (Docker + gVisor runsc)"]
        A["Stage A: fetch deps<br/>scripts off"]
        B["Stage B: install + import<br/>network off · strace"]
        HT["Honeytokens"]
        SINK["Sinkhole<br/>fake DNS / HTTP / TLS"]
    end

    UI --> API
    CLI --> JOBS
    GHA --> CLI
    API --> JOBS --> REG
    JOBS <--> DB
    REG --> STATIC & NAME & INTEL & PROV
    REG --> A --> B
    HT -.-> B
    B -.-> SINK
    STATIC & NAME & INTEL & PROV & B --> SCORE
    SCORE --> SBOM
    SCORE --> API
```

</details>

A scan downloads the artifact (hash checked against the registry), unpacks it **in memory** with size, ratio and path
limits, and runs the analyses in parallel. Package code never executes on the host: only inside the sandbox, and only
when you ask for dynamic analysis.

---
## Contents

[Proof](#proof-in-numbers) · [Screenshots](#see-it) · [What's different](#what-makes-vigil-different) ·
[Architecture](#architecture) · [Why](#why-this-exists) · [What it detects](#what-it-detects) ·
[How it works](#how-it-works) · [Features](#features) · [Web app](#the-web-app) · [CLI and CI](#cli-and-ci) ·
[Tech stack](#tech-stack) · [Sandbox](#sandbox-design) · [Provenance](#provenance-sigstore-and-slsa) ·
[SBOM](#sbom) · [Scoring](#risk-scoring) · [Evaluation](#evaluation-precision-and-recall) ·
[Getting started](#getting-started) · [Windows app](#windows-desktop-app) · [Deployment](#deployment) · [API](#api) · [Layout](#project-layout) ·
[Security](#security-of-vigil-itself) · [Limitations](#limitations) · [Roadmap](#roadmap)

---

## Why this exists

Open-source registries are the easiest way into a company's machines. An attacker does not need to break your firewall; they only need you to type `npm install reqeusts` instead of `requests`, or to publish `your-company-internal-utils@99.0.0` on the public registry and wait for your build server to pick it up.

Real attacks this kind of tool is built to catch:

| Attack | Technique |
|---|---|
| `event-stream` (2018) | Maintainer handed over the package; a new dependency (`flatmap-stream`) hid an encrypted payload that stole crypto wallets. |
| `ua-parser-js`, `coa`, `rc` (2021) | Maintainer accounts hijacked; new versions ran a cryptominer and password stealer at install time. |
| Dependency confusion (Birsan, 2021) | Public packages named like companies' private ones, with a very high version number, phoned home from inside Apple, Microsoft and others. |
| PyPI typosquats (ongoing) | Hundreds of packages like `colourama`, `reqeusts`, `python3-dateutil` steal Discord tokens, browser passwords and environment variables from `setup.py`. |
| `xz-utils` style takeovers | Long-trusted maintainers ship an obfuscated payload in a release that differs from the source repository — exactly what provenance checks reveal. |

Most developers have no way to look inside a package before running it. Vigil makes that a single click.

---

## What it detects

| Threat | How Vigil finds it |
|---|---|
| **Typosquatting** | Compares the name against the top ~10,000 npm and PyPI packages using Damerau–Levenshtein distance, separator confusion (`python-dateutil` vs `python_dateutil`), homoglyphs (`rn`/`m`, `l`/`1`, `0`/`o`), keyboard slips, prefix/suffix combosquats (`requests-py`, `node-lodash`) and npm scope squatting. Weighted by how much more popular the look-alike target is. |
| **Dependency confusion** | Flags names matching your internal scopes/prefixes that exist on the public registry, absurd version numbers (`99.0.0`), brand-new single-version packages, and the classic recon payload (hostname + username + cwd sent over DNS/HTTP). For projects it finds private names that are *unclaimed* publicly and warns about `--extra-index-url`. |
| **Malicious install scripts** | Parses `preinstall` / `install` / `postinstall`, `binding.gyp` command expansion, `setup.py` (including custom `cmdclass`), in-tree PEP 517 build backends and `.pth` startup files, then follows the code they actually run. |
| **Obfuscation** | High-entropy blobs, `exec(base64…)`, `eval(atob(…))`, `new Function`, `marshal`/`zlib` loaders, `javascript-obfuscator` `_0x` patterns, `String.fromCharCode` chains, PyArmor. Hidden payloads are **decoded and analysed recursively** and shown to you. |
| **Network calls in install hooks** | `requests`, `urllib`, `socket`, `http(s)`, `fetch`, `net`, `dns` (DNS exfiltration), `curl | sh`, `powershell -enc`. |
| **Secret and environment theft** | `os.environ` / `process.env` dumps, reads of `~/.ssh`, `~/.aws/credentials`, `~/.npmrc`, `.git-credentials`, browser password stores, Discord tokens, crypto wallets. |
| **Exfiltration (taint analysis)** | Tracks data from secret *sources* into network *sinks* inside a function — "reads `process.env` → sends it to `discord.com/api/webhooks/…`". |
| **Persistence** | Writes to `.bashrc`, cron, systemd units, Windows Run keys and startup folders. |
| **Hijacked releases** | Version diff: new install scripts, new dependencies, a different publisher than the previous release, or provenance that disappeared. |
| **Known malware** | OSV.dev `MAL-` advisories (OpenSSF malicious-packages), npm security holding packages, and a curated list of exfiltration endpoints (webhook.site, Discord/Telegram bots, ngrok, pipedream, interactsh, raw IPs, `.onion`). |
| **Known vulnerabilities** | CVEs / GHSAs from OSV for the package and its dependency tree (not malware, but you want to know). |

---

## How it works

```
 package name ──► fetch metadata + artifact (verified hash, in-memory unpack, never executed on the host)
                     │
     ┌───────────────┼──────────────────┬───────────────────┬────────────────────┐
     ▼               ▼                  ▼                   ▼                    ▼
 Static analysis  Name analysis     Threat intel        Provenance          Dynamic analysis
 AST + taint      typosquat +       OSV MAL-/GHSA,      Sigstore bundle     gVisor sandbox,
 + decoding       confusion         IOC endpoints,      verify + SLSA       honeytokens,
                                    reputation          predicate check     sinkhole, strace
     └───────────────┴──────────────────┴───────────────────┴────────────────────┘
                                       │
                              Risk scoring (kill-chain aware)
                                       │
        Verdict + plain-English story + evidence + SBOM + Markdown / JSON / SARIF report
```

Findings are mapped onto an attack **kill chain** — *Delivery → Execution → Collection → Exfiltration → Persistence* — so the report reads as a story: *"This package runs a postinstall script (execution) that reads your environment variables (collection) and posts them to a Discord webhook (exfiltration)."*

---

## Features

**Core (from the brief)**
- Static analysis with AST parsing for Python and JavaScript
- Dynamic analysis in a gVisor sandbox
- Typosquatting, dependency confusion and install-script detection
- SBOM in CycloneDX 1.6 and SPDX 2.3
- Sigstore / SLSA provenance verification for npm and PyPI (PEP 740)
- Threat intelligence from OSV / OpenSSF
- Evaluation harness reporting precision, recall and F1 on public malicious-package datasets

**Extra features to make it more useful**
- **Live scan view** — watch every stage run, with a streaming log.
- **Attack story** — a plain-English summary and kill-chain map instead of a wall of alerts.
- **Hidden payload reveal** — decoded base64/hex/zlib payloads shown side by side with the original.
- **Honeytoken exfiltration proof** — if a fake secret leaves the sandbox, you see exactly where it was sent and how.
- **Safe alternative** — for typosquats, the package you probably meant and the correct install command.
- **Version diff** — compare two releases to spot a hijacked update (new scripts, new dependencies, new publisher, lost provenance).
- **Project scan** — upload `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` or `pyproject.toml` and audit the whole dependency tree, with deep analysis of every package that runs install scripts.
- **Dependency confusion audit** — tell Vigil your internal scopes and prefixes; it checks which are exposed or unclaimed on the public registries.
- **Dependency graph** — interactive view of the full tree with flagged packages highlighted.
- **Vulnerability list** — known CVEs alongside malware findings.
- **Reports** — JSON, Markdown and **SARIF** (shows up in GitHub code scanning).
- **CLI + GitHub Action** — fail a pull request that adds a risky dependency.
- **Scan history** and cached results.
- **REST API** with OpenAPI docs.

---

## The web app

Built to answer one question fast: *should I install this?*

- **Home**: one search box (npm / PyPI toggle, autocomplete over popular packages, press <kbd>/</kbd> from anywhere) over a live "dependency constellation" whose scanner sweep flags lookalike packages. A looping terminal demo shows real catches, and there is a short FAQ.
- **Live scan**: each stage of the pipeline lights up as it runs, streamed over Server-Sent Events, with a log console and tips while you wait.
- **Report**:
  - **Header:** a risk gauge (it pulses on malicious verdicts), a plain-English headline and "what to do" advice.
  - **How the attack works:** a diagram that traces the attack step by step: *runs on install → reads your secrets → hides → sends them to this host*. It is stamped "confirmed in the sandbox" when planted secrets really left the sandbox.
  - **Attack chain:** a strip showing how strongly each stage of an attack is present.
  - **Findings:** filterable, with file, line, code snippet and evidence.
  - **Sandbox timeline:** what the package did, step by step. Duplicate events are merged, Vigil's own installer steps are hidden, and captured HTTPS bodies are pretty-printed with stolen tokens highlighted.
  - **Other tabs:** the provenance chain (source → build → artifact), decoded hidden payloads, a file list, the dependency tree, advisories, package info and lifecycle scripts.
  - **Help and exports:** "?" tooltips explain every piece of jargon. Results export to CycloneDX, SPDX, SARIF, Markdown and JSON.
- **Project**: drop or paste lockfiles (npm, yarn, pnpm, pip, Poetry, Pipenv, uv, pyproject). The page shows a verdict donut, unclaimed names, lookalikes, fresh releases and vulnerabilities, plus a filterable dependency table with one-click deep scans.
- **Compare**: diff two releases. It shows the publisher and maintainer changes, the build signature before and after, install-hook changes, new findings, dependency changes and file-by-file patches.
- **History** and **Accuracy** (the latest benchmark: precision/recall curve, confusion matrix, ablations, misses and false alarms).
- **Themes**: Midnight, Ocean, Forest, Sunset, Light, Paper and High contrast, plus *System* (follows your OS). There is also an animations on/off switch, saved per browser. The UI is responsive down to phone width.

---

## CLI and CI

```bash
# Scan one package
vigil scan npm:lodash
vigil scan pypi:requests==2.32.3 --dynamic

# Audit a whole project, write an SBOM and a SARIF report, fail CI on suspicious packages
vigil project package-lock.json --sbom sbom.cdx.json --sarif vigil.sarif --fail-on suspicious

# Compare two releases (defaults: latest vs the release before it)
vigil diff npm:event-stream --from 3.3.4 --to 3.3.5

# Generate an SBOM only
vigil sbom poetry.lock --format spdx -o sbom.spdx.json

# Check / build the sandbox
vigil sandbox check
vigil sandbox build

# Measure precision and recall
vigil eval --malicious eval/data/malicious --benign 150 --benign-skip 150   # samples: python -I eval/fetch_datadog.py

# Run the web app (set VIGIL_API_TOKEN before binding to anything but localhost)
vigil serve --port 8000
```

Exit codes: `vigil scan` and `vigil project` exit `1` when the verdict reaches `--fail-on` (default `malicious`).

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write      # for the SARIF upload
steps:
  - uses: actions/checkout@v4
  - uses: Funkevi/vigil@main
    with:
      path: .                 # folder with your lockfiles
      fail-on: suspicious     # malicious | suspicious | low
      sarif: true             # findings appear under Security → Code scanning
      deep: 10                # how many risky dependencies get a full analysis
```

The job summary gets the Markdown report.

---

## Tech stack

| Layer | Choice |
|---|---|
| Engine | Python 3.12+ |
| JavaScript AST | `tree-sitter` + `tree-sitter-javascript` |
| Python AST | standard library `ast` |
| Name similarity | `rapidfuzz` (Damerau–Levenshtein) |
| Provenance | `sigstore` (sigstore-python), `pypi-attestations` |
| Sandbox | gVisor (`runsc`) via Docker; hardened `runc` fallback only when explicitly allowed |
| API | FastAPI, Uvicorn, Server-Sent Events, SQLite |
| CLI | Typer, Rich |
| Web | React, TypeScript, Vite |
| SBOM | CycloneDX 1.6 JSON, SPDX 2.3 JSON |
| Threat intel | OSV.dev API (includes OpenSSF malicious-packages), curated IOC list |
| Deploy | Docker Compose (app + sandbox image) |

---

## Sandbox design

Dynamic analysis never runs package code on the host.

1. **Stage A — dependencies (network on, scripts off).** `npm install --ignore-scripts` / `pip download --only-binary=:all:` fetches dependencies without running a single line of package code.
2. **Stage B — detonation (network off).** In a fresh gVisor container with `--network none`, no capabilities for the package process, a read-only root filesystem, memory/CPU/PID limits and a hard timeout, Vigil:
   - plants **honeytokens**: fake `AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN` variables and fake `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, `~/.git-credentials`, plus `CI=true` (a lot of malware only fires in CI);
   - starts a **sinkhole**: a fake DNS server that answers every name with `127.0.0.1` and fake HTTP/TLS listeners that record request lines, headers, bodies and TLS SNI;
   - runs the install hooks and then imports the package under **strace**, recording process launches, connection attempts, file reads and writes;
   - diffs the filesystem to find dropped files and persistence.
3. The host turns the report into findings. Any honeytoken seen in outbound traffic is **proof of exfiltration**.

gVisor gives each sandbox its own user-space kernel, so a kernel exploit inside the package attacks gVisor, not your host.

---

## Provenance: Sigstore and SLSA

- **npm:** downloads the attestation bundle from the registry, verifies it with Sigstore (Fulcio certificate chain, Rekor transparency log inclusion, DSSE signature), checks that the in-toto subject digest equals the SHA-512 of the tarball Vigil downloaded, and reads the SLSA provenance predicate: source repository, commit, workflow and builder.
- **PyPI:** uses the PEP 740 Integrity API and `pypi-attestations` to verify attestations against the Trusted Publisher identity.
- Checks that the build's source repository matches the repository the package claims, links to the Rekor log entry, reports the SLSA Build level, and warns when a release *lost* provenance that earlier releases had — a common sign of a stolen publish token.

---

## SBOM

For a single package, Vigil resolves the full dependency tree from registry metadata. For projects it reads the lockfile directly. Output includes package URLs (purl), hashes, licenses, supplier, source references, the dependency graph and known vulnerabilities, in **CycloneDX 1.6** and **SPDX 2.3** JSON.

---

## Risk scoring

Each finding has a severity, a confidence and a kill-chain stage. Scores combine with a noisy-OR and are boosted when findings form a chain (for example, install-time execution + secret collection + network exfiltration). Hard overrides: a confirmed OSV `MAL-` advisory or a honeytoken seen leaving the sandbox is always **Malicious**.

| Score | Verdict |
|---|---|
| 75–100 | Malicious |
| 45–74 | Suspicious |
| 20–44 | Low risk |
| 0–19 | Clean |

Weights and thresholds are tuned on a development split of the benchmark and reported on a held-out test split.

---

## Evaluation: precision and recall

The `eval/` harness measures detection honestly:

- **Malicious samples:** the public [DataDog malicious-software-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset) (real npm and PyPI malware, password-zipped). Samples are read **in memory only** and never executed on the host.
- **Benign samples:** the most-downloaded npm and PyPI packages.
- **Split:** 50/50 development/test split by package name; tuning only on development, plus a completely fresh held-out set (next 150 most popular per registry) for the final number.
- **Ablations:** static only, static + name analysis, per ecosystem, and with/without threat-intel (threat-intel is reported separately because known samples are, by definition, already in the feeds).
- **Output:** precision, recall, F1, confusion matrix and a precision–recall curve, written to `eval/results/` and shown in the web app.

### Results (Vigil 0.1, December 2026)

**Data**
* **Malware:** 596 real packages, a random sample from the DataDog dataset (300 per ecosystem, fixed seed; 4 empty
  archives excluded). 557 were built to be malware; 39 are hijacked releases of real libraries.
* **Legitimate packages, three sets that never overlap:** the top 150 per registry (used while developing), ranks
  151–300 (used to fix false alarms after the first run) and ranks **301–450, scanned once as a true held-out set**.
* Threshold: score 45 ("suspicious"). Static analysis, name checks and metadata only. The sandbox was not used.
  OSV / OpenSSF malware reports are excluded from the headline by rescoring.

**Catching malware**

| | Recall | Caught |
|---|---|---|
| **Overall** | **78.4%** | 467 / 596 |
| npm | 78.3% | 235 / 300 |
| PyPI | 78.4% | 232 / 296 |
| Packages built to be malware | 78.8% | 439 / 557 |
| Hijacked releases of real libraries | 71.8% | 28 / 39 |
| Development half / test half | 80.3% / 76.5% | |

**False alarms on legitimate packages**

| Set | False alarms | Notes |
|---|---|---|
| **Ranks 301–450, first and only blind scan** | **2.0% (6 / 296)** | the honest held-out number |
| Ranks 301–450 after fixing those 6 | 0.3% (1 / 299) | tuned, so no longer held out |
| Ranks 151–300 | 0.3% (1 / 299) | tuned after the first run |

Precision on the malware benchmark is **99.8%** (467 true alarms, 1 false). With the held-out 2.0% false-alarm rate it
would be 98.6% at the same mix.

**Improvement from this round of work** (same 596 samples): recall went from 71.3% to 78.4%, and on hijacked releases
from 28.2% to 71.8%. The gains came from following files that install hooks launch, download-and-run inside network
callbacks, `Function.constructor`, base64-hidden URLs, JSON dead-drop and paste-site C2, raw-IP dependency URLs,
hidden PowerShell, and a rule that joins host fingerprinting with an attacker endpoint and a send in the same file.

**Ablations**

| Configuration | Precision | Recall |
|---|---|---|
| Vigil without threat intel (headline) | 99.8% | 78.4% |
| Everything, including OSV malware reports | 99.8% | 95.6% |
| Code analysis only | 99.8% | 78.2% |
| Without code analysis (names, metadata, provenance) | 100% | 0.7% |

**Precision–recall trade-off:** threshold 30 gives recall 85.4% at precision 98.5%; threshold 60 gives 68.8% at 100%.

**What the numbers mean**
* Precision depends on how much malware is in the mix: here there are two malicious packages for every clean one,
  while in real installs clean packages vastly outnumber malware. The false-alarm rate is the number that carries over.
* Dev and test halves are close (80.3% vs 76.5%), so the detection work did not simply memorise the samples it was
  developed on.
* OSV reports raise recall to 95.6% but are left out of the headline: these samples are already public reports, and for
  brand-new malware code analysis is what counts.
* Typosquat and confusion checks add little on this dataset because most samples do not imitate popular names; they
  matter for real installs, where a typo is the way in.
* **The remaining false alarms are real behaviour:** `execnet` receives Python source over a socket and executes it
  (that is its purpose), and `polars` writes machine code to executable memory and runs it to check CPU features.
  Both are flagged for exactly what a backdoor would do.
* **Misses:** 129. Of these, 29 had no findings at all, mostly near-empty placeholders, archives missing the file their
  install hook runs, or payloads in a native binary. The rest had weaker signals that did not add up to 45.

Full results: `eval/results/latest.json` (shown on the web app's Accuracy page),
`eval/results/fresh-benign-301-450.json` (the blind held-out scan) and `fresh-benign-301-450-tuned.json`.
Reproduce with `python -I eval/fetch_datadog.py --per-eco 300` and then
`vigil eval --malicious eval/data/malicious --benign 150 --benign-skip 150` (see [eval/README.md](eval/README.md)).

---

## Getting started

Requirements: Python 3.12+, Node.js 20+ (to build the UI), and Docker with gVisor for dynamic analysis (optional — everything else works without it).

```bash
git clone https://github.com/Funkevi/vigil.git
cd vigil
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e .
cd web && npm install && npm run build && cd ..
vigil serve
# open http://localhost:8000
```

### Windows desktop app

Vigil also ships as a Windows app: a `Vigil` folder with `Vigil.exe` (about 71 MB, 34 MB zipped, no Python needed).

* **Double-click `Vigil.exe`.** It starts a private local server on a random port and opens Vigil in its own window
  (Microsoft Edge in app mode with a separate profile). Closing the window shuts everything down.
* **The same exe is the CLI:** `.\Vigil.exe scan npm:lodahs`, `.\Vigil.exe project package-lock.json`, `.\Vigil.exe --help`.
* **Portable:** history, caches and the window profile live in `VigilData\` next to the exe; nothing is installed.
* **Sandbox:** uses Docker on the PATH, or Docker inside a WSL distro (`VigilLab` is picked up automatically, or set
  `VIGIL_WSL_DISTRO`). A stopped distro is started in the background when the app opens.

Build it yourself (output in `dist\`, caches in `.build-cache\`):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1
```

Enable the sandbox on Linux:

```bash
# install gVisor: https://gvisor.dev/docs/user_guide/install/
sudo runsc install && sudo systemctl restart docker
vigil sandbox build
vigil sandbox check
```

---

## Deployment

```bash
cp .env.example .env          # set VIGIL_API_TOKEN (and VIGIL_INTERNAL_SCOPES)
docker compose up -d          # http://localhost:8000
```

The image is a multi-stage build: the UI is compiled with `npm ci --ignore-scripts`, and the runtime is `python:3.12-slim` running as a non-root user under `tini`, with a health check. Compose runs it with a read-only root filesystem, all capabilities dropped, `no-new-privileges`, a 2 GB memory cap and a named volume for history and caches. The port is published on `127.0.0.1` unless you change `VIGIL_BIND`.

**Sandbox detonation** needs Docker with gVisor on the host ([install runsc](https://gvisor.dev/docs/user_guide/install/), then `sudo runsc install && sudo systemctl restart docker`):

```bash
echo "DOCKER_GID=$(stat -L -c %g /var/run/docker.sock)" >> .env
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up -d
docker compose exec vigil vigil sandbox build      # once
```

This override mounts the host's Docker socket, which gives the container control of the host's Docker. Keep `VIGIL_API_TOKEN` set and the port private, or put Vigil behind an authenticating reverse proxy, ideally on a dedicated VM. The detonations themselves run as separate gVisor containers with no network, a read-only root, all capabilities dropped and CPU, memory and process limits.

| Variable | Purpose |
|---|---|
| `VIGIL_API_TOKEN` | Require `Authorization: Bearer <token>` (the web app asks for it once) |
| `VIGIL_INTERNAL_SCOPES` | Comma-separated private scopes/prefixes for dependency-confusion checks, e.g. `@acme,acme-` |
| `VIGIL_SANDBOX` | `auto` (default), `gvisor`, `runc` (weaker isolation) or `off` |
| `VIGIL_DOCKER` | Docker command to use, e.g. `docker` or `wsl -d VigilLab -u root -- docker` |
| `VIGIL_DATA_DIR` | History database, caches and Sigstore trust data (`/data` in the container) |
| `VIGIL_MAX_ARTIFACT_MB` | Largest package Vigil will download |
| `VIGIL_MAX_PROJECT_DEPS` | Largest lockfile (in packages) a project scan accepts |
| `VIGIL_CORS_ORIGINS` | Extra origins allowed to call the API from a browser |

---

## API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/scan` | Scan a package: `{"ecosystem":"npm","name":"express","version":"4.18.2","dynamic":false}` → `{"job_id"}` |
| `POST` | `/api/upload` | Scan an uploaded `.tgz` / `.whl` / sdist (multipart: `file`, `ecosystem`, `dynamic`) |
| `POST` | `/api/project` | Scan lockfiles: `{"files":[{"name":"package-lock.json","text":"..."}],"deep":10}` |
| `POST` | `/api/project/upload` | Same, multipart |
| `POST` | `/api/diff` | Compare releases: `{"ecosystem":"npm","name":"event-stream","from_version":"3.3.4","to_version":"3.3.5"}` |
| `GET` | `/api/jobs/{id}/events` | Live progress (Server-Sent Events) |
| `GET` | `/api/jobs/{id}` | Progress snapshot |
| `GET` | `/api/results/{id}` | Result JSON |
| `GET` | `/api/results/{id}/export?format=` | `cyclonedx`, `spdx`, `sarif`, `md` or `json` |
| `DELETE` | `/api/results/{id}` | Remove from history |
| `GET` | `/api/history?q=&kind=` | Past scans |
| `GET` | `/api/suggest?ecosystem=&q=` | Package-name autocomplete |
| `GET` | `/api/system` | Version, sandbox status, stats |
| `GET` | `/api/eval` | Latest benchmark |
| `GET` | `/api/health` | Liveness |

Interactive OpenAPI docs are at `/api/docs`. When `VIGIL_API_TOKEN` is set, every endpoint except health, system and suggest needs the bearer token (`?token=` is accepted for SSE and downloads).

---

## Project layout

```
vigil/
├── vigil/                 Python package
│   ├── registry/          npm + PyPI clients, safe unpacking
│   ├── analysis/          static (python, js, shell), typosquat, confusion,
│   │                      reputation, intel, provenance, dynamic, scoring
│   ├── sbom/              lockfile parsers, CycloneDX, SPDX
│   ├── server/            FastAPI app, jobs, storage
│   ├── data/              popular-package lists, IOC lists
│   └── cli.py
├── sandbox/               gVisor sandbox image and in-sandbox monitor
├── web/                   React + Vite UI
├── eval/                  DataDog sample fetcher, benchmark results
├── scripts/               demo recorder, demo-scene builder, dev server
├── docs/                  screenshots and demo GIF (all real data)
├── tests/                 unit tests (synthetic fixtures live only here, sending to .invalid hosts)
├── .github/workflows/     CI: tests on Python 3.12 / 3.13 and the web build
├── Dockerfile
└── docker-compose.yml
```

---

## Security of Vigil itself

- Package archives are unpacked **in memory** with limits on size, file count and compression ratio; absolute paths, `..`, symlinks and device files are rejected.
- Artifact hashes are checked against the registry before analysis.
- No package code ever runs outside the sandbox.
- Test fixtures that imitate malware send only to `.invalid` domains, which never resolve.

---

## Limitations

- Static analysis can be evaded by heavy obfuscation or payloads downloaded at runtime; dynamic analysis covers part of that gap.
- Time bombs and environment checks (only attack on a certain date, country or hostname) can stay dormant in the sandbox.
- Dynamic analysis needs Linux with Docker; gVisor is strongly recommended.
- Typosquat detection depends on the popular-package lists, which should be refreshed regularly (`scripts/update_popular.py`).
- The benchmark's benign sets are popular packages, which are cleaner than the long tail, so real-world false-positive rates may be higher.
- Malware recall is 78% without threat intel: about one in five real samples is not flagged by code analysis alone.

---

## Roadmap

- [x] Project design and documentation
- [x] Registry clients and safe unpacking
- [x] Static analysis (Python + JavaScript AST, taint, deobfuscation)
- [x] Typosquatting, dependency confusion, threat intel, reputation
- [x] Sigstore / SLSA provenance verification
- [x] gVisor sandbox with honeytokens and a TLS-intercepting sinkhole
- [x] SBOM (CycloneDX 1.6, SPDX 2.3, both schema-validated), project scan, version diff
- [x] REST API, CLI, SARIF
- [x] Web UI with themes
- [x] Evaluation harness (`vigil eval`)
- [x] Full benchmark on 596 real DataDog malware samples, results published here
- [x] Real-data demo and screenshots, recorded from the running app
- [x] Docker Compose deployment and GitHub Action
- [ ] Private registry support (Artifactory, CodeArtifact, devpi)
- [ ] Browser extension that shows the verdict on npmjs.com and pypi.org

---

## License

MIT — see [LICENSE](LICENSE).
