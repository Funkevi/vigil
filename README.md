# Vigil — software supply-chain attack detector

**Vigil scans npm and PyPI packages before you install them and tells you, in plain English, whether they are trying to attack you.**

It catches **typosquatting**, **dependency confusion**, **hijacked releases** and **malicious install scripts** by combining three kinds of evidence:

1. **Static program analysis** — real AST parsing of Python (`ast`) and JavaScript (`tree-sitter`), taint tracking from secrets to the network, and automatic decoding of hidden (base64 / hex / zlib) payloads.
2. **Dynamic analysis** — the package is installed and imported inside a **gVisor** sandbox with no network, fake secrets (honeytokens) and a fake internet (sinkhole) that records everything the package tries to send.
3. **Threat intelligence and trust signals** — OSV / OpenSSF malicious-package feeds, known exfiltration endpoints, registry reputation, and **Sigstore / SLSA provenance** verification that proves where a package was built.

Every scan also produces an **SBOM** (CycloneDX 1.6 and SPDX 2.3) — a list of every component in the software.

> Status: **working end to end**: static analysis, gVisor sandbox detonation, provenance, project and version scans, SBOM/SARIF exports, web app, CLI, GitHub Action and Docker deployment. The full public-dataset benchmark is the remaining piece (see [Evaluation](#evaluation-precision-and-recall)).

---

## Table of contents

- [Why this exists](#why-this-exists)
- [What it detects](#what-it-detects)
- [How it works](#how-it-works)
- [Features](#features)
- [The web app](#the-web-app)
- [CLI and CI](#cli-and-ci)
- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Sandbox design](#sandbox-design)
- [Provenance: Sigstore and SLSA](#provenance-sigstore-and-slsa)
- [SBOM](#sbom)
- [Risk scoring](#risk-scoring)
- [Evaluation: precision and recall](#evaluation-precision-and-recall)
- [Getting started](#getting-started)
- [Deployment](#deployment)
- [API](#api)
- [Project layout](#project-layout)
- [Security of Vigil itself](#security-of-vigil-itself)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [License](#license)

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

## Architecture

```
┌──────────────────────────┐        ┌───────────────────────────────────────────┐
│ Web UI (React + Vite)    │──SSE──►│ FastAPI server                            │
│ CLI (Typer + Rich)       │──REST─►│  job queue · SQLite history · result cache │
└──────────────────────────┘        └───────────────┬───────────────────────────┘
                                                    │
                         ┌──────────────────────────┴──────────────────────────┐
                         │ Scan engine (Python)                                │
                         │  registry/   npm + PyPI clients, safe in-memory unpack│
                         │  analysis/   python_ast, js_ast (tree-sitter), taint, │
                         │              deobfuscation, typosquat, confusion,     │
                         │              reputation, intel, provenance, scoring   │
                         │  sbom/       lockfile parsers, CycloneDX, SPDX        │
                         └──────────────────────────┬──────────────────────────┘
                                                    │ Docker API
                                   ┌────────────────┴────────────────┐
                                   │ Sandbox (gVisor runsc runtime)  │
                                   │  stage A: fetch deps, no scripts│
                                   │  stage B: no network, install + │
                                   │  import under strace, sinkhole, │
                                   │  honeytokens, filesystem diff   │
                                   └─────────────────────────────────┘
```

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

**Data:** 596 real malicious packages, a random sample from the DataDog dataset (300 per ecosystem; 4 empty
archives excluded), and 299 legitimate packages ranked 151–300 by downloads, which were never used for tuning.
Threshold: score 45 ("suspicious"). Static analysis, name checks and metadata only; the sandbox was not used.

| | Catches malware (recall) | False alarms on legitimate packages | Precision in this test |
|---|---|---|---|
| **Overall** | **71.3%** (425 / 596) | **2.0%** (6 / 299) | 98.6% |
| npm | 66.7% (200 / 300) | 0.7% (1 / 150) | 99.5% |
| PyPI | 76.0% (225 / 296) | 3.4% (5 / 149) | 97.8% |
| Packages built to be malware | 74.3% (414 / 557) | | |
| Hijacked releases of real libraries | 28.2% (11 / 39) | | |

**What the numbers mean**
* Precision depends on how much malware is in the mix: here there are two malicious packages for every clean
  one, while in real installs clean packages vastly outnumber malware. The false-alarm rate is the number that
  carries over.
* Dev and test halves agree (recall 71.4% vs 71.2%), so the earlier precision fixes did not overfit.
* Adding OSV malware reports raises recall to 95.6%. It is left out of the headline because these samples are
  already public reports; for brand-new malware, code analysis is what counts.
* Code analysis alone gives almost all of the result (71.1%). Typosquat and confusion checks add little here,
  because most samples are not imitations of popular names.
* Lowering the threshold trades false alarms for catches: at score 30, recall is 78.7% and precision 97.3%.
* **Weak spot:** hijacked releases of real libraries (28%), where a few malicious lines hide in a large, normal
  codebase. `vigil diff` against the previous release is the better tool for those; the benchmark scans each
  package on its own.
* Most misses still had findings (shell commands, network calls, install hooks, obfuscation) that were not
  strong enough together; 29 had none at all, often near-empty placeholder packages.

Full results: `eval/results/latest.json`, shown on the web app's Accuracy page. Reproduce with
`python -I eval/fetch_datadog.py --per-eco 300` and then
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
├── eval/                  dataset fetchers, benchmark runner, results
├── tests/                 unit tests and harmless synthetic "malicious" fixtures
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
- The benchmark's benign set is popular packages, which are cleaner than the long tail, so real-world false-positive rates may be higher.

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
- [ ] Full benchmark run on the DataDog dataset, results published here
- [x] Docker Compose deployment and GitHub Action
- [ ] Private registry support (Artifactory, CodeArtifact, devpi)
- [ ] Browser extension that shows the verdict on npmjs.com and pypi.org

---

## License

MIT — see [LICENSE](LICENSE).
