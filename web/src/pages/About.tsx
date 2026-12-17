import { I } from "../components/Icons";
import { CopyButton } from "../components/ui";
import type { SystemInfo } from "../types";

const CHECKS: [keyof typeof I, string, string][] = [
  ["terminal", "Install-time behaviour", "Finds code that runs when you install or import a package: npm lifecycle scripts, setup.py, .pth startup files, package __init__ modules, and the files they load."],
  ["eye", "Code that reads secrets and phones home", "Parses JavaScript and Python into syntax trees and follows data from environment variables, credential files and system info into network calls, DNS lookups and child processes."],
  ["key", "Hidden payloads", "Unwraps base64, hex, zlib, char-code arrays and string-splitting tricks, then analyses the decoded code like any other file."],
  ["search", "Typosquats and lookalikes", "Compares names against the most popular packages using edit distance, keyboard adjacency, homoglyphs, separators and scope tricks."],
  ["layers", "Dependency confusion", "Flags public packages that use your internal scopes or prefixes, and project dependencies that do not exist on the registry at all (anyone can claim them)."],
  ["shieldCheck", "Who built it", "Verifies Sigstore/SLSA attestations (npm provenance and PyPI PEP 740), checks the signer matches the claimed repository, and notices when signing stops."],
  ["flask", "Sandbox detonation", "Installs and imports the package inside gVisor with no real network, fake AWS/npm/GitHub/SSH credentials, and a fake internet that answers DNS, HTTP and HTTPS and records everything."],
  ["globe", "Threat intelligence", "Checks OSV.dev for malware reports and vulnerabilities, including packages already removed from the registry."],
];

export function About({ sys }: { sys: SystemInfo | null }) {
  const host = location.origin;
  return (
    <div className="container fade-in" style={{ maxWidth: 980 }}>
      <h1 style={{ fontSize: 34, letterSpacing: "-0.03em", margin: "10px 0 6px" }}>How Vigil works</h1>
      <p className="muted" style={{ marginTop: 0, fontSize: 16, maxWidth: 760 }}>
        Software supply-chain attacks hide inside packages you install. Vigil looks at a package from eight angles and combines them into one score, a verdict,
        and a plain-English story of what the package would do on your machine.
      </p>
      <div className="grid g2" style={{ marginTop: 20 }}>
        {CHECKS.map(([ic, h, p]) => {
          const Icon = I[ic];
          return (
            <div key={h} className="card flat feature" style={{ cursor: "default" }}>
              <div className="ico"><Icon /></div>
              <h3>{h}</h3>
              <p>{p}</p>
            </div>
          );
        })}
      </div>

      <h2 className="section-title" style={{ marginTop: 40 }}>Verdicts</h2>
      <div className="grid g4">
        {[["clean", "0–19", "Nothing worrying."], ["low", "20–44", "Worth a look, normal for build tools."], ["suspicious", "45–74", "Do not install until reviewed."], ["malicious", "75–100", "Treat as an attack."]].map(([v, r, d]) => (
          <div key={v} className="metric"><span className={`badge v-${v}`}><span className="dot" />{v}</span><div className="mono" style={{ marginTop: 10, fontSize: 20, fontWeight: 700 }}>{r}</div><div className="small muted">{d}</div></div>
        ))}
      </div>
      <p className="small muted">A package needs at least one high-severity signal to be called suspicious; many weak signals alone never add up to an alarm. Known malware in OSV, or a planted secret leaving the sandbox, always gives 100.</p>

      <h2 className="section-title" style={{ marginTop: 40 }}><I.terminal width={18} /> Command line</h2>
      <div className="stack" style={{ gap: 10 }}>
        <Cmd c="pip install vigil-scanner" d="Install" />
        <Cmd c="vigil scan npm:express" d="Scan one package (add --dynamic to detonate it)" />
        <Cmd c="vigil project . --fail-on suspicious --sarif vigil.sarif" d="Scan every lockfile in a folder and fail CI on risky dependencies" />
        <Cmd c="vigil diff npm:event-stream 3.3.4 3.3.5" d="Compare two releases" />
        <Cmd c="vigil sbom pypi:requests --format cyclonedx -o sbom.json" d="Produce an SBOM" />
        <Cmd c="VIGIL_API_TOKEN=change-me vigil serve --host 0.0.0.0" d="Run this web app and API (set a token before exposing it)" />
      </div>

      <h2 className="section-title" style={{ marginTop: 40 }}><I.github width={18} /> GitHub Actions</h2>
      <pre className="code">{`- uses: actions/checkout@v4
- uses: Funkevi/vigil@main
  with:
    fail-on: suspicious      # malicious | suspicious | low
    sarif: true              # upload findings to code scanning`}</pre>

      <h2 className="section-title" style={{ marginTop: 40 }}><I.link width={18} /> API</h2>
      <pre className="code">{`curl -X POST ${host}/api/scan -H 'Content-Type: application/json'${sys?.auth_required ? " -H 'Authorization: Bearer $TOKEN'" : ""} \\
     -d '{"ecosystem":"npm","name":"express"}'
# -> {"job_id":"..."}  then stream progress:
curl -N ${host}/api/jobs/<job_id>/events
# and fetch the result or an export:
curl ${host}/api/results/<id>
curl ${host}/api/results/<id>/export?format=cyclonedx   # spdx | sarif | md | json`}</pre>
      <p className="small muted">Interactive API documentation is at <a className="link" href="/api/docs">/api/docs</a>.</p>

      <h2 className="section-title" style={{ marginTop: 40 }}><I.lock width={18} /> Safety and privacy</h2>
      <ul style={{ color: "var(--text-2)", lineHeight: 1.8 }}>
        <li>Packages are never executed outside the sandbox. Static analysis only parses code.</li>
        <li>The sandbox runs under gVisor with no network, a read-only root, dropped capabilities and memory, CPU and process limits.</li>
        <li>Lockfiles and results stay on your Vigil server. The only outside calls are to the npm and PyPI registries, OSV.dev and the Sigstore transparency log.</li>
        <li>Set <code>VIGIL_API_TOKEN</code> before exposing the server to a network.</li>
      </ul>
      {sys && <p className="tiny muted">Server v{sys.version} · sandbox: {sys.sandbox.message} · {sys.limits.concurrent_scans} concurrent scans</p>}
    </div>
  );
}

function Cmd({ c, d }: { c: string; d: string }) {
  return (
    <div className="spread card flat" style={{ padding: "10px 14px" }}>
      <div style={{ minWidth: 0 }}><div className="tiny muted">{d}</div><code style={{ wordBreak: "break-all" }}>{c}</code></div>
      <CopyButton text={c} />
    </div>
  );
}
