import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { api, ApiError } from "../api";
import { Constellation } from "../components/Constellation";
import { I } from "../components/Icons";
import { TerminalDemo } from "../components/TerminalDemo";
import { ago, EcoBadge, Seg, Toggle, useCountUp, useToast, VerdictBadge } from "../components/ui";
import { Link, useRouter } from "../router";
import type { Eco, HistoryItem, SystemInfo } from "../types";

const EXAMPLES: { q: string; eco: Eco; note: string }[] = [
  { q: "lodahs", eco: "npm", note: "typosquat" },
  { q: "flatmap-stream@0.1.1", eco: "npm", note: "real attack" },
  { q: "colourama", eco: "pypi", note: "lookalike" },
  { q: "express", eco: "npm", note: "popular" },
  { q: "requests", eco: "pypi", note: "popular" },
  { q: "sigstore", eco: "pypi", note: "signed" },
];

export function parseQuery(raw: string, eco: Eco): { eco: Eco; name: string; version?: string } {
  let s = raw.trim();
  const m = /^(npm|pypi|pip|py)[:/](.+)$/i.exec(s);
  if (m) { eco = m[1].toLowerCase() === "npm" ? "npm" : "pypi"; s = m[2]; }
  let version: string | undefined;
  if (s.includes("==")) { [s, version] = s.split("=="); eco = m ? eco : "pypi"; }
  else if (s.lastIndexOf("@") > 0) { version = s.slice(s.lastIndexOf("@") + 1); s = s.slice(0, s.lastIndexOf("@")); }
  if (s.startsWith("pip install ")) { s = s.slice(12); eco = "pypi"; }
  if (s.startsWith("npm i ") || s.startsWith("npm install ")) { s = s.replace(/^npm (i|install) /, ""); eco = "npm"; }
  return { eco, name: s.trim(), version: version?.trim() || undefined };
}

export function Home({ sys }: { sys: SystemInfo | null }) {
  const { go } = useRouter();
  const toast = useToast();
  const [eco, setEco] = useState<Eco>(() => (localStorage.getItem("vigil.eco") as Eco) || "npm");
  const [q, setQ] = useState("");
  const [dynamic, setDynamic] = useState(false);
  const [deps, setDeps] = useState(true);
  const [busy, setBusy] = useState(false);
  const [sugg, setSugg] = useState<{ name: string; rank?: number }[]>([]);
  const [sel, setSel] = useState(-1);
  const [recent, setRecent] = useState<HistoryItem[] | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const qRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    // press "/" anywhere to jump to the search box
    const on = (e: globalThis.KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(t.tagName) && !t.isContentEditable) { e.preventDefault(); qRef.current?.focus(); }
    };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, []);
  const sandboxOk = !!(sys?.sandbox.available && sys.sandbox.image_ready);
  const total = useCountUp(sys?.stats.total || 0);
  const caught = useCountUp((sys?.stats.malicious || 0) + (sys?.stats.suspicious || 0));

  useEffect(() => { localStorage.setItem("vigil.eco", eco); }, [eco]);
  useEffect(() => { api.history().then((h) => setRecent(h.slice(0, 6))).catch(() => setRecent([])); }, []);
  useEffect(() => {
    const p = parseQuery(q, eco);
    if (p.name.length < 2 || p.version) return setSugg([]);
    const t = setTimeout(() => api.suggest(p.eco, p.name).then((s) => setSugg(s.filter((x) => x.name !== p.name.toLowerCase()).slice(0, 6))).catch(() => {}), 120);
    return () => clearTimeout(t);
  }, [q, eco]);

  const start = async (raw = q, forceEco?: Eco) => {
    const p = parseQuery(raw, forceEco || eco);
    if (!p.name) return;
    setBusy(true);
    setSugg([]);
    try {
      const r = await api.scan({ ecosystem: p.eco, name: p.name, version: p.version, dynamic: dynamic && sandboxOk, deps });
      if (r.result_id && !r.job_id) go(`/r/${r.result_id}`);
      else go(`/job/${r.job_id}`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Could not start the scan. Is the server running?", true);
      setBusy(false);
    }
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown" && sugg.length) { e.preventDefault(); setSel((sel + 1) % sugg.length); }
    else if (e.key === "ArrowUp" && sugg.length) { e.preventDefault(); setSel((sel - 1 + sugg.length) % sugg.length); }
    else if (e.key === "Escape") setSugg([]);
    else if (e.key === "Enter") {
      e.preventDefault();
      if (sel >= 0 && sugg[sel]) { setQ(sugg[sel].name); start(sugg[sel].name); }
      else start();
    }
  };

  const onFile = async (f: File) => {
    const e: Eco = /\.(whl|zip|tar\.gz|tar\.bz2)$/i.test(f.name) && !/\.tgz$/i.test(f.name) ? "pypi" : "npm";
    try {
      const r = await api.upload(f, e, dynamic && sandboxOk);
      go(`/job/${r.job_id}`);
    } catch (err) {
      toast(err instanceof ApiError ? err.message : "Upload failed", true);
    }
  };

  return (
    <>
      <section className="hero">
        <div className="hero-canvas"><Constellation /></div>
        <div className="container">
          <span className="eyebrow fade-in"><span className="live" /> npm · PyPI · static analysis · sandbox · Sigstore</span>
          <h1 className="fade-in">Know what a package does <span className="grad-text">before it runs.</span></h1>
          <p className="lead fade-in">
            Vigil reads the code, detonates it in a gVisor sandbox full of fake secrets, checks who really built it, and tells you in plain English whether it is safe to install.
          </p>
          <div className="searchbox fade-in">
            <div className="shell">
              <I.search width={20} style={{ marginLeft: 10, color: "var(--muted)", flexShrink: 0 }} />
              <input ref={qRef} className="q" type="text" value={q} autoFocus spellCheck={false} autoComplete="off" aria-label="Package name"
                placeholder={eco === "npm" ? "package name, e.g. express or lodash@4.17.21" : "package name, e.g. requests==2.32.3"}
                onChange={(e) => { setQ(e.target.value); setSel(-1); }} onKeyDown={onKey} />
              {!q && <span className="kbd search-kbd" title="Press / to search">/</span>}
              <Seg value={eco} onChange={setEco} options={[["npm", "npm"], ["pypi", "PyPI"]]} />
              <button className="btn primary" onClick={() => start()} disabled={busy || !q.trim()}>
                {busy ? "Starting…" : <>Scan <I.arrow /></>}
              </button>
            </div>
            {sugg.length > 0 && (
              <div className="suggest" role="listbox">
                {sugg.map((s, i) => (
                  <button key={s.name} className={i === sel ? "on" : ""} onMouseDown={(e) => { e.preventDefault(); setQ(s.name); start(s.name); }}>
                    <span>{s.name}</span>
                    {s.rank && <span className="tiny muted">#{s.rank} most popular</span>}
                  </button>
                ))}
              </div>
            )}
          </div>
          <div className="search-opts">
            <Toggle checked={dynamic && sandboxOk} onChange={setDynamic} disabled={!sandboxOk}
              title={sandboxOk ? "Install and import it inside gVisor with planted fake credentials" : sys?.sandbox.message}
              label={<span>Detonate in sandbox {!sandboxOk && <span className="tiny muted">{sys ? "(unavailable)" : "(checking…)"}</span>}</span>} />
            <Toggle checked={deps} onChange={setDeps} label="Check dependency tree" />
            <button className="btn ghost sm" onClick={() => fileRef.current?.click()}><I.upload /> Upload a .tgz / .whl</button>
            <input ref={fileRef} type="file" hidden accept=".tgz,.whl,.zip,.gz,.bz2" onChange={(e) => e.target.files?.[0] && onFile(e.target.files[0])} />
          </div>
          <div className="chips">
            {EXAMPLES.map((x) => (
              <button key={x.q} className="chip" onClick={() => { setEco(x.eco); setQ(x.q); start(x.q, x.eco); }}>
                <b>{x.note}</b>{x.eco === "pypi" ? "pypi:" : ""}{x.q}
              </button>
            ))}
          </div>
          {(sys?.stats.total || 0) > 0 && (
            <div className="stats-strip">
              <div className="stat"><div className="n">{total}</div><div className="l">scans run here</div></div>
              <div className="stat"><div className="n" style={{ color: "var(--mal)" }}>{caught}</div><div className="l">threats flagged</div></div>
              <div className="stat"><div className="n">7</div><div className="l">independent checks per package</div></div>
            </div>
          )}
        </div>
      </section>

      <section className="container" style={{ marginTop: 30 }}>
        <div className="grid g3">
          <Link to="/project" className="card feature">
            <div className="ico"><I.layers /></div>
            <h3>Scan your whole project</h3>
            <p>Drop a lockfile. Every dependency is checked for malware, typosquats, unclaimed names and risky install scripts, with SBOM export.</p>
            <span className="go"><I.arrow width={18} /></span>
          </Link>
          <Link to="/diff" className="card feature">
            <div className="ico" style={{ background: "rgba(34,211,238,.14)", color: "var(--accent-2)" }}><I.diff /></div>
            <h3>Compare two releases</h3>
            <p>See exactly what a new version adds: install scripts, obfuscated code, new maintainers, lost signatures. That is how hijacks show up.</p>
            <span className="go"><I.arrow width={18} /></span>
          </Link>
          <Link to="/about" className="card feature">
            <div className="ico" style={{ background: "rgba(46,230,166,.13)", color: "var(--clean)" }}><I.terminal /></div>
            <h3>Use it in CI</h3>
            <p>One command, or a GitHub Action that fails the build on malicious dependencies and uploads SARIF to code scanning.</p>
            <span className="go"><I.arrow width={18} /></span>
          </Link>
        </div>
      </section>


      <section className="container" style={{ marginTop: 56 }}>
        <div className="demo">
          <TerminalDemo />
          <div className="demo-points">
            <h2 className="section-title" style={{ fontSize: 24, margin: 0 }}>Real attacks leave fingerprints.<br /><span className="grad-text">Vigil knows where to look.</span></h2>
            {[
              ["Before you install", "Paste a name, get an answer in seconds: safe, worth a look, or do not touch. Every verdict comes with the reason in plain English."],
              ["Proof, not guesses", "Suspicious packages can be detonated in a sealed sandbox full of fake keys. If a key leaves, you see exactly where it went."],
              ["Every dependency, every build", "Drop a lockfile or add one line to CI. Vigil fails the build only when something is genuinely risky."],
            ].map(([h, p], i) => (
              <div key={h} className="demo-point"><div className="n">{i + 1}</div><div><h4>{h}</h4><p>{p}</p></div></div>
            ))}
          </div>
        </div>
      </section>
      <section className="container" style={{ marginTop: 46 }}>
        <div className="spread" style={{ marginBottom: 14 }}>
          <h2 className="section-title" style={{ margin: 0 }}>What happens when you press Scan</h2>
          <Link to="/about" className="link small">Details →</Link>
        </div>
        <div className="pipeline-strip">
          {[
            ["Fetch & verify", "Downloads the exact file the registry serves and checks its hash."],
            ["Read the code", "Parses Python and JavaScript to find what runs on install and import, and follows data to the network."],
            ["Decode", "Unwraps base64, hex, zlib and char-code layers and analyses what was hidden."],
            ["Check the name", "Typosquats, lookalike characters and dependency-confusion names."],
            ["Who built it", "Verifies Sigstore / SLSA provenance and compares it with the claimed repository."],
            ["Detonate", "Optional: installs it in gVisor with fake keys and a fake internet, and watches."],
          ].map(([h, p], i) => (
            <div className="pipe" key={h}>
              <div className="num">0{i + 1}</div>
              <h4>{h}</h4>
              <p>{p}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="container" style={{ marginTop: 46 }}>
        <div className="spread" style={{ marginBottom: 14 }}>
          <h2 className="section-title" style={{ margin: 0 }}>Recent scans</h2>
          <Link to="/history" className="link small">All history →</Link>
        </div>
        {recent === null ? (
          <div className="grid g3">{[0, 1, 2].map((i) => <div key={i} className="skeleton" style={{ height: 92 }} />)}</div>
        ) : recent.length === 0 ? (
          <div className="card flat empty">No scans yet. Try one of the examples above.</div>
        ) : (
          <div className="grid g3">
            {recent.map((h) => (
              <Link key={h.id} to={`/r/${h.id}`} className="card flat feature" >
                <div className="spread">
                  <span className="mono" style={{ fontWeight: 650, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "70%" }}>
                    {h.name}{h.version && h.kind === "package" ? <span className="muted">@{h.version}</span> : ""}
                  </span>
                  <VerdictBadge v={h.verdict} />
                </div>
                <p className="small" style={{ marginTop: 8, display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" }}>{h.headline}</p>
                <div className="row tiny muted" style={{ marginTop: 8 }}>
                  {h.ecosystem && h.kind !== "project" && <EcoBadge e={h.ecosystem} />}
                  <span>{h.kind}</span> · <span>{ago(h.created_at)}</span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>

      <section className="container faq" style={{ marginTop: 56, maxWidth: 860 }}>
        <h2 className="section-title" style={{ justifyContent: "center", fontSize: 24 }}>Questions people ask</h2>
        {[
          ["Is it safe to scan a malicious package?", "Yes. Scanning only reads the code; nothing is executed. The optional sandbox runs the package inside gVisor with no real network, a read-only system and fake credentials, so even real malware has nothing to steal and nowhere to send it."],
          ["Does my code leave my machine?", "No. Lockfiles and results stay on the Vigil server you run. Vigil only talks to the public npm and PyPI registries, OSV.dev for advisories and the Sigstore log for signatures."],
          ["What does the score mean?", "0 to 19 is clean, 20 to 44 low risk (normal for build tools that download binaries), 45 to 74 suspicious, 75 and above malicious. A package needs at least one strong signal to be called suspicious, so popular packages do not raise false alarms."],
          ["Do I need Docker?", "Only for sandbox detonation. Static analysis, typosquat and dependency-confusion checks, threat intel, provenance and SBOMs all work without it."],
          ["Can I use it in CI?", "Yes: run vigil project . --fail-on suspicious, or use the GitHub Action, which also uploads findings to GitHub code scanning."],
        ].map(([q, a]) => (
          <details key={q}><summary>{q}</summary><p>{a}</p></details>
        ))}
      </section>
    </>
  );
}
