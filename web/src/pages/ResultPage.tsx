import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../api";
import { AttackFlow } from "../components/AttackFlow";
import { I } from "../components/Icons";
import {
  ago, Code, CopyButton, CtxBadge, EcoBadge, Empty, ExportMenu, fmtBytes, fmtNum, Gauge, GLOSSARY, Help, SEV_COLOR, SevBadge, useToast, VERDICT_COLOR, VerdictBanner,
} from "../components/ui";
import { Link, useRouter } from "../router";
import type { AnyResult, Finding, ScanResult, Sev, SystemInfo } from "../types";
import { DiffReport } from "./DiffReport";
import { ProjectReport } from "./ProjectReport";

export function ResultPage({ id, sys }: { id: string; sys: SystemInfo | null }) {
  const [res, setRes] = useState<AnyResult | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    setRes(null);
    api.result(id).then(setRes).catch((e) => setErr(e instanceof ApiError && e.status === 404 ? "This result does not exist or was deleted." : String(e.message || e)));
  }, [id]);
  useEffect(() => {
    if (!res) return;
    const name = res.kind === "diff" ? `${res.name} ${res.from_version} → ${res.to_version}` : res.kind === "package" ? `${res.name}@${res.version}` : res.name;
    document.title = `${res.verdict.toUpperCase()} · ${name} · Vigil`;
    return () => { document.title = "Vigil · supply-chain attack detector"; };
  }, [res]);
  if (err) return <div className="container"><Empty icon={<I.alert />}>{err} <Link to="/" className="link">New scan</Link></Empty></div>;
  if (!res) return <div className="container stack" style={{ marginTop: 20 }}><div className="skeleton" style={{ height: 220 }} /><div className="skeleton" style={{ height: 60 }} /><div className="skeleton" style={{ height: 300 }} /></div>;
  if (res.kind === "project") return <ProjectReport r={res} />;
  if (res.kind === "diff") return <DiffReport r={res} />;
  return <PackageReport r={res} sys={sys} />;
}

export const STAGES: [string, string, string][] = [
  ["delivery", "Delivery", "how it gets in"], ["execution", "Execution", "runs code"], ["evasion", "Evasion", "hides itself"],
  ["collection", "Collection", "gathers data"], ["exfiltration", "Exfiltration", "sends it out"], ["persistence", "Persistence", "stays behind"],
  ["impact", "Impact", "does damage"], ["trust", "Trust", "who built it"],
];

const SEV_ORDER: Sev[] = ["critical", "high", "medium", "low", "info"];

function PackageReport({ r, sys }: { r: ScanResult; sys: SystemInfo | null }) {
  const { go } = useRouter();
  const toast = useToast();
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    r.findings.forEach((f) => (c[f.severity] = (c[f.severity] || 0) + 1));
    return c;
  }, [r]);
  const hot = (counts.critical || 0) + (counts.high || 0);
  const dyn = r.dynamic;
  const tabs: [string, string, number | null, boolean][] = [
    ["overview", "Overview", null, false],
    ["findings", "Findings", r.findings.length, hot > 0],
    ["sandbox", "Sandbox", dyn.status === "completed" ? dyn.honeytoken_hits.length + dyn.processes.filter((p) => !HARNESS.test(p.argv.join(" "))).length || null : null, dyn.honeytoken_hits.length > 0],
    ["provenance", "Provenance", null, r.provenance.status === "failed"],
    ["code", "Code", r.decoded_payloads.length || null, r.decoded_payloads.length > 0],
    ["deps", "Dependencies", r.dependencies.length, r.dependencies.some((d) => d.flags.length > 0)],
    ["vulns", "Advisories", r.vulnerabilities.length, r.vulnerabilities.some((v) => v.malicious)],
    ["meta", "Package info", null, false],
  ];
  const [tab, setTab] = useState("overview");
  const sandboxOk = !!(sys?.sandbox.available && sys.sandbox.image_ready);

  const rescan = async (dynamic: boolean) => {
    try {
      const j = await api.scan({ ecosystem: r.ecosystem, name: r.name, version: r.version, dynamic, deps: true, fresh: true });
      go(j.job_id ? `/job/${j.job_id}` : `/r/${j.result_id}`);
    } catch (e) {
      toast(String((e as Error).message), true);
    }
  };
  const installCmd = r.ecosystem === "npm" ? `npm install ${r.name}@${r.version}` : `pip install ${r.name}==${r.version}`;

  return (
    <div className="container fade-in">
      <section className="card" style={{ borderColor: r.verdict === "malicious" ? "color-mix(in srgb, var(--mal) 45%, transparent)" : undefined }}>
        <div className="report-head">
          <Gauge score={r.score} verdict={r.verdict} />
          <div style={{ minWidth: 0 }}>
            <div className="row">
              <VerdictBanner v={r.verdict} />
              <EcoBadge e={r.ecosystem} />
              {r.name_analysis.is_popular && <span className="badge">★ top {r.name_analysis.popularity_rank ? `#${r.name_analysis.popularity_rank}` : "package"}</span>}
              {r.provenance.status === "verified" && <span className="badge v-clean"><I.shieldCheck width={13} /> Signed build</span>}
              {dyn.status === "completed" && <span className="badge"><I.flask width={13} /> Detonated</span>}
            </div>
            <h1 className="pkg-title">{r.name}<span className="ver">@{r.version}</span></h1>
            <p className="headline">{r.headline}</p>
            <p className="small muted" style={{ margin: "6px 0 0" }}>
              Scanned {ago(r.created_at)} in {r.duration_s.toFixed(1)}s · {r.artifacts[0]?.file_count ?? 0} files · {fmtBytes(r.artifacts[0]?.size)}
              {r.meta?.published_at && <> · published {ago(r.meta.published_at)}</>}
            </p>
          </div>
        </div>
        <div className={`reco ${r.verdict}`}>
          {r.verdict === "malicious" ? <I.skull style={{ color: "var(--mal)" }} /> : r.verdict === "suspicious" ? <I.alert style={{ color: "var(--sus)" }} /> : <I.shieldCheck style={{ color: VERDICT_COLOR[r.verdict] }} />}
          <div>
            <b>What to do</b>
            <div style={{ color: "var(--text-2)" }}>{r.recommendation}</div>
            {r.name_analysis.suggestion && (
              <div style={{ marginTop: 8 }}>
                Did you mean <button className="chip" style={{ padding: "2px 10px" }} onClick={async () => {
                  const j = await api.scan({ ecosystem: r.ecosystem, name: r.name_analysis.suggestion!, deps: true });
                  go(j.job_id ? `/job/${j.job_id}` : `/r/${j.result_id}`);
                }}>{r.name_analysis.suggestion}</button>?
              </div>
            )}
          </div>
        </div>
        <div className="toolbar">
          <ExportMenu id={r.id} kind="package" />
          {dyn.status !== "completed" && (
            <button className="btn" disabled={!sandboxOk} title={sandboxOk ? "Install it inside gVisor with fake credentials and watch" : sys?.sandbox.message} onClick={() => rescan(true)}>
              <I.flask /> Detonate in sandbox
            </button>
          )}
          <button className="btn ghost" onClick={() => rescan(dyn.status === "completed")}><I.refresh /> Re-scan</button>
          <Link to={`/diff?eco=${r.ecosystem}&name=${encodeURIComponent(r.name)}&to=${encodeURIComponent(r.version)}`} className="btn ghost"><I.diff /> Compare with previous</Link>
          <CopyButton text={`${location.origin}/r/${r.id}`} label="Copy link" />
        </div>
      </section>

      <div className="tabs" role="tablist">
        {tabs.map(([k, l, n, h]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {l}{n != null && n > 0 && <span className={`n${h ? " hot" : ""}`}>{n}</span>}
          </button>
        ))}
      </div>

      {tab === "overview" && <Overview r={r} counts={counts} setTab={setTab} />}
      {tab === "findings" && <Findings findings={r.findings} />}
      {tab === "sandbox" && <Sandbox r={r} sandboxOk={sandboxOk} onRun={() => rescan(true)} sys={sys} />}
      {tab === "provenance" && <ProvenanceView r={r} />}
      {tab === "code" && <CodeView r={r} />}
      {tab === "deps" && <Deps r={r} />}
      {tab === "vulns" && <Vulns r={r} />}
      {tab === "meta" && <Meta r={r} installCmd={installCmd} />}

      {r.warnings.length > 0 && (
        <details className="card flat small" style={{ marginTop: 18 }}>
          <summary className="muted" style={{ cursor: "pointer" }}>{r.warnings.length} note(s) about this scan</summary>
          <ul style={{ margin: "10px 0 0", paddingLeft: 18, color: "var(--text-2)" }}>{r.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </details>
      )}
    </div>
  );
}

function Overview({ r, counts, setTab }: { r: ScanResult; counts: Record<string, number>; setTab: (t: string) => void }) {
  const maxStage = Math.max(1, ...Object.values(r.stage_scores));
  return (
    <div className="stack">
      <AttackFlow r={r} />
      <div className="grid g2">
        <div className="card">
          <h2><I.book width={18} /> What this package does</h2>
          {r.story.length ? (
            <ul className={`story ${r.verdict}`}>{r.story.map((s, i) => <li key={i}>{s}</li>)}</ul>
          ) : <p className="muted">Nothing notable. The code does what a normal library does.</p>}
        </div>
        <div className="card">
          <h2><I.chart width={18} /> Signals <Help>{GLOSSARY.score}</Help></h2>
          <div className="stack" style={{ gap: 10 }}>
            {SEV_ORDER.map((s) => (
              <div key={s} className="row" style={{ cursor: counts[s] ? "pointer" : undefined }} onClick={() => counts[s] && setTab("findings")}>
                <span style={{ width: 70 }}><SevBadge s={s} /></span>
                <div className="meter" style={{ flex: 1 }}><i style={{ width: `${((counts[s] || 0) / Math.max(1, r.findings.length)) * 100}%`, background: SEV_COLOR[s] }} /></div>
                <span className="mono small" style={{ width: 24, textAlign: "right" }}>{counts[s] || 0}</span>
              </div>
            ))}
          </div>
          <hr className="hr" />
          <div className="grid g2" style={{ gap: 10 }}>
            <Fact k="Install hooks" v={[...new Set([...Object.keys(r.meta?.scripts || {}).filter((k) => /install|prepare/.test(k)),
              ...r.findings.filter((f) => f.rule.startsWith("HOOK-NPM")).map((f) => String(f.evidence.target || ""))].filter(Boolean))].join(", ")
              || (r.findings.some((f) => f.rule.startsWith("HOOK")) ? "yes" : "none")} />
            <Fact k="Provenance" v={r.provenance.status} />
            <Fact k="Sandbox" v={r.dynamic.status === "completed" ? r.dynamic.message.slice(0, 60) : r.dynamic.status} />
            <Fact k="Dependencies" v={String(r.dependencies.length)} />
          </div>
        </div>
      </div>
      <div className="card">
        <h2><I.layers width={18} /> Attack chain <Help>{GLOSSARY.chain}</Help></h2>
        <p className="small muted" style={{ marginTop: -6 }}>How strongly each stage of a supply-chain attack is present. Real attacks light up a path from left to right.</p>
        <div className="killchain" style={{ gridTemplateColumns: "repeat(8, 1fr)" }}>
          {STAGES.map(([k, l, d]) => {
            const v = r.stage_scores[k] || 0;
            const c = v >= 75 ? "var(--mal)" : v >= 45 ? "var(--sus)" : v >= 20 ? "var(--low)" : "var(--clean)";
            return (
              <div key={k} className="kc" title={d}>
                <div className="fill" style={{ height: `${(v / maxStage) * 100 * (v ? 1 : 0)}%`, background: c }} />
                <div className="k">{l}</div>
                <div className="v" style={{ color: v ? c : "var(--muted)" }}>{v}</div>
                <div className="d">{d}</div>
              </div>
            );
          })}
        </div>
      </div>
      {r.name_analysis.lookalikes.length > 0 && (
        <div className="card">
          <h2><I.eye width={18} /> Looks like</h2>
          <div className="row">
            {r.name_analysis.lookalikes.slice(0, 6).map((l) => (
              <span key={l.target} className="badge" title={l.technique}><b className="mono">{l.target}</b> · {l.technique.replace(/_/g, " ")} {l.target_downloads ? `· ${fmtNum(l.target_downloads)}/mo` : ""}</span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function Fact({ k, v }: { k: string; v: string }) {
  return <div><div className="tiny muted">{k}</div><div className="small mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={v}>{v}</div></div>;
}

export function Findings({ findings, compact = false }: { findings: Finding[]; compact?: boolean }) {
  const [sev, setSev] = useState<string>("all");
  const [q, setQ] = useState("");
  const sorted = useMemo(() => [...findings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || b.confidence - a.confidence), [findings]);
  const shown = sorted.filter((f) => (sev === "all" || f.severity === sev) && (!q || `${f.title} ${f.rule} ${f.file} ${f.description}`.toLowerCase().includes(q.toLowerCase())));
  if (!findings.length) return <Empty icon={<I.shieldCheck />}>No findings. Nothing in the code, name, metadata or behaviour raised a signal.</Empty>;
  return (
    <div>
      {!compact && (
        <div className="spread" style={{ marginBottom: 14 }}>
          <div className="seg">
            {["all", ...SEV_ORDER].filter((s) => s === "all" || findings.some((f) => f.severity === s)).map((s) => (
              <button key={s} className={sev === s ? "on" : ""} onClick={() => setSev(s)}>{s === "all" ? `All ${findings.length}` : `${s} ${findings.filter((f) => f.severity === s).length}`}</button>
            ))}
          </div>
          <input type="search" placeholder="Filter findings…" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 260 }} />
        </div>
      )}
      {shown.map((f, i) => <FindingCard key={i} f={f} open={i === 0 && (f.severity === "critical" || f.severity === "high")} />)}
    </div>
  );
}

function FindingCard({ f, open: initial }: { f: Finding; open: boolean }) {
  const [open, setOpen] = useState(initial);
  const ev = Object.entries(f.evidence || {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && !v.length));
  return (
    <div className={`finding${open ? " open" : ""}`}>
      <div className="fh" onClick={() => setOpen(!open)} role="button" aria-expanded={open}>
        <span className="sev-bar" style={{ background: SEV_COLOR[f.severity] }} />
        <div style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: 8 }}>
            <span className="ft">{f.title}</span>
            <CtxBadge c={f.context} />
          </div>
          <div className="fw">{f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : f.rule}</div>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <SevBadge s={f.severity} />
          <I.down width={16} style={{ transform: open ? "rotate(180deg)" : undefined, transition: "transform .2s", color: "var(--muted)" }} />
        </div>
      </div>
      {open && (
        <div className="fb">
          {f.description && <p>{f.description}</p>}
          {f.snippet && <Code>{f.snippet}</Code>}
          <dl className="kv">
            <dt>Rule</dt><dd>{f.rule}</dd>
            <dt>Stage</dt><dd>{f.stage}</dd>
            <dt>Confidence</dt><dd>{Math.round(f.confidence * 100)}%</dd>
            <dt>Source</dt><dd>{f.source}</dd>
            {ev.map(([k, v]) => (
              <Frag key={k} k={k} v={v} />
            ))}
          </dl>
        </div>
      )}
    </div>
  );
}

function Frag({ k, v }: { k: string; v: any }) {
  const s = typeof v === "string" ? v : JSON.stringify(v, null, typeof v === "object" && JSON.stringify(v).length > 90 ? 2 : 0);
  return (
    <>
      <dt>{k.replace(/_/g, " ")}</dt>
      <dd>{s.length > 90 || s.includes("\n") ? <pre className="code wrap" style={{ maxHeight: 220 }}>{s}</pre> : s}</dd>
    </>
  );
}

const SECRET_RE = /(ghp_[A-Za-z0-9]{8,}|gh[ous]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[A-Z0-9]{12,}|npm_[A-Za-z0-9]{12,}|pypi-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9-]{12,}|xox[bap]-[A-Za-z0-9-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|vigil[-_]?honey[A-Za-z0-9_-]*)/g;

function Highlight({ text }: { text: string }) {
  const parts = text.split(SECRET_RE);
  return <>{parts.map((p, i) => (i % 2 ? <mark key={i} className="secret">{p}</mark> : p))}</>;
}

/** Captured request bodies are often chunked JSON; pretty-print them when possible. */
function prettyBody(raw: string) {
  const a = raw.indexOf("{"), b = raw.lastIndexOf("}");
  if (a >= 0 && b > a) {
    try {
      const v = JSON.parse(raw.slice(a, b + 1));
      for (const k of Object.keys(v)) if (typeof v[k] === "string" && /^[{[]/.test(v[k])) try { v[k] = JSON.parse(v[k]); } catch {}
      return JSON.stringify(v, null, 2);
    } catch {}
  }
  return raw;
}

const HARNESS = /--foreground-scripts|npm rebuild|pip install --no-index|vigil-harness|-m pip /;
const CRED = /\.aws|\.ssh|\.npmrc|\.pypirc|\.docker|\.kube|\.git-credentials|\.netrc|\.config\/gcloud/;

function Sandbox({ r, sandboxOk, onRun, sys }: { r: ScanResult; sandboxOk: boolean; onRun: () => void; sys: SystemInfo | null }) {
  const d = r.dynamic;
  const [showAll, setShowAll] = useState(false);
  if (d.status !== "completed") {
    return (
      <div className="card empty stack" style={{ alignItems: "center" }}>
        <I.flask width={40} />
        <h3 style={{ margin: 0 }}>{d.status === "skipped" ? "This package was not detonated" : `Sandbox: ${d.status}`}</h3>
        <p style={{ margin: 0, maxWidth: 560 }}>
          {d.message && d.status !== "skipped" ? d.message : "Detonation installs and imports the package inside a gVisor sandbox seeded with fake AWS keys, npm tokens and SSH keys, with a fake internet that records every request. It takes about 30 seconds."}
        </p>
        <button className="btn primary" disabled={!sandboxOk} onClick={onRun} title={sys?.sandbox.message}><I.flask /> Detonate now</button>
        {!sandboxOk && <p className="tiny" style={{ margin: 0 }}>{sys?.sandbox.message}</p>}
      </div>
    );
  }
  const stolen = [...new Set(d.honeytoken_hits.map((h) => h.token))];
  const leakHosts = new Set(d.honeytoken_hits.map((h) => String(h.where).replace(/^\S+\s+/, "")));
  type Ev = { key: string; kind: string; icon: React.ReactNode; tone: "" | "warn" | "bad" | "dim"; text: React.ReactNode; body?: string; n: number };
  const list: Ev[] = [];
  const push = (e: Omit<Ev, "n">) => {
    const prev = list.find((x) => x.key === e.key);
    if (prev) prev.n++;
    else list.push({ ...e, n: 1 });
  };
  d.phases.forEach((p) => push({ key: `phase:${p.phase}`, kind: p.phase, icon: <I.box />, tone: p.rc ? "warn" : "", text: <><b>{p.phase === "install" ? "Installed" : p.phase === "import" ? "Imported" : p.phase}</b> <span className="muted">· exit {p.rc} · {Number(p.duration).toFixed(1)}s</span></> }));
  d.processes.forEach((p) => {
    const cmd = p.argv.join(" ");
    const harness = HARNESS.test(cmd);
    push({ key: `proc:${cmd}`, kind: `${p.phase} · process`, icon: <I.terminal />, tone: harness ? "dim" : "warn", text: <>{harness ? <span className="muted">Vigil's installer ran </span> : <span className="muted">Started </span>}<code>{cmd.slice(0, 260)}</code></> });
  });
  d.file_reads.forEach((f) => push({ key: `read:${f.path}`, kind: `${f.phase} · file read`, icon: <I.key />, tone: CRED.test(f.path) ? "bad" : "warn", text: <><span className="muted">Opened </span><code>{f.path}</code>{CRED.test(f.path) && <b style={{ color: "var(--mal)" }}> credential file</b>}{f.process && <span className="muted"> · by {f.process.split("/").pop()}</span>}</> }));
  d.dns.forEach((q) => push({ key: `dns:${q.qname}`, kind: "dns lookup", icon: <I.globe />, tone: /^[0-9a-f]{16,}\./i.test(q.qname) ? "bad" : "warn", text: <><span className="muted">Looked up </span><code>{q.qname}</code>{/^[0-9a-f]{16,}\./i.test(q.qname) && <b style={{ color: "var(--mal)" }}> data hidden in the name</b>}</> }));
  d.http.forEach((h) => {
    const host = String(h.host || h.sni || `port ${h.port}`);
    const raw = String(h.body || h.data || "");
    const bad = leakHosts.has(host) || SECRET_RE.test(raw);
    SECRET_RE.lastIndex = 0;
    push({
      key: `http:${h.type}:${host}:${h.path || ""}:${raw.slice(0, 40)}`, kind: h.type, icon: <I.send />, tone: bad ? "bad" : "warn",
      text: <><span className="muted">{h.method ? `${h.method} to ` : h.type === "tls" ? "Opened an encrypted connection to " : "Sent data to "}</span><code>{host}{h.path || ""}</code>{bad && <b style={{ color: "var(--mal)" }}> carrying planted secrets</b>}</>,
      body: raw ? prettyBody(raw).slice(0, 6000) : undefined,
    });
  });
  d.file_writes.forEach((f) => push({ key: `write:${f.path}`, kind: `file ${f.change}`, icon: <I.file />, tone: /\.bashrc|\.profile|cron|autostart|\.pth$|\.config\/systemd/.test(f.path) ? "bad" : "warn", text: <><span className="muted">{f.change === "added" ? "Created" : f.change === "removed" ? "Deleted" : "Changed"} </span><code>{f.path}</code> <span className="tiny muted">{fmtBytes(f.size)}</span></> }));
  const interesting = list.filter((e) => e.tone !== "dim");
  const shown = showAll ? list : list.filter((e) => e.tone !== "dim" || e.key.startsWith("phase"));
  const hosts = new Set([...d.dns.map((x) => x.qname), ...d.http.map((h) => h.host || h.sni).filter(Boolean)]);
  return (
    <div className="stack">
      <div className="grid g4">
        <div className="metric"><div className="n" style={{ color: stolen.length ? "var(--mal)" : "var(--clean)" }}>{stolen.length}</div><div className="l">planted secrets stolen</div></div>
        <div className="metric"><div className="n">{d.processes.filter((p) => !HARNESS.test(p.argv.join(" "))).length}</div><div className="l">programs it started</div></div>
        <div className="metric"><div className="n" style={{ color: hosts.size ? "var(--sus)" : undefined }}>{hosts.size}</div><div className="l">hosts it tried to reach</div></div>
        <div className="metric"><div className="n">{d.file_writes.length}</div><div className="l">files dropped or changed</div></div>
      </div>
      <div className={`reco ${stolen.length ? "malicious" : ""}`} style={{ marginTop: 0 }}>
        {stolen.length ? <I.key style={{ color: "var(--mal)" }} /> : <I.shieldCheck style={{ color: "var(--clean)" }} />}
        <div>
          <b>{d.message}</b> <Help>{GLOSSARY.sandbox}</Help>
          <div className="small muted">Ran under {d.backend === "gvisor" ? "gVisor" : d.backend || "gVisor"} in {d.duration_s?.toFixed(1)}s with no real network. Every connection went to Vigil's fake internet, so nothing actually left.</div>
          {stolen.length > 0 && <div className="row" style={{ marginTop: 8 }}>{stolen.map((s) => <span key={s} className="badge v-malicious"><I.key width={12} /> {s.replace(/_/g, " ")}</span>)}</div>}
        </div>
      </div>
      <div className="card">
        <div className="spread" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}><I.clock width={18} /> What it did, step by step <span className="count">{interesting.length}</span></h2>
          {list.length !== shown.length || showAll ? (
            <label className="toggle small"><input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} /><span className="track" />Show Vigil's own steps</label>
          ) : null}
        </div>
        {shown.length ? shown.map((e) => (
          <div key={e.key} className={`tl2 ${e.tone}`}>
            <div className="ic">{e.icon}</div>
            <div style={{ minWidth: 0 }}>
              <div className="tt">{e.kind}{e.n > 1 && <span className="times">×{e.n}</span>}</div>
              <div className="tx">{e.text}</div>
              {e.body && <pre className="code wrap" style={{ marginTop: 8, maxHeight: 240 }}><Highlight text={e.body} /></pre>}
            </div>
          </div>
        )) : <p className="muted">Nothing happened beyond the normal install.</p>}
      </div>
      {d.phases.some((p) => p.stderr || p.stdout) && (
        <details className="card flat">
          <summary style={{ cursor: "pointer", fontWeight: 600 }}>Raw install output</summary>
          {d.phases.map((p) => (
            <div key={p.phase} style={{ marginTop: 12 }}>
              <div className="small muted">{p.phase}</div>
              <Code wrap>{(p.stdout + "\n" + p.stderr).trim().slice(-6000) || "(no output)"}</Code>
            </div>
          ))}
        </details>
      )}
    </div>
  );
}

function ProvenanceView({ r }: { r: ScanResult }) {
  const p = r.provenance;
  const ok = p.status === "verified";
  const color = ok ? "var(--clean)" : p.status === "failed" ? "var(--mal)" : "var(--muted)";
  return (
    <div className="stack">
      <div className="card">
        <div className="row" style={{ marginBottom: 14 }}>
          {ok ? <I.shieldCheck width={26} style={{ color }} /> : <I.shield width={26} style={{ color }} />}
          <div>
            <div style={{ fontWeight: 700, fontSize: 17 }}>{ok ? `Verified build provenance · SLSA level ${p.slsa_level}` : p.status === "absent" ? "No build provenance published" : p.status === "failed" ? "Provenance verification FAILED" : p.status === "unsupported" ? "Provenance present, signature format not verifiable yet" : "Provenance check error"}</div>
            <div className="small muted">{p.summary}</div>
          </div>
          <Help>{GLOSSARY.provenance}</Help>
        </div>
        {(p.source_repo || p.builder) && (
          <div className="prov-chain">
            <div className={`prov-node${ok ? " prov-ok" : ""}`}><div className="k">Source</div><div className="v">{p.source_repo || "?"}</div>{p.source_commit && <div className="tiny muted mono">{p.source_ref} @ {p.source_commit.slice(0, 10)}</div>}</div>
            <div className="prov-arrow"><I.arrow /></div>
            <div className={`prov-node${ok ? " prov-ok" : ""}`}><div className="k">Build</div><div className="v">{p.workflow || p.builder || "?"}</div>{p.issuer && <div className="tiny muted mono">{p.issuer}</div>}</div>
            <div className="prov-arrow"><I.arrow /></div>
            <div className={`prov-node${ok ? " prov-ok" : ""}`}><div className="k">Artifact</div><div className="v">{r.artifacts[0]?.filename}</div><div className="tiny muted mono">sha256 {r.artifacts[0]?.sha256.slice(0, 16)}… {p.subject_digest_match ? "✓ matches" : ""}</div></div>
          </div>
        )}
        <dl className="kv" style={{ marginTop: 16 }}>
          {p.repo_matches_metadata != null && <><dt>Repo matches package.json / metadata</dt><dd style={{ color: p.repo_matches_metadata ? "var(--clean)" : "var(--mal)" }}>{p.repo_matches_metadata ? "yes" : "NO"}</dd></>}
          {p.identity && <><dt>Signer identity</dt><dd>{p.identity}</dd></>}
          {p.predicate_type && <><dt>Predicate</dt><dd>{p.predicate_type}</dd></>}
          {p.rekor_log_index != null && <><dt>Transparency log</dt><dd>{p.rekor_url ? <a className="link" href={p.rekor_url} target="_blank" rel="noreferrer">Rekor #{p.rekor_log_index}</a> : `Rekor #${p.rekor_log_index}`}</dd></>}
          <dt>Artifact hash</dt><dd>{r.artifacts[0]?.hash_verified ? "matches the registry's published hash" : r.artifacts[0]?.hash_verified === false ? "DOES NOT match registry" : "not checked"}</dd>
        </dl>
        {p.details.length > 0 && <ul className="small" style={{ color: "var(--text-2)", paddingLeft: 18 }}>{p.details.map((d, i) => <li key={i}>{d}</li>)}</ul>}
      </div>
      {p.status === "absent" && (
        <div className="card flat small muted">
          Most packages are not signed yet, so a missing attestation is not suspicious on its own. It matters when a package that <i>used to</i> be signed stops being signed, which Vigil flags automatically.
        </div>
      )}
    </div>
  );
}

function CodeView({ r }: { r: ScanResult }) {
  const [q, setQ] = useState("");
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const files = r.files.filter((f) => (!onlyFlagged || f.flagged) && f.path.toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="stack">
      {r.decoded_payloads.length > 0 && (
        <div className="card">
          <h2><I.key width={18} /> Hidden payloads, decoded <span className="count">{r.decoded_payloads.length}</span> <Help>{GLOSSARY.decoded}</Help></h2>
          <p className="small muted" style={{ marginTop: -6 }}>Encoded strings Vigil unwrapped (base64, hex, zlib, char codes) and analysed as code.</p>
          {r.decoded_payloads.map((d, i) => (
            <div key={i} style={{ marginTop: 12 }}>
              <div className="row small" style={{ marginBottom: 6 }}><code>{d.file}{d.line ? `:${d.line}` : ""}</code><span className="badge">{d.encoding}</span><span className="muted">{fmtBytes(d.size)}</span></div>
              <Code wrap>{d.preview}</Code>
            </div>
          ))}
        </div>
      )}
      <div className="card">
        <div className="spread" style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}><I.file width={18} /> Files <span className="count">{r.files.length}</span></h2>
          <div className="row">
            <label className="toggle small"><input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} /><span className="track" />Only flagged</label>
            <input type="search" placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 200 }} />
          </div>
        </div>
        <div className="table-wrap" style={{ maxHeight: 520, overflow: "auto" }}>
          <table className="table">
            <thead><tr><th>Path</th><th>Runs</th><th style={{ textAlign: "right" }}>Size</th></tr></thead>
            <tbody>
              {files.slice(0, 600).map((f) => (
                <tr key={f.path}>
                  <td className="mono small" style={{ color: f.flagged ? "var(--sus)" : undefined, wordBreak: "break-all" }}>{f.flagged && "● "}{f.path}</td>
                  <td>{f.context && f.context !== "runtime" && <CtxBadge c={f.context} />}</td>
                  <td className="mono small muted" style={{ textAlign: "right", whiteSpace: "nowrap" }}>{fmtBytes(f.size)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {files.length > 600 && <p className="small muted">…and {files.length - 600} more</p>}
        </div>
      </div>
    </div>
  );
}

function Deps({ r }: { r: ScanResult }) {
  if (!r.dependencies.length) return <Empty icon={<I.layers />}>No dependencies{r.options?.deps === false ? " checked (dependency tree was turned off)" : ""}.</Empty>;
  return (
    <div className="card">
      <h2><I.layers width={18} /> Dependency tree <span className="count">{r.dependencies.length}</span></h2>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Package</th><th>Version</th><th>Via</th><th>License</th><th>Flags</th></tr></thead>
          <tbody>
            {r.dependencies.map((d, i) => (
              <tr key={i}>
                <td className="mono small" style={{ paddingLeft: 12 + (d.depth - 1) * 16 }}>{d.depth > 1 && <span className="muted">└ </span>}{d.name}</td>
                <td className="mono small">{d.version || d.spec}</td>
                <td className="mono tiny muted">{d.parent}</td>
                <td className="small">{d.license || <span className="muted">–</span>}</td>
                <td>{d.flags.map((f) => <span key={f} className={`badge ${/malicious|typosquat|missing/.test(f) ? "v-malicious" : "v-low"}`} style={{ marginRight: 4 }}>{f}</span>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Vulns({ r }: { r: ScanResult }) {
  if (!r.vulnerabilities.length) return <Empty icon={<I.shieldCheck />}>No known advisories on OSV.dev for this version or its dependencies.</Empty>;
  return (
    <div className="stack" style={{ gap: 10 }}>
      {r.vulnerabilities.map((v) => (
        <div key={v.id + (v.package || "")} className="card flat" style={{ borderColor: v.malicious ? "color-mix(in srgb, var(--mal) 50%, transparent)" : undefined }}>
          <div className="spread">
            <div className="row">
              {v.malicious ? <span className="badge v-malicious">MALWARE</span> : <span className="badge s-high">{v.severity || "advisory"}</span>}
              <a className="link mono" href={v.url || `https://osv.dev/vulnerability/${v.id}`} target="_blank" rel="noreferrer">{v.id}</a>
              {v.package && <span className="mono small muted">{v.package}@{v.version}</span>}
            </div>
            {v.fixed && <span className="badge v-clean">fixed in {v.fixed}</span>}
          </div>
          <p className="small" style={{ margin: "8px 0 0", color: "var(--text-2)" }}>{v.summary || "No summary."}</p>
        </div>
      ))}
    </div>
  );
}

function Meta({ r, installCmd }: { r: ScanResult; installCmd: string }) {
  const m = r.meta;
  if (!m) return <Empty>No registry metadata (uploaded file).</Empty>;
  const regUrl = r.ecosystem === "npm" ? `https://www.npmjs.com/package/${r.name}/v/${r.version}` : `https://pypi.org/project/${r.name}/${r.version}/`;
  return (
    <div className="grid g2">
      <div className="card">
        <h2><I.box width={18} /> {m.name}</h2>
        <p style={{ marginTop: -4, color: "var(--text-2)" }}>{m.description || <span className="muted">No description.</span>}</p>
        <dl className="kv">
          <dt>License</dt><dd>{m.license || "none"}</dd>
          <dt>Published</dt><dd>{m.published_at ? `${new Date(m.published_at).toLocaleString()} (${ago(m.published_at)})` : "?"}</dd>
          <dt>Published by</dt><dd>{m.publisher || "?"}{m.previous_publisher && m.previous_publisher !== m.publisher && <span style={{ color: "var(--sus)" }}> (previous release by {m.previous_publisher})</span>}</dd>
          <dt>Maintainers</dt><dd>{m.maintainers.map((x) => x.name || x.email).join(", ") || "?"}</dd>
          <dt>Versions</dt><dd>{m.versions_count} · latest {m.latest_version}</dd>
          <dt>First release</dt><dd>{m.created_at ? ago(m.created_at) : "?"}</dd>
          <dt>Downloads</dt><dd>{m.downloads_last_month != null ? `${fmtNum(m.downloads_last_month)} / month` : "?"}</dd>
          {m.deprecated && <><dt>Deprecated</dt><dd style={{ color: "var(--sus)" }}>{m.deprecated}</dd></>}
        </dl>
        <div className="row" style={{ marginTop: 14 }}>
          <a className="btn sm" href={regUrl} target="_blank" rel="noreferrer"><I.link /> Registry</a>
          {m.repository && /^https?:/.test(m.repository) && <a className="btn sm" href={m.repository} target="_blank" rel="noreferrer"><I.github /> Repository</a>}
          {m.homepage && /^https?:/.test(m.homepage) && <a className="btn sm" href={m.homepage} target="_blank" rel="noreferrer"><I.globe /> Homepage</a>}
        </div>
      </div>
      <div className="stack">
        <div className="card">
          <h2><I.terminal width={18} /> Lifecycle scripts</h2>
          {Object.keys(m.scripts).length ? (
            <dl className="kv">{Object.entries(m.scripts).map(([k, v]) => <Frag key={k} k={k} v={v} />)}</dl>
          ) : <p className="muted small">None.</p>}
        </div>
        <div className="card">
          <h2><I.download width={18} /> Artifacts</h2>
          {r.artifacts.map((a) => (
            <dl key={a.filename} className="kv">
              <dt>File</dt><dd>{a.filename} ({a.kind})</dd>
              <dt>Size</dt><dd>{fmtBytes(a.size)} · {a.file_count} files</dd>
              <dt>SHA-256</dt><dd>{a.sha256}</dd>
            </dl>
          ))}
          <div className="row" style={{ marginTop: 12 }}><code className="small">{installCmd}</code><CopyButton text={installCmd} /></div>
        </div>
      </div>
    </div>
  );
}
