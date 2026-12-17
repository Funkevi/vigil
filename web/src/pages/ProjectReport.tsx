import { useMemo, useState } from "react";
import { api } from "../api";
import { I } from "../components/Icons";
import { ago, CopyButton, Donut, EcoBadge, ExportMenu, Gauge, useToast, VERDICT_COLOR, VerdictBadge, VerdictBanner } from "../components/ui";
import { Link, useRouter } from "../router";
import type { ProjectDep, ProjectResult, Verdict } from "../types";
import { Findings } from "./ResultPage";

const ORDER: Verdict[] = ["malicious", "suspicious", "low", "clean"];

export function ProjectReport({ r }: { r: ProjectResult }) {
  const [filter, setFilter] = useState<string>(r.counts.malicious || r.counts.suspicious ? "risky" : "all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const c = r.counts;
  const deps = useMemo(() => {
    const list = r.deps.filter((d) => {
      if (filter === "risky" && !(d.verdict === "malicious" || d.verdict === "suspicious")) return false;
      if (filter === "flagged" && d.verdict === "clean") return false;
      if (filter === "direct" && !d.direct) return false;
      if (filter === "vuln" && !d.vulnerabilities.some((v) => !v.malicious)) return false;
      if (filter === "scripts" && !d.install_script) return false;
      return !q || d.name.toLowerCase().includes(q.toLowerCase());
    });
    return list.sort((a, b) => b.score - a.score || Number(b.direct) - Number(a.direct) || a.name.localeCompare(b.name));
  }, [r, filter, q]);

  const filters: [string, string, number][] = [
    ["risky", "Malicious & suspicious", (c.malicious || 0) + (c.suspicious || 0)],
    ["flagged", "Anything flagged", (c.malicious || 0) + (c.suspicious || 0) + (c.low || 0)],
    ["direct", "Direct", c.direct || 0],
    ["vuln", "Known vulnerabilities", c.vulnerable || 0],
    ["scripts", "Install scripts", c.install_scripts || 0],
    ["all", "All", c.total || 0],
  ];

  return (
    <div className="container fade-in">
      <section className="card">
        <div className="report-head">
          <Gauge score={r.score} verdict={r.verdict} />
          <div style={{ minWidth: 0 }}>
            <div className="row"><VerdictBanner v={r.verdict} />{r.ecosystems.map((e) => <EcoBadge key={e} e={e} />)}</div>
            <h1 className="pkg-title" style={{ fontFamily: "var(--font)" }}>{r.name}</h1>
            <p className="headline">{r.headline}</p>
            <p className="small muted" style={{ margin: "6px 0 0" }}>{r.files.join(", ")} · {c.total} packages · scanned {ago(r.created_at)} in {r.duration_s.toFixed(1)}s</p>
          </div>
        </div>
        <div className={`reco ${r.verdict}`}>
          {r.verdict === "malicious" ? <I.skull style={{ color: "var(--mal)" }} /> : <I.shieldCheck style={{ color: VERDICT_COLOR[r.verdict] }} />}
          <div><b>What to do</b><div style={{ color: "var(--text-2)" }}>{r.recommendation}</div></div>
        </div>
        <div className="toolbar"><ExportMenu id={r.id} kind="project" /><CopyButton text={`${location.origin}/r/${r.id}`} label="Copy link" /></div>
      </section>

      <div className="grid g2" style={{ marginTop: 18 }}>
        <div className="card row" style={{ gap: 26, alignItems: "center" }}>
          <Donut parts={ORDER.map((v) => ({ v: v === "clean" ? c.total - (c.malicious || 0) - (c.suspicious || 0) - (c.low || 0) : c[v] || 0, c: VERDICT_COLOR[v], l: v }))}
            label={<div><b style={{ fontSize: 26 }}>{c.total}</b><div className="tiny muted">packages</div></div>} />
          <div className="donut-legend">
            {ORDER.map((v) => (
              <div key={v}><i style={{ background: VERDICT_COLOR[v] }} />{v === "clean" ? c.total - (c.malicious || 0) - (c.suspicious || 0) - (c.low || 0) : c[v] || 0} {v}</div>
            ))}
          </div>
        </div>
        <div className="card">
          <h2><I.book width={18} /> Summary</h2>
          {r.story.length ? <ul className={`story ${r.verdict}`}>{r.story.map((s, i) => <li key={i}>{s}</li>)}</ul> : <p className="muted">Nothing worrying found.</p>}
        </div>
      </div>

      <div className="grid g4" style={{ marginTop: 18 }}>
        <Metric n={c.unclaimed || 0} l="names not on the registry" bad tip="Anyone can register these and win the install (dependency confusion)." />
        <Metric n={c.lookalikes || 0} l="lookalike names" bad tip="Names one typo away from a popular package." />
        <Metric n={c.advisories || 0} l="known vulnerabilities" tip="From OSV.dev." />
        <Metric n={c.new_releases || 0} l="very fresh releases" tip="Published within the cooldown window." />
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="spread" style={{ marginBottom: 14 }}>
          <div className="seg" style={{ flexWrap: "wrap" }}>
            {filters.map(([k, l, n]) => <button key={k} className={filter === k ? "on" : ""} onClick={() => setFilter(k)}>{l} <span className="muted">{n}</span></button>)}
          </div>
          <input type="search" placeholder="Search packages…" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 240 }} />
        </div>
        {deps.length === 0 ? <p className="muted" style={{ textAlign: "center", padding: 20 }}>No packages match.</p> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Package</th><th>Version</th><th>Verdict</th><th>Why</th><th></th></tr></thead>
              <tbody>
                {deps.slice(0, 500).map((d) => {
                  const key = `${d.ecosystem}:${d.name}@${d.version}`;
                  return (
                    <DepRow key={key} d={d} open={open === key} toggle={() => setOpen(open === key ? null : key)} />
                  );
                })}
              </tbody>
            </table>
            {deps.length > 500 && <p className="small muted">Showing 500 of {deps.length}. Export SARIF or JSON for the full list.</p>}
          </div>
        )}
      </div>
      {r.warnings.length > 0 && (
        <details className="card flat small" style={{ marginTop: 18 }}>
          <summary className="muted" style={{ cursor: "pointer" }}>{r.warnings.length} note(s)</summary>
          <ul style={{ paddingLeft: 18 }}>{r.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </details>
      )}
    </div>
  );
}

function Metric({ n, l, bad, tip }: { n: number; l: string; bad?: boolean; tip: string }) {
  return <div className="metric" title={tip}><div className="n" style={{ color: n && bad ? "var(--mal)" : undefined }}>{n}</div><div className="l">{l}</div></div>;
}

function DepRow({ d, open, toggle }: { d: ProjectDep; open: boolean; toggle: () => void }) {
  const { go } = useRouter();
  const toast = useToast();
  const scan = async () => {
    try {
      const j = await api.scan({ ecosystem: d.ecosystem, name: d.name, version: d.version || undefined, deps: true });
      go(j.job_id ? `/job/${j.job_id}` : `/r/${j.result_id}`);
    } catch (e) { toast(String((e as Error).message), true); }
  };
  return (
    <>
      <tr className="click" onClick={toggle}>
        <td>
          <div className="row" style={{ gap: 6 }}>
            <span className="mono small" style={{ fontWeight: 600 }}>{d.name}</span>
            {!d.direct && <span className="tiny muted">transitive</span>}
            {d.dev && <span className="badge" style={{ fontSize: 10 }}>dev</span>}
          </div>
          <div className="tiny muted">{d.source_file}{d.ecosystem === "pypi" ? " · PyPI" : " · npm"}</div>
        </td>
        <td className="mono small">{d.version || <span style={{ color: "var(--sus)" }}>{d.spec || "unpinned"}</span>}</td>
        <td><VerdictBadge v={d.verdict} score={d.score} /></td>
        <td className="small" style={{ color: "var(--text-2)", maxWidth: 420 }}>{d.reasons.slice(0, 2).join("; ") || <span className="muted">–</span>}</td>
        <td><I.down width={16} style={{ transform: open ? "rotate(180deg)" : undefined, color: "var(--muted)" }} /></td>
      </tr>
      {open && (
        <tr>
          <td colSpan={5} style={{ background: "var(--surface)" }}>
            <div className="stack" style={{ gap: 12, padding: "4px 0" }}>
              {d.reasons.length > 0 && <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{d.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>}
              {d.lookalike_of && <div className="small">Looks like <b className="mono">{d.lookalike_of}</b>. Did you mean that one?</div>}
              {d.findings.length > 0 && <Findings findings={d.findings} compact />}
              {d.vulnerabilities.length > 0 && (
                <div className="row">{d.vulnerabilities.map((v) => (
                  <a key={v.id} className={`badge ${v.malicious ? "v-malicious" : "s-high"}`} href={v.url || `https://osv.dev/vulnerability/${v.id}`} target="_blank" rel="noreferrer">
                    {v.id}{v.fixed ? ` · fixed in ${v.fixed}` : ""}
                  </a>
                ))}</div>
              )}
              <div className="row">
                {d.deep_scan_id ? <Link to={`/r/${d.deep_scan_id}`} className="btn sm"><I.eye /> Full report</Link> : <button className="btn sm" onClick={scan}><I.search /> Deep scan this package</button>}
                <span className="mono tiny muted">{d.purl}</span>
                <CopyButton text={d.purl} label="purl" />
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
