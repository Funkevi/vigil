import { useEffect, useState } from "react";
import { api } from "../api";
import { I } from "../components/Icons";
import { Empty } from "../components/ui";

type M = { precision: number; recall: number; f1: number; accuracy?: number; tp: number; fp: number; tn: number; fn: number; n?: number };
interface EvalData {
  available?: boolean;
  generated_at: string;
  version: string;
  mode: string;
  threshold: number;
  dataset: { malicious: number; benign: number; sources: string[]; notes?: string; split?: string };
  overall: M;
  by_ecosystem: Record<string, M>;
  by_split?: Record<string, M>;
  by_category?: Record<string, M>;
  ablations: { name: string; description: string; precision: number; recall: number; f1: number }[];
  curve: { threshold: number; precision: number; recall: number }[];
  timing: { median_s: number; p95_s: number; total_s: number };
  false_positives: { ecosystem: string; name: string; version?: string; score: number; top_rule?: string }[];
  false_negatives: { ecosystem: string; name: string; version?: string; score: number; top_rule?: string }[];
}

const pct = (x?: number) => (x == null ? "–" : `${(x * 100).toFixed(1)}%`);

export function Evaluation() {
  const [d, setD] = useState<EvalData | null | undefined>(undefined);
  useEffect(() => { api.evaluation().then((x) => setD(x.available === false ? null : x)).catch(() => setD(null)); }, []);
  if (d === undefined) return <div className="container"><div className="skeleton" style={{ height: 300 }} /></div>;
  return (
    <div className="container fade-in">
      <h1 style={{ fontSize: 32, letterSpacing: "-0.03em", margin: "10px 0 6px" }}>How accurate is Vigil?</h1>
      <p className="muted" style={{ marginTop: 0, maxWidth: 760, fontSize: 16 }}>
        {d && d.dataset.malicious > 0
          ? "Measured on real, published malicious packages (kept encrypted and analysed in memory, never executed) and on the most-downloaded legitimate packages, which are where false alarms hurt the most."
          : "Measured on popular legitimate packages that no tuning was done on, which is where false alarms hurt the most. The real-malware benchmark comes next."}
      </p>
      {d === null ? (
        <div className="card"><Empty icon={<I.chart />}>
          No evaluation has been run on this server yet. Run <code>vigil eval</code> to produce one; results appear here.
        </Empty></div>
      ) : <EvalBody d={d} />}
    </div>
  );
}

function EvalBody({ d }: { d: EvalData }) {
  const o = d.overall;
  if (!d.dataset.malicious) return <BenignOnly d={d} />;
  return (
    <div className="stack">
      <div className="grid g4">
        <Big n={pct(o.precision)} l="precision" sub="of packages flagged, share that were really malicious" />
        <Big n={pct(o.recall)} l="recall" sub="of malicious packages, share that were caught" />
        <Big n={pct(o.f1)} l="F1 score" sub={`at verdict ≥ "suspicious" (score ${d.threshold})`} />
        <Big n={`${d.timing.median_s.toFixed(1)}s`} l="median scan time" sub={`p95 ${d.timing.p95_s.toFixed(1)}s · ${d.mode}`} />
      </div>
      <div className="grid g2">
        <div className="card">
          <h2><I.chart width={18} /> Precision / recall by threshold</h2>
          <Curve pts={d.curve} at={d.threshold} />
        </div>
        <div className="card">
          <h2><I.layers width={18} /> Confusion matrix</h2>
          <div className="grid g2" style={{ gap: 10 }}>
            <Cell n={o.tp} l="malicious, caught" good />
            <Cell n={o.fn} l="malicious, missed" />
            <Cell n={o.fp} l="benign, false alarm" />
            <Cell n={o.tn} l="benign, passed" good />
          </div>
          <p className="small muted" style={{ marginBottom: 0 }}>
            Dataset: {d.dataset.malicious} malicious and {d.dataset.benign} benign packages{d.dataset.split ? ` · ${d.dataset.split}` : ""}. Sources: {d.dataset.sources.join("; ")}.
          </p>
        </div>
      </div>
      <div className="card">
        <h2>By ecosystem{d.by_split ? " and split" : ""}</h2>
        <MetricTable rows={{ ...d.by_ecosystem, ...(d.by_split || {}) }} />
        {d.by_category && Object.keys(d.by_category).length > 0 && (
          <p className="small muted" style={{ marginBottom: 0 }}>
            Caught by kind of attack:{" "}
            {Object.entries(d.by_category).map(([k, m], i) => (
              <span key={k}>{i ? " · " : ""}<b>{k === "compromised_lib" ? "hijacked releases of real libraries" : k === "malicious_intent" ? "packages built to be malware" : k}</b> {m.tp} of {m.tp + m.fn} ({pct(m.recall)})</span>
            ))}
          </p>
        )}
      </div>
      {d.ablations.length > 0 && (
        <div className="card">
          <h2><I.cpu width={18} /> What each layer contributes</h2>
          <p className="small muted" style={{ marginTop: -6 }}>The same evaluation with one detection layer switched off.</p>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Configuration</th><th>Precision</th><th>Recall</th><th>F1</th><th style={{ width: "30%" }}></th></tr></thead>
              <tbody>
                {d.ablations.map((a) => (
                  <tr key={a.name}>
                    <td><b>{a.name}</b><div className="tiny muted">{a.description}</div></td>
                    <td className="mono">{pct(a.precision)}</td><td className="mono">{pct(a.recall)}</td><td className="mono">{pct(a.f1)}</td>
                    <td><div className="meter"><i style={{ width: `${a.f1 * 100}%` }} /></div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <div className="grid g2">
        <ErrList title="Missed (false negatives)" items={d.false_negatives} />
        <ErrList title="False alarms (false positives)" items={d.false_positives} />
      </div>
      <p className="tiny muted">Generated {new Date(d.generated_at).toLocaleString()} with Vigil {d.version}. {d.dataset.notes}</p>
    </div>
  );
}

function Big({ n, l, sub }: { n: string; l: string; sub: string }) {
  return <div className="metric"><div className="n grad-text">{n}</div><div style={{ fontWeight: 650 }}>{l}</div><div className="tiny muted">{sub}</div></div>;
}
function Cell({ n, l, good }: { n: number; l: string; good?: boolean }) {
  return <div className="metric" style={{ textAlign: "center" }}><div className="n" style={{ color: good ? "var(--clean)" : n ? "var(--mal)" : undefined }}>{n}</div><div className="l">{l}</div></div>;
}
function MetricTable({ rows }: { rows: Record<string, M> }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead><tr><th></th><th>Precision</th><th>Recall</th><th>F1</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th></tr></thead>
        <tbody>{Object.entries(rows).map(([k, m]) => (
          <tr key={k}><td><b>{k}</b></td><td className="mono">{pct(m.precision)}</td><td className="mono">{pct(m.recall)}</td><td className="mono">{pct(m.f1)}</td>
            <td className="mono">{m.tp}</td><td className="mono">{m.fp}</td><td className="mono">{m.fn}</td><td className="mono">{m.tn}</td></tr>
        ))}</tbody>
      </table>
    </div>
  );
}
function ErrList({ title, items }: { title: string; items: EvalData["false_positives"] }) {
  return (
    <div className="card">
      <h2>{title} <span className="count">{items.length}</span></h2>
      {items.length === 0 ? <p className="muted small">None.</p> : (
        <div style={{ maxHeight: 300, overflow: "auto" }}>
          {items.slice(0, 60).map((x, i) => (
            <div key={i} className="spread small" style={{ padding: "6px 0", borderBottom: "1px solid var(--border)" }}>
              <span className="mono">{x.ecosystem}:{x.name}{x.version ? `@${x.version}` : ""}</span>
              <span className="muted mono tiny">{x.score} {x.top_rule || ""}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Curve({ pts, at }: { pts: EvalData["curve"]; at: number }) {
  const W = 520, H = 240, P = 34;
  const x = (t: number) => P + (t / 100) * (W - P - 10);
  const y = (v: number) => H - P - v * (H - P - 12);
  const line = (k: "precision" | "recall") => pts.map((p, i) => `${i ? "L" : "M"}${x(p.threshold).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height: "auto" }} role="img" aria-label="Precision and recall against score threshold">
      {[0, 0.25, 0.5, 0.75, 1].map((v) => (
        <g key={v}><line x1={P} x2={W - 10} y1={y(v)} y2={y(v)} stroke="var(--border)" /><text x={P - 6} y={y(v) + 4} fontSize="10" textAnchor="end" fill="var(--muted)">{v * 100}%</text></g>
      ))}
      {[0, 20, 45, 75, 100].map((t) => <text key={t} x={x(t)} y={H - P + 16} fontSize="10" textAnchor="middle" fill="var(--muted)">{t}</text>)}
      <text x={(W + P) / 2} y={H - 4} fontSize="10" textAnchor="middle" fill="var(--muted)">risk score threshold</text>
      <line x1={x(at)} x2={x(at)} y1={12} y2={H - P} stroke="var(--accent)" strokeDasharray="4 4" />
      <path d={line("precision")} fill="none" stroke="var(--accent-2)" strokeWidth="2.5" />
      <path d={line("recall")} fill="none" stroke="var(--mal)" strokeWidth="2.5" />
      <g fontSize="11"><circle cx={P + 10} cy={18} r="4" fill="var(--accent-2)" /><text x={P + 18} y={22} fill="var(--text-2)">precision</text>
        <circle cx={P + 90} cy={18} r="4" fill="var(--mal)" /><text x={P + 98} y={22} fill="var(--text-2)">recall</text></g>
    </svg>
  );
}

/** Before the malware benchmark has run there is no recall or precision, only a false-alarm rate. */
function BenignOnly({ d }: { d: EvalData }) {
  const far = (m: M) => (m.fp + m.tn ? m.fp / (m.fp + m.tn) : 0);
  return (
    <div className="stack">
      <div className="grid g4">
        <Big n={pct(far(d.overall))} l="false-alarm rate" sub={`${d.overall.fp} of ${d.overall.fp + d.overall.tn} popular packages flagged`} />
        <Big n={pct(far(d.by_ecosystem.npm || d.overall))} l="on npm" sub={`${d.by_ecosystem.npm?.fp ?? 0} of ${(d.by_ecosystem.npm?.fp ?? 0) + (d.by_ecosystem.npm?.tn ?? 0)}`} />
        <Big n={pct(far(d.by_ecosystem.pypi || d.overall))} l="on PyPI" sub={`${d.by_ecosystem.pypi?.fp ?? 0} of ${(d.by_ecosystem.pypi?.fp ?? 0) + (d.by_ecosystem.pypi?.tn ?? 0)}`} />
        <Big n={`${d.timing.median_s?.toFixed(1)}s`} l="median scan time" sub={`p95 ${d.timing.p95_s?.toFixed(1)}s`} />
      </div>
      <div className="reco" style={{ marginTop: 0 }}>
        <I.flask style={{ color: "var(--accent-2)" }} />
        <div>
          <b>Malware detection rate (recall) not measured yet</b>
          <div className="small muted">This run used only legitimate packages: {d.dataset.sources.join("; ")}. It measures how often Vigil raises a false alarm at the "suspicious" threshold (score {d.threshold}).
            Recall needs the real-malware benchmark (<code>vigil eval --malicious …</code>).</div>
        </div>
      </div>
      <ErrList title="False alarms" items={d.false_positives} />
      <p className="tiny muted">Generated {new Date(d.generated_at).toLocaleString()} with Vigil {d.version}.</p>
    </div>
  );
}
