import { useState } from "react";
import { I } from "../components/Icons";
import { ago, Code, CopyButton, CtxBadge, EcoBadge, ExportMenu, Gauge, VERDICT_COLOR, VerdictBanner } from "../components/ui";
import type { DiffResult, FileChange } from "../types";
import { Findings } from "./ResultPage";

export function DiffReport({ r }: { r: DiffResult }) {
  const [onlyFlagged, setOnlyFlagged] = useState(r.files.some((f) => f.flagged));
  const files = r.files.filter((f) => !onlyFlagged || f.flagged);
  const hookKeys = [...new Set([...Object.keys(r.hooks_from), ...Object.keys(r.hooks_to)])];
  const depRows: [string, string, string, string][] = [
    ...Object.entries(r.deps_added).map(([k, v]) => [k, "", v, "added"] as [string, string, string, string]),
    ...Object.entries(r.deps_removed).map(([k, v]) => [k, v, "", "removed"] as [string, string, string, string]),
    ...Object.entries(r.deps_changed).map(([k, [a, b]]) => [k, a, b, "changed"] as [string, string, string, string]),
  ];
  const ownerChanged = r.publisher_from && r.publisher_to && r.publisher_from !== r.publisher_to;
  const add = r.files.reduce((a, f) => a + f.added_lines, 0);
  const del = r.files.reduce((a, f) => a + f.removed_lines, 0);

  return (
    <div className="container fade-in">
      <section className="card">
        <div className="report-head">
          <Gauge score={r.score_to} verdict={r.verdict} label={`was ${r.score_from}`} />
          <div style={{ minWidth: 0 }}>
            <div className="row"><VerdictBanner v={r.verdict} /><EcoBadge e={r.ecosystem} /></div>
            <h1 className="pkg-title">{r.name} <span className="ver">{r.from_version} → {r.to_version}</span></h1>
            <p className="headline">{r.headline}</p>
            <p className="small muted" style={{ margin: "6px 0 0" }}>
              {r.files.length} files changed · <span style={{ color: "var(--clean)" }}>+{add}</span> <span style={{ color: "var(--mal)" }}>−{del}</span> · compared {ago(r.created_at)}
            </p>
          </div>
        </div>
        <div className="toolbar"><ExportMenu id={r.id} kind="diff" /><CopyButton text={`${location.origin}/r/${r.id}`} label="Copy link" /></div>
      </section>

      <div className="grid g3" style={{ marginTop: 18 }}>
        <div className="card" style={{ borderColor: ownerChanged ? "color-mix(in srgb, var(--sus) 55%, transparent)" : undefined }}>
          <h2><I.key width={18} /> Who published</h2>
          <div className="mono small">{r.publisher_from || "?"} <span className="muted">→</span> <b style={{ color: ownerChanged ? "var(--sus)" : undefined }}>{r.publisher_to || "?"}</b></div>
          {(r.maintainers_added.length > 0 || r.maintainers_removed.length > 0) && (
            <div className="small" style={{ marginTop: 10 }}>
              {r.maintainers_added.map((m) => <div key={m} style={{ color: "var(--sus)" }}>+ maintainer {m}</div>)}
              {r.maintainers_removed.map((m) => <div key={m} className="muted">− maintainer {m}</div>)}
            </div>
          )}
          {ownerChanged && <p className="small" style={{ color: "var(--text-2)", marginBottom: 0 }}>A different account published this release. That is how event-stream and ua-parser-js were hijacked.</p>}
        </div>
        <div className="card">
          <h2><I.shield width={18} /> Build signature</h2>
          <div className="mono small">{r.provenance_from || "?"} <span className="muted">→</span> <b style={{ color: r.provenance_from === "verified" && r.provenance_to !== "verified" ? "var(--mal)" : undefined }}>{r.provenance_to || "?"}</b></div>
        </div>
        <div className="card">
          <h2><I.terminal width={18} /> Install hooks</h2>
          {hookKeys.length ? hookKeys.map((k) => (
            <div key={k} className="small" style={{ marginBottom: 6 }}>
              <b>{k}</b>{" "}
              {r.hooks_from[k] === r.hooks_to[k] ? <span className="muted">unchanged</span> : !r.hooks_from[k] ? <span style={{ color: "var(--mal)" }}>ADDED</span> : !r.hooks_to[k] ? <span className="muted">removed</span> : <span style={{ color: "var(--sus)" }}>changed</span>}
              {r.hooks_to[k] && <div className="mono tiny muted" style={{ wordBreak: "break-all" }}>{r.hooks_to[k]}</div>}
            </div>
          )) : <p className="muted small" style={{ margin: 0 }}>None in either version.</p>}
        </div>
      </div>

      {r.summary.length > 0 && (
        <div className="card" style={{ marginTop: 18 }}>
          <h2><I.book width={18} /> What changed</h2>
          <ul className={`story ${r.verdict}`}>{r.summary.map((s, i) => <li key={i}>{s}</li>)}</ul>
        </div>
      )}

      {r.new_findings.length > 0 && (
        <div style={{ marginTop: 18 }}>
          <h2 className="section-title" style={{ color: VERDICT_COLOR[r.verdict] }}>New in {r.to_version} <span className="count">{r.new_findings.length}</span></h2>
          <Findings findings={r.new_findings} compact />
        </div>
      )}
      {r.resolved_findings.length > 0 && (
        <details className="card flat" style={{ marginTop: 18 }}>
          <summary style={{ cursor: "pointer", fontWeight: 600 }}>Gone since {r.from_version} ({r.resolved_findings.length})</summary>
          <div style={{ marginTop: 12 }}><Findings findings={r.resolved_findings} compact /></div>
        </details>
      )}

      {depRows.length > 0 && (
        <div className="card" style={{ marginTop: 18 }}>
          <h2><I.layers width={18} /> Dependency changes <span className="count">{depRows.length}</span></h2>
          <table className="table">
            <thead><tr><th>Package</th><th>Before</th><th>After</th><th></th></tr></thead>
            <tbody>{depRows.map(([n, a, b, k]) => (
              <tr key={n}><td className="mono small">{n}</td><td className="mono small muted">{a}</td><td className="mono small">{b}</td>
                <td><span className={`badge ${k === "added" ? "v-low" : ""}`}>{k}</span></td></tr>
            ))}</tbody>
          </table>
        </div>
      )}

      <div className="card" style={{ marginTop: 18 }}>
        <div className="spread" style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}><I.file width={18} /> Files <span className="count">{r.files.length}</span></h2>
          <label className="toggle small"><input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} /><span className="track" />Only risky changes</label>
        </div>
        {files.length === 0 ? <p className="muted">No {onlyFlagged ? "risky " : ""}file changes.</p> : files.slice(0, 200).map((f) => <FileDiff key={f.path} f={f} />)}
      </div>
      {r.warnings.length > 0 && <div className="small muted" style={{ marginTop: 14 }}>{r.warnings.join(" · ")}</div>}
    </div>
  );
}

function FileDiff({ f }: { f: FileChange }) {
  const [open, setOpen] = useState(f.flagged);
  const color = f.change === "added" ? "var(--clean)" : f.change === "removed" ? "var(--mal)" : "var(--sus)";
  return (
    <div className={`finding${open ? " open" : ""}`}>
      <div className="fh" onClick={() => setOpen(!open)} role="button" aria-expanded={open}>
        <span className="sev-bar" style={{ background: f.flagged ? "var(--mal)" : "var(--border-2)" }} />
        <div className="row" style={{ minWidth: 0, gap: 8 }}>
          <span className="mono small" style={{ wordBreak: "break-all" }}>{f.path}</span>
          <span className="tiny" style={{ color }}>{f.change}</span>
          <CtxBadge c={f.context && f.context !== "runtime" ? f.context : null} />
        </div>
        <span className="mono tiny"><span style={{ color: "var(--clean)" }}>+{f.added_lines}</span> <span style={{ color: "var(--mal)" }}>−{f.removed_lines}</span></span>
      </div>
      {open && <div className="fb">{f.patch ? <Code diff>{f.patch}</Code> : <p className="muted small">Binary or too large to show.</p>}</div>}
    </div>
  );
}
