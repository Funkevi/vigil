import { useEffect, useRef, useState } from "react";
import { api, followJob } from "../api";
import { I } from "../components/Icons";
import { Link, useRouter } from "../router";
import type { JobEvent, SystemInfo } from "../types";

type StageState = { status: string; message: string; t0?: number; t1?: number };

const FALLBACK_STAGES = [
  ["resolve", "Resolve package"], ["download", "Download & verify"], ["static", "Static analysis"], ["names", "Typosquat & confusion"],
  ["intel", "Threat intelligence"], ["provenance", "Provenance (Sigstore)"], ["deps", "Dependency tree"], ["sandbox", "Sandbox detonation"], ["verdict", "Verdict"],
];

const TIPS = [
  "Most malicious packages act at install time, through a postinstall hook or setup.py, before you ever import them.",
  "Typosquats rely on one wrong keystroke: lodahs, colourama, djang0. Vigil checks names against the most popular packages.",
  "Dependency confusion happens when a public package claims the name of your private one. Configure your internal scopes so Vigil can warn you.",
  "Sandbox detonation plants fake AWS keys, npm tokens and SSH keys. If any of them leave the box, the package is stealing.",
  "A Sigstore attestation proves which repository and CI workflow built a release. Losing it between versions is a red flag.",
  "Obfuscated code is not proof of malice, but obfuscated code that runs on install and talks to the network almost always is.",
];

export function JobPage({ id, sys }: { id: string; sys: SystemInfo | null }) {
  const { go } = useRouter();
  const [kind, setKind] = useState<string>("package");
  const [label, setLabel] = useState("");
  const [stages, setStages] = useState<Record<string, StageState>>({});
  const [logs, setLogs] = useState<{ t?: number; msg: string; level?: string }[]>([]);
  const [error, setError] = useState<{ message: string; code?: string } | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const [tip, setTip] = useState(() => Math.floor(Math.random() * TIPS.length));
  const consoleRef = useRef<HTMLDivElement>(null);
  const t0 = useRef(Date.now());

  useEffect(() => {
    api.job(id).then((j) => { setKind(j.kind); setLabel(j.label); }).catch(() => {});
    const stop = followJob(id, (ev: JobEvent) => {
      if (ev.type === "stage" && ev.stage) {
        setStages((s) => {
          const prev = s[ev.stage!] || { status: "pending", message: "" };
          return { ...s, [ev.stage!]: { status: ev.status || prev.status, message: ev.message || prev.message, t0: ev.status === "running" ? ev.t : prev.t0, t1: ev.status !== "running" ? ev.t : prev.t1 } };
        });
        if (ev.message) setLogs((l) => [...l.slice(-300), { t: ev.t, msg: `${ev.stage}: ${ev.message}` }]);
      } else if (ev.type === "log" && ev.message) {
        setLogs((l) => [...l.slice(-300), { t: ev.t, msg: ev.message!, level: ev.level }]);
      } else if (ev.type === "queued" && ev.message) {
        setLogs((l) => [...l, { msg: ev.message! }]);
      } else if (ev.type === "done" && ev.result_id) {
        setTimeout(() => go(`/r/${ev.result_id}`, true), 450);
      } else if (ev.type === "error") {
        setError({ message: ev.message || "The scan failed.", code: ev.code });
      }
    });
    const tick = setInterval(() => setElapsed(Math.floor((Date.now() - t0.current) / 1000)), 1000);
    const tipT = setInterval(() => setTip((x) => (x + 1) % TIPS.length), 7000);
    return () => { stop(); clearInterval(tick); clearInterval(tipT); };
  }, [id]);

  useEffect(() => { consoleRef.current?.scrollTo({ top: consoleRef.current.scrollHeight }); }, [logs]);

  const order: [string, string][] = kind === "project"
    ? (sys?.project_stages.map((s) => [s.id, s.label] as [string, string]) || [])
    : kind === "diff" ? [["diff", "Comparing releases"]]
    : (sys?.stages.map((s) => [s.id, s.label] as [string, string]) || FALLBACK_STAGES as [string, string][]);
  const done = order.filter(([k]) => ["done", "skipped", "error"].includes(stages[k]?.status)).length;
  const pct = order.length ? Math.round((done / order.length) * 100) : 0;

  if (error) {
    return (
      <div className="container job-wrap">
        <div className="card stack" style={{ textAlign: "center", alignItems: "center" }}>
          <I.alert width={42} style={{ color: error.code === "not_found" ? "var(--sus)" : "var(--mal)" }} />
          <h2 style={{ margin: 0 }}>{error.code === "not_found" ? "Package not found" : "The scan could not finish"}</h2>
          <p className="muted" style={{ margin: 0, maxWidth: 560 }}>{error.message}</p>
          {error.code === "not_found" && (
            <p className="small" style={{ margin: 0, maxWidth: 560 }}>
              A name that does not exist on the public registry can still be dangerous: if it is one of your private packages, anyone can register it and win
              the install (dependency confusion). Consider claiming it or using a scoped name.
            </p>
          )}
          <div className="row"><Link to="/" className="btn primary">New scan</Link><button className="btn" onClick={() => location.reload()}><I.refresh /> Retry</button></div>
        </div>
      </div>
    );
  }

  return (
    <div className="container job-wrap fade-in">
      <div style={{ textAlign: "center" }}>
        <div className="radar"><div className="ring" /><div className="ring" /><div className="ring" /><div className="sweep" /><div className="core" /></div>
        <h1 style={{ margin: "0 0 6px", fontSize: 26, letterSpacing: "-0.02em" }}>
          {kind === "project" ? "Scanning your project" : kind === "diff" ? "Comparing releases" : "Inspecting"}{" "}
          <span className="mono grad-text">{label}</span>
        </h1>
        <p className="muted" style={{ margin: 0 }}>{elapsed}s elapsed · {pct}% · you can leave this page, the result will be in History</p>
      </div>
      <div className="card" style={{ marginTop: 26 }}>
        <div className="meter" style={{ marginBottom: 14 }}><i style={{ width: `${Math.max(pct, 3)}%`, transition: "width .5s" }} /></div>
        <div className="stages">
          {order.map(([k, l]) => {
            const s = stages[k];
            const status = s?.status || "pending";
            return (
              <div key={k} className={`stage-row ${status}`}>
                <div className="si">{status === "done" ? <I.check width={14} /> : status === "error" ? "!" : status === "skipped" ? "–" : ""}</div>
                <div style={{ minWidth: 0 }}>
                  <div className="sl">{l}</div>
                  {s?.message && <div className="sm">{s.message}</div>}
                </div>
                <div className="st">{s?.t1 != null && s?.t0 != null ? `${(s.t1 - s.t0).toFixed(1)}s` : status === "running" ? "…" : ""}</div>
              </div>
            );
          })}
        </div>
        {logs.length > 0 && (
          <div className="console" ref={consoleRef} aria-live="polite">
            {logs.map((l, i) => (
              <div key={i} className={l.level === "warn" ? "warn" : undefined}>
                <span className="t">{l.t != null ? `${l.t.toFixed(1)}s` : "    "}</span>{l.msg}
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="card flat" style={{ marginTop: 18, display: "flex", gap: 14, alignItems: "flex-start" }}>
        <I.spark width={20} style={{ color: "var(--accent-2)", flexShrink: 0, marginTop: 2 }} />
        <p key={tip} className="small fade-in" style={{ margin: 0, color: "var(--text-2)" }}>{TIPS[tip]}</p>
      </div>
    </div>
  );
}
