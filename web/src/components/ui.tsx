import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { download } from "../api";
import type { Sev, Verdict } from "../types";
import { I } from "./Icons";

export const VERDICT_COLOR: Record<Verdict, string> = { malicious: "var(--mal)", suspicious: "var(--sus)", low: "var(--low)", clean: "var(--clean)" };
export const SEV_COLOR: Record<Sev, string> = { critical: "var(--mal)", high: "var(--sus)", medium: "var(--low)", low: "var(--accent-2)", info: "var(--info)" };
export const VERDICT_LABEL: Record<Verdict, string> = { malicious: "Malicious", suspicious: "Suspicious", low: "Low risk", clean: "Clean" };

export function useCountUp(target: number, ms = 900) {
  const [v, setV] = useState(0);
  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return setV(target);
    let raf = 0;
    const t0 = performance.now();
    const step = (now: number) => {
      const k = Math.min(1, (now - t0) / ms);
      setV(Math.round(target * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return v;
}

export function Gauge({ score, verdict, size = 168, label = "risk" }: { score: number; verdict: Verdict; size?: number; label?: string }) {
  const v = useCountUp(score);
  const r = 70, c = 2 * Math.PI * r;
  const [drawn, setDrawn] = useState(0);
  useEffect(() => {
    const t = setTimeout(() => setDrawn(score), 60);
    return () => clearTimeout(t);
  }, [score]);
  return (
    <div className={`gauge ${verdict}`} style={{ width: size, height: size }} role="img" aria-label={`Risk score ${score} of 100, ${verdict}`}>
      <svg viewBox="0 0 168 168">
        <circle cx="84" cy="84" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="12" />
        <circle cx="84" cy="84" r={r} fill="none" stroke={VERDICT_COLOR[verdict]} strokeWidth="12" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - Math.max(drawn, 1.5) / 100)}
          style={{ transition: "stroke-dashoffset 1.1s cubic-bezier(.2,.8,.2,1)", filter: `drop-shadow(0 0 10px ${VERDICT_COLOR[verdict]})` }} />
      </svg>
      <div className="val">
        <div>
          <b style={{ color: VERDICT_COLOR[verdict] }}>{v}</b>
          <span>{label}</span>
        </div>
      </div>
    </div>
  );
}

/** A small "?" that explains a term on hover or keyboard focus. */
export function Help({ children }: { children: ReactNode }) {
  return (
    <span className="help" tabIndex={0} role="note">
      <I.help />
      <span className="tip">{children}</span>
    </span>
  );
}

export const GLOSSARY: Record<string, string> = {
  chain: "A supply-chain attack usually goes: get installed, run code, gather secrets, hide, send them out. Each box shows how strongly that step is present. Normal packages stay dark.",
  provenance: "A signed record, stored in a public log (Sigstore), saying which source repository and CI workflow built this exact file. It proves the package was not built on someone's laptop or swapped after the fact.",
  sandbox: "Vigil installs the package inside a locked-down gVisor container with no real internet, plants fake passwords and keys, and watches what the package touches. If a fake key leaves the box, that is proof of theft.",
  typosquat: "A package with a name one typo away from a popular one (lodahs instead of lodash), published to catch people who mistype.",
  confusion: "Dependency confusion: an attacker publishes a public package with the same name as one of your private packages, and your installer picks the public one.",
  score: "0 to 100. Under 20 is clean, 20 to 44 low risk, 45 to 74 suspicious, 75 and above malicious. Many weak signals never add up to 'suspicious' on their own.",
  findings: "Every individual thing Vigil noticed, with the exact file and line, how sure it is, and when it would run.",
  decoded: "Attackers often hide code in base64, hex or compressed strings. Vigil unwraps those layers and shows what was hidden.",
};

export function VerdictBadge({ v, score }: { v: Verdict; score?: number }) {
  return (
    <span className={`badge v-${v}`}>
      <span className="dot" />
      {VERDICT_LABEL[v]}
      {score !== undefined && <span className="mono" style={{ opacity: 0.8 }}>{score}</span>}
    </span>
  );
}

export function VerdictBanner({ v }: { v: Verdict }) {
  const Icon = v === "malicious" ? I.skull : v === "suspicious" ? I.alert : v === "low" ? I.eye : I.shieldCheck;
  return (
    <span className={`verdict-banner ${v}`}>
      <Icon width={16} height={16} />
      {VERDICT_LABEL[v].toUpperCase()}
    </span>
  );
}

export function SevBadge({ s }: { s: Sev }) {
  return <span className={`badge s-${s}`}>{s}</span>;
}

export function CtxBadge({ c }: { c?: string | null }) {
  if (!c) return null;
  const label: Record<string, string> = { install: "runs on install", startup: "runs on Python start", import: "runs on import", runtime: "runtime", dormant: "tests/docs", metadata: "metadata", sandbox: "observed in sandbox", provenance: "provenance", intel: "threat intel", name: "name" };
  return <span className={`badge ctx-${c}`}>{label[c] || c}</span>;
}

export function EcoBadge({ e }: { e: string }) {
  return <span className="badge eco">{e === "pypi" ? "PyPI" : e}</span>;
}

export function Code({ children, wrap = false, diff = false }: { children: string; wrap?: boolean; diff?: boolean }) {
  if (!diff) return <pre className={`code${wrap ? " wrap" : ""}`}>{children}</pre>;
  return (
    <pre className="code">
      {children.split("\n").map((l, i) => (
        <span key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "diff-add" : l.startsWith("-") && !l.startsWith("---") ? "diff-del" : l.startsWith("@@") ? "diff-hunk" : undefined}>
          {l || " "}
          {"\n"}
        </span>
      ))}
    </pre>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [ok, setOk] = useState(false);
  return (
    <button className="btn sm" onClick={() => navigator.clipboard.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1500); })}>
      {ok ? <I.check /> : <I.copy />} {ok ? "Copied" : label}
    </button>
  );
}

export function ExportMenu({ id, kind }: { id: string; kind: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const toast = useToast();
  useEffect(() => {
    const on = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener("click", on);
    return () => document.removeEventListener("click", on);
  }, []);
  const items = kind === "diff"
    ? [["md", "Markdown report"], ["json", "Raw JSON"]]
    : [["cyclonedx", "SBOM · CycloneDX 1.6"], ["spdx", "SBOM · SPDX 2.3"], ["sarif", "SARIF (code scanning)"], ["md", "Markdown report"], ["json", "Raw JSON"]];
  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button className="btn" onClick={() => setOpen(!open)} aria-expanded={open}>
        <I.download /> Export <I.down width={14} height={14} />
      </button>
      {open && (
        <div className="suggest" style={{ width: 240, right: 0, left: "auto" }}>
          {items.map(([f, l]) => (
            <button key={f} onClick={() => { setOpen(false); download(id, f).catch((e) => toast(String(e.message || e), true)); }} style={{ fontFamily: "var(--font)" }}>
              {l} <span className="tiny muted mono">.{f === "cyclonedx" ? "cdx.json" : f === "spdx" ? "spdx.json" : f}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function Toggle({ checked, onChange, label, disabled, title }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean; title?: string }) {
  return (
    <label className={`toggle${disabled ? " disabled" : ""}`} title={title}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="track" />
      {label}
    </label>
  );
}

export function Seg<T extends string>({ value, options, onChange }: { value: T; options: [T, string][]; onChange: (v: T) => void }) {
  return (
    <div className="seg" role="radiogroup">
      {options.map(([v, l]) => (
        <button key={v} type="button" role="radio" aria-checked={v === value} className={v === value ? "on" : ""} onClick={() => onChange(v)}>
          {l}
        </button>
      ))}
    </div>
  );
}

export function Empty({ icon, children }: { icon?: ReactNode; children: ReactNode }) {
  return <div className="empty">{icon}<div>{children}</div></div>;
}

export function ago(iso?: string | null) {
  if (!iso) return "";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 60) return `${Math.floor(s / 86400)} days ago`;
  return new Date(iso).toLocaleDateString();
}

export function fmtBytes(n?: number | null) {
  if (n == null) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function fmtNum(n?: number | null) {
  if (n == null) return "–";
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
  return String(n);
}

/* ---------- toast ---------- */
const ToastCtx = createContext<(msg: string, error?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastCtx);
export function ToastHost({ children }: { children: ReactNode }) {
  const [t, setT] = useState<{ msg: string; error: boolean } | null>(null);
  const timer = useRef(0);
  const show = (msg: string, error = false) => {
    setT({ msg, error });
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setT(null), 4000);
  };
  return (
    <ToastCtx.Provider value={show}>
      {children}
      {t && <div className={`toast${t.error ? " error" : ""}`} role="status">{t.msg}</div>}
    </ToastCtx.Provider>
  );
}

export function Donut({ parts, size = 140, label }: { parts: { v: number; c: string; l: string }[]; size?: number; label?: ReactNode }) {
  const total = parts.reduce((a, p) => a + p.v, 0) || 1;
  const r = 54, c = 2 * Math.PI * r;
  let off = 0;
  return (
    <div style={{ position: "relative", width: size, height: size }}>
      <svg viewBox="0 0 140 140" style={{ transform: "rotate(-90deg)" }}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="16" />
        {parts.filter((p) => p.v > 0).map((p) => {
          const len = (p.v / total) * c;
          const el = <circle key={p.l} cx="70" cy="70" r={r} fill="none" stroke={p.c} strokeWidth="16" strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-off} />;
          off += len;
          return el;
        })}
      </svg>
      {label && <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", textAlign: "center" }}>{label}</div>}
    </div>
  );
}
