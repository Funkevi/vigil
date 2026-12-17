import type { ReactNode } from "react";
import type { Finding, ScanResult, Sev } from "../types";
import { I } from "./Icons";
import { SEV_COLOR } from "./ui";

type Node = { key: string; step: string; title: string; icon: ReactNode; chips: string[]; sev: Sev; more: number };

const RANK: Record<Sev, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const worst = (fs: Finding[]): Sev => fs.reduce<Sev>((a, f) => (RANK[f.severity] > RANK[a] ? f.severity : a), "info");
const uniq = (xs: (string | undefined | null)[]) => [...new Set(xs.filter((x): x is string => !!x && x.length < 80))];

function cleanHost(t?: string) {
  if (!t) return null;
  t = t.replace(/^(HTTPS?|DNS|TCP)\s+/i, "");
  if (/^DNS query$/i.test(t)) return "DNS lookups";
  if (/^(request|req|res|http|https|urllib\d?|urlopen|socket|sock|fetch|axios|conn|client|session|requests|net|dns|tls)\.\w+$/i.test(t)) return null; // a code call, not a host
  if (/^[\w.-]+\.[a-z]{2,}(:\d+)?$/i.test(t) || /^\d+\.\d+\.\d+\.\d+/.test(t)) return t.length > 42 ? `${t.slice(0, 18)}…${t.slice(-20)}` : t;
  return null;
}

/** Builds a left-to-right picture of the attack from the findings. */
export function buildFlow(r: ScanResult): Node[] {
  const real = r.findings.filter((f) => f.rule !== "INTEL-VULN" && RANK[f.severity] >= 2);
  const by = (st: string) => real.filter((f) => f.stage === st);
  const nodes: Node[] = [];
  const auto = r.findings.filter((f) => ["install", "startup", "import"].includes(f.context || ""));
  const ctx = auto.some((f) => f.context === "install") ? "install" : auto.some((f) => f.context === "startup") ? "startup" : auto.length ? "import" : "";
  const exec = r.findings.filter((f) => f.stage === "execution" || f.stage === "delivery");
  const hook = exec.find((f) => f.rule.startsWith("HOOK"));
  if (ctx || exec.length) {
    nodes.push({
      key: "run", step: "Gets in",
      title: ctx === "install" ? "Runs the moment you install it" : ctx === "startup" ? "Runs every time Python starts" : ctx === "import" ? "Runs as soon as you import it" : "Runs code when used",
      icon: <I.terminal />, sev: ((w: Sev) => (ctx && RANK[w] < 2 ? "medium" : w))(worst(exec.length ? exec : auto)),
      chips: uniq([hook ? `${hook.evidence.target}${hook.evidence.detail ? `: ${hook.evidence.detail}` : ""}` : null, ...exec.map((f) => (f.rule.startsWith("NAME") || f.rule.startsWith("INTEL") ? f.title : null))]).slice(0, 2),
      more: 0,
    });
  }
  const col = by("collection");
  if (col.length) {
    const chips = uniq(col.map((f) => (f.rule === "COLLECT-ENV-DUMP" ? "all environment variables" : String(f.evidence.target || "").replace(/^(\/home\/runner\/|~\/)/, "") || f.title)));
    nodes.push({ key: "col", step: "Gathers", title: col.some((f) => /cred|secret|token|npmrc|aws|ssh/i.test(f.title + JSON.stringify(f.evidence))) ? "Reads your secrets" : "Collects information about you", icon: <I.key />, sev: worst(col), chips: chips.slice(0, 4), more: Math.max(0, chips.length - 4) });
  }
  const ev = by("evasion");
  if (ev.length) nodes.push({ key: "ev", step: "Hides", title: "Hides what it does", icon: <I.eye />, sev: worst(ev), chips: uniq(ev.map((f) => f.title)).slice(0, 3), more: 0 });
  const ex = by("exfiltration");
  if (ex.length) {
    const hosts = uniq(ex.flatMap((f) => [cleanHost(f.evidence.host), cleanHost(f.evidence.target)]));
    nodes.push({ key: "ex", step: "Sends out", title: "Sends it to someone else", icon: <I.globe />, sev: worst(ex), chips: hosts.slice(0, 3), more: Math.max(0, hosts.length - 3) });
  }
  const per = [...by("persistence"), ...by("impact")];
  if (per.length) nodes.push({ key: "per", step: "Stays", title: "Leaves something behind", icon: <I.alert />, sev: worst(per), chips: uniq(per.map((f) => f.title)).slice(0, 3), more: 0 });
  return nodes;
}

export function AttackFlow({ r }: { r: ScanResult }) {
  const nodes = buildFlow(r);
  if (nodes.length < 2 || r.verdict === "clean" || r.verdict === "low") return null;
  const stolen = new Set(r.dynamic.honeytoken_hits.map((h) => h.token)).size;
  return (
    <div className="card flow-card">
      <div className="spread" style={{ marginBottom: 16 }}>
        <h2 style={{ margin: 0 }}><I.spark width={18} /> How the attack works</h2>
        {stolen > 0 ? (
          <span className="proof"><I.flask width={14} /> Confirmed in the sandbox: stole {stolen} planted secret{stolen > 1 ? "s" : ""}</span>
        ) : r.dynamic.status !== "completed" ? <span className="tiny muted">from reading the code</span> : null}
      </div>
      <div className="flow">
        <div className="flow-node origin">
          <div className="flow-ico"><I.box /></div>
          <div className="flow-step">Package</div>
          <div className="flow-title mono">{r.name}</div>
        </div>
        {nodes.map((n, i) => (
          <FlowPart key={n.key} n={n} i={i} />
        ))}
      </div>
    </div>
  );
}

function FlowPart({ n, i }: { n: Node; i: number }) {
  const c = SEV_COLOR[n.sev];
  return (
    <>
      <div className="flow-link" style={{ "--c": c, animationDelay: `${i * 0.15}s` } as React.CSSProperties}>
        <svg viewBox="0 0 48 12" preserveAspectRatio="none"><path d="M0 6 H42" /><path d="M38 1 L46 6 L38 11" className="head" /></svg>
      </div>
      <div className="flow-node fade-in" style={{ "--c": c, animationDelay: `${0.1 + i * 0.15}s` } as React.CSSProperties}>
        <div className="flow-ico">{n.icon}</div>
        <div className="flow-step">{i + 1} · {n.step}</div>
        <div className="flow-title">{n.title}</div>
        <div className="flow-chips">
          {n.chips.map((c) => <span key={c} className="mono">{c}</span>)}
          {n.more > 0 && <span className="muted">+{n.more} more</span>}
        </div>
      </div>
    </>
  );
}
