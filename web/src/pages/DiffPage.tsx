import { useState } from "react";
import { api, ApiError } from "../api";
import { I } from "../components/Icons";
import { Seg, useToast } from "../components/ui";
import { useRouter } from "../router";
import type { Eco } from "../types";

const EXAMPLES: { eco: Eco; name: string; from: string; to: string; note: string }[] = [
  { eco: "npm", name: "event-stream", from: "3.3.4", to: "3.3.5", note: "2018 hijack: new publisher" },
  { eco: "npm", name: "chalk", from: "5.3.0", to: "5.4.0", note: "normal release" },
  { eco: "pypi", name: "requests", from: "2.32.2", to: "2.32.3", note: "normal release" },
];

export function DiffPage() {
  const { go, query } = useRouter();
  const toast = useToast();
  const [eco, setEco] = useState<Eco>((query.get("eco") as Eco) || "npm");
  const [name, setName] = useState(query.get("name") || "");
  const [from, setFrom] = useState(query.get("from") || "");
  const [to, setTo] = useState(query.get("to") || "");
  const [busy, setBusy] = useState(false);

  const run = async (b = { ecosystem: eco, name, from_version: from || undefined, to_version: to || undefined }) => {
    if (!b.name.trim()) return;
    setBusy(true);
    try {
      const r = await api.diff({ ...b, name: b.name.trim() });
      go(`/job/${r.job_id}`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Could not start", true);
      setBusy(false);
    }
  };

  return (
    <div className="container fade-in" style={{ maxWidth: 860 }}>
      <h1 style={{ fontSize: 34, letterSpacing: "-0.03em", margin: "10px 0 6px" }}>Compare two releases</h1>
      <p className="muted" style={{ marginTop: 0, fontSize: 16 }}>
        Hijacked packages look exactly like the real thing, except for what changed. Vigil diffs two versions file by file and highlights new install hooks,
        new network or credential access, obfuscated additions, new dependencies, a change of publisher, and lost build signatures.
      </p>
      <form className="card stack" onSubmit={(e) => { e.preventDefault(); run(); }}>
        <div className="row"><Seg value={eco} onChange={setEco} options={[["npm", "npm"], ["pypi", "PyPI"]]} /></div>
        <label className="field">Package<input type="text" className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder={eco === "npm" ? "event-stream" : "requests"} /></label>
        <div className="grid g2">
          <label className="field">From version<input type="text" className="mono" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="previous release" /></label>
          <label className="field">To version<input type="text" className="mono" value={to} onChange={(e) => setTo(e.target.value)} placeholder="latest" /></label>
        </div>
        <p className="tiny muted" style={{ margin: 0 }}>Leave the versions empty to compare the latest release with the one before it.</p>
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button className="btn primary" disabled={busy || !name.trim()}>{busy ? "Starting…" : <>Compare <I.diff /></>}</button>
        </div>
      </form>
      <div className="chips" style={{ justifyContent: "flex-start" }}>
        {EXAMPLES.map((x) => (
          <button key={x.name} className="chip" onClick={() => { setEco(x.eco); setName(x.name); setFrom(x.from); setTo(x.to); run({ ecosystem: x.eco, name: x.name, from_version: x.from, to_version: x.to }); }}>
            <b>{x.note}</b>{x.name} {x.from} → {x.to}
          </button>
        ))}
      </div>
    </div>
  );
}
