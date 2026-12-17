import { useEffect, useState } from "react";
import { api } from "../api";
import { I } from "../components/Icons";
import { ago, EcoBadge, Empty, Seg, useToast, VerdictBadge } from "../components/ui";
import { useRouter } from "../router";
import type { HistoryItem } from "../types";

export function History() {
  const { go } = useRouter();
  const toast = useToast();
  const [items, setItems] = useState<HistoryItem[] | null>(null);
  const [q, setQ] = useState("");
  const [kind, setKind] = useState<"" | "package" | "project" | "diff">("");
  const [verdict, setVerdict] = useState("");
  useEffect(() => {
    const t = setTimeout(() => api.history(q, kind || undefined).then(setItems).catch(() => setItems([])), 150);
    return () => clearTimeout(t);
  }, [q, kind]);
  const shown = (items || []).filter((h) => !verdict || h.verdict === verdict);
  const del = async (id: string) => {
    if (!confirm("Delete this result from history?")) return;
    await api.remove(id).catch(() => toast("Delete failed", true));
    setItems((x) => x?.filter((h) => h.id !== id) || null);
  };
  return (
    <div className="container fade-in">
      <div className="spread" style={{ marginBottom: 18 }}>
        <h1 style={{ fontSize: 32, letterSpacing: "-0.03em", margin: 0 }}>History</h1>
        <input type="search" placeholder="Search by name…" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 280 }} />
      </div>
      <div className="row" style={{ marginBottom: 16 }}>
        <Seg value={kind} onChange={setKind} options={[["", "Everything"], ["package", "Packages"], ["project", "Projects"], ["diff", "Comparisons"]]} />
        <Seg value={verdict} onChange={setVerdict} options={[["", "Any verdict"], ["malicious", "Malicious"], ["suspicious", "Suspicious"], ["low", "Low"], ["clean", "Clean"]]} />
      </div>
      {items === null ? <div className="skeleton" style={{ height: 300 }} /> : shown.length === 0 ? (
        <Empty icon={<I.clock />}>Nothing here yet.</Empty>
      ) : (
        <div className="card" style={{ padding: 6 }}>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>What</th><th>Verdict</th><th>Summary</th><th>When</th><th></th></tr></thead>
              <tbody>
                {shown.map((h) => (
                  <tr key={h.id} className="click" onClick={() => go(`/r/${h.id}`)}>
                    <td>
                      <div className="mono small" style={{ fontWeight: 600 }}>{h.name}{h.version && h.kind === "package" ? <span className="muted">@{h.version}</span> : h.version ? <span className="muted"> {h.version}</span> : ""}</div>
                      <div className="row tiny muted" style={{ gap: 6 }}>{h.ecosystem && h.kind !== "project" && <EcoBadge e={h.ecosystem} />}{h.kind}</div>
                    </td>
                    <td><VerdictBadge v={h.verdict} score={h.score} /></td>
                    <td className="small" style={{ color: "var(--text-2)", maxWidth: 480 }}>{h.headline}</td>
                    <td className="small muted" style={{ whiteSpace: "nowrap" }}>{ago(h.created_at)}</td>
                    <td><button className="icon-btn" aria-label="Delete" onClick={(e) => { e.stopPropagation(); del(h.id); }}><I.trash /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
