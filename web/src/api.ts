import type { AnyResult, HistoryItem, JobEvent, SystemInfo } from "./types";

const TOKEN_KEY = "vigil.token";
export const getToken = () => localStorage.getItem(TOKEN_KEY) || "";
export const setToken = (t: string) => (t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY));

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const tok = getToken();
  if (tok) headers.set("Authorization", `Bearer ${tok}`);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  const r = await fetch(path, { ...init, headers });
  if (!r.ok) {
    let msg = r.statusText;
    try {
      const j = await r.json();
      msg = typeof j.detail === "string" ? j.detail : Array.isArray(j.detail) ? j.detail.map((d: any) => d.msg).join("; ") : msg;
    } catch {}
    if (r.status === 401) window.dispatchEvent(new CustomEvent("vigil:auth"));
    throw new ApiError(r.status, msg);
  }
  return r.json();
}

export const api = {
  system: () => call<SystemInfo>("/api/system"),
  scan: (body: { ecosystem: string; name: string; version?: string; dynamic?: boolean; deps?: boolean; fresh?: boolean }) =>
    call<{ job_id: string | null; result_id?: string; cached?: boolean }>("/api/scan", { method: "POST", body: JSON.stringify(body) }),
  upload: (file: File, ecosystem: string, dynamic: boolean) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("ecosystem", ecosystem);
    fd.append("dynamic", String(dynamic));
    return call<{ job_id: string }>("/api/upload", { method: "POST", body: fd });
  },
  project: (files: { name: string; text: string }[], deep: number, cooldown_days: number, name?: string) =>
    call<{ job_id: string }>("/api/project", { method: "POST", body: JSON.stringify({ files, deep, cooldown_days, name }) }),
  diff: (body: { ecosystem: string; name: string; from_version?: string; to_version?: string }) =>
    call<{ job_id: string }>("/api/diff", { method: "POST", body: JSON.stringify(body) }),
  job: (id: string) => call<{ id: string; kind: string; label: string; status: string; error?: string; events: JobEvent[] }>(`/api/jobs/${id}`),
  result: (id: string) => call<AnyResult>(`/api/results/${id}`),
  history: (q?: string, kind?: string) =>
    call<HistoryItem[]>(`/api/history?limit=200${q ? `&q=${encodeURIComponent(q)}` : ""}${kind ? `&kind=${kind}` : ""}`),
  remove: (id: string) => call<{ deleted: boolean }>(`/api/results/${id}`, { method: "DELETE" }),
  suggest: (ecosystem: string, q: string) => call<{ name: string; rank?: number }[]>(`/api/suggest?ecosystem=${ecosystem}&q=${encodeURIComponent(q)}`),
  evaluation: () => call<any>("/api/eval"),
  exportUrl: (id: string, format: string) => `/api/results/${id}/export?format=${format}${getToken() ? `&token=${encodeURIComponent(getToken())}` : ""}`,
};

export function followJob(id: string, onEvent: (e: JobEvent) => void): () => void {
  const tok = getToken();
  const es = new EventSource(`/api/jobs/${id}/events${tok ? `?token=${encodeURIComponent(tok)}` : ""}`);
  let closed = false;
  es.onmessage = (m) => {
    try {
      const ev = JSON.parse(m.data) as JobEvent;
      onEvent(ev);
      if (ev.type === "done" || ev.type === "error") {
        closed = true;
        es.close();
      }
    } catch {}
  };
  es.onerror = () => {
    if (closed) return;
    // fall back to polling if the stream drops (proxies that buffer SSE)
    es.close();
    let seen = 0;
    const timer = window.setInterval(async () => {
      try {
        const j = await api.job(id);
        j.events.slice(seen).forEach(onEvent);
        seen = j.events.length;
        if (j.status === "done" || j.status === "error") window.clearInterval(timer);
      } catch {
        window.clearInterval(timer);
      }
    }, 1500);
    cleanup = () => window.clearInterval(timer);
  };
  let cleanup = () => es.close();
  return () => cleanup();
}

export async function download(id: string, format: string) {
  const r = await fetch(api.exportUrl(id, format));
  if (!r.ok) throw new ApiError(r.status, "Export failed");
  const blob = await r.blob();
  const cd = r.headers.get("content-disposition") || "";
  const name = /filename="([^"]+)"/.exec(cd)?.[1] || `vigil-${id}.${format}`;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
