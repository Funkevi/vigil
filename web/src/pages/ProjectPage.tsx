import { useRef, useState, type DragEvent } from "react";
import { api, ApiError } from "../api";
import { I } from "../components/Icons";
import { fmtBytes, useToast } from "../components/ui";
import { useRouter } from "../router";

const KNOWN = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "package.json", "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "pyproject.toml"];
const looksLikeLock = (n: string) => KNOWN.includes(n) || /requirements.*\.(txt|in)$/.test(n);

const SAMPLE_PKG = `{
  "name": "demo-app",
  "dependencies": {
    "express": "4.18.2",
    "lodahs": "^1.0.0",
    "flatmap-stream": "0.1.1",
    "chalk": "^5.3.0"
  }
}`;
const SAMPLE_REQ = `requests==2.32.3
colourama==0.1.6
djang0
numpy>=1.26
`;

export function ProjectPage() {
  const { go } = useRouter();
  const toast = useToast();
  const [files, setFiles] = useState<{ name: string; text: string }[]>([]);
  const [over, setOver] = useState(false);
  const [deep, setDeep] = useState(10);
  const [cool, setCool] = useState(7);
  const [paste, setPaste] = useState("");
  const [pasteName, setPasteName] = useState("requirements.txt");
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const add = async (list: FileList | File[]) => {
    const next = [...files];
    for (const f of Array.from(list)) {
      if (f.size > 20 * 1024 * 1024) { toast(`${f.name} is larger than 20 MB`, true); continue; }
      if (!looksLikeLock(f.name)) toast(`${f.name} is not a recognised lockfile name; Vigil will try to detect its format`);
      const text = await f.text();
      const i = next.findIndex((x) => x.name === f.name);
      if (i >= 0) next[i] = { name: f.name, text }; else next.push({ name: f.name, text });
    }
    setFiles(next.slice(0, 20));
  };
  const drop = (e: DragEvent) => { e.preventDefault(); setOver(false); add(e.dataTransfer.files); };

  const run = async () => {
    const all = [...files];
    if (paste.trim()) all.push({ name: pasteName, text: paste });
    if (!all.length) return;
    setBusy(true);
    try {
      const r = await api.project(all, deep, cool);
      go(`/job/${r.job_id}`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Could not start", true);
      setBusy(false);
    }
  };

  return (
    <div className="container fade-in" style={{ maxWidth: 900 }}>
      <h1 style={{ fontSize: 34, letterSpacing: "-0.03em", margin: "10px 0 6px" }}>Scan a whole project</h1>
      <p className="muted" style={{ marginTop: 0, fontSize: 16 }}>
        Drop your lockfiles. Vigil resolves every dependency, checks each one against malware intel, typosquat and dependency-confusion patterns,
        flags fresh releases and install scripts, then deep-scans the riskiest ones. Files are only sent to your own Vigil server.
      </p>

      <div className={`dropzone${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop}
        onClick={() => input.current?.click()} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && input.current?.click()}>
        <I.upload />
        <h3 style={{ margin: "10px 0 4px" }}>Drop lockfiles here or click to browse</h3>
        <p className="small muted" style={{ margin: 0 }}>package-lock.json · yarn.lock · pnpm-lock.yaml · package.json · requirements.txt · poetry.lock · Pipfile.lock · uv.lock · pyproject.toml</p>
        <input ref={input} type="file" multiple hidden onChange={(e) => e.target.files && add(e.target.files)} />
      </div>

      {files.length > 0 && (
        <div className="row" style={{ marginTop: 14 }}>
          {files.map((f) => (
            <span key={f.name} className="file-pill">
              <I.file width={14} /> {f.name} <span className="muted tiny">{fmtBytes(f.text.length)}</span>
              <button onClick={() => setFiles(files.filter((x) => x !== f))} aria-label={`Remove ${f.name}`}><I.x width={14} /></button>
            </span>
          ))}
        </div>
      )}

      <details className="card flat" style={{ marginTop: 18 }} open={!files.length && !!paste}>
        <summary style={{ cursor: "pointer", fontWeight: 600 }}>…or paste a file</summary>
        <div className="stack" style={{ marginTop: 12, gap: 10 }}>
          <div className="row">
            <select value={pasteName} onChange={(e) => setPasteName(e.target.value)} style={{ width: "auto" }}>
              {KNOWN.map((k) => <option key={k}>{k}</option>)}
            </select>
            <button className="btn sm ghost" onClick={() => { setPasteName("package.json"); setPaste(SAMPLE_PKG); }}>Try an npm sample</button>
            <button className="btn sm ghost" onClick={() => { setPasteName("requirements.txt"); setPaste(SAMPLE_REQ); }}>Try a PyPI sample</button>
          </div>
          <textarea rows={8} value={paste} onChange={(e) => setPaste(e.target.value)} spellCheck={false} className="mono" placeholder="Paste the contents here" style={{ fontSize: 13 }} />
        </div>
      </details>

      <div className="card flat grid g2" style={{ marginTop: 18 }}>
        <label className="field">
          Deep-scan the riskiest {deep} packages
          <input type="range" min={0} max={40} value={deep} onChange={(e) => setDeep(+e.target.value)} />
          <span className="tiny muted" style={{ fontWeight: 400 }}>Full static analysis and provenance for the most suspicious dependencies. More is slower.</span>
        </label>
        <label className="field">
          Flag releases younger than {cool} day{cool === 1 ? "" : "s"}
          <input type="range" min={0} max={30} value={cool} onChange={(e) => setCool(+e.target.value)} />
          <span className="tiny muted" style={{ fontWeight: 400 }}>Most hijacked releases are caught and pulled within days. A cooldown avoids installing them.</span>
        </label>
      </div>

      <div className="row" style={{ marginTop: 20, justifyContent: "flex-end" }}>
        <button className="btn primary" disabled={busy || (!files.length && !paste.trim())} onClick={run}>
          {busy ? "Starting…" : <>Scan project <I.arrow /></>}
        </button>
      </div>
    </div>
  );
}
