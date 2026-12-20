import { useEffect, useState } from "react";
import { api, getToken, setToken } from "./api";
import { I, Logo } from "./components/Icons";
import { ThemeMenu } from "./components/ThemeMenu";
import { ToastHost } from "./components/ui";
import { usePrefs } from "./prefs";
import { About } from "./pages/About";
import { DiffPage } from "./pages/DiffPage";
import { Evaluation } from "./pages/Evaluation";
import { History } from "./pages/History";
import { Home } from "./pages/Home";
import { JobPage } from "./pages/JobPage";
import { ProjectPage } from "./pages/ProjectPage";
import { ResultPage } from "./pages/ResultPage";
import { Link, match, Router, useRouter } from "./router";
import type { SystemInfo } from "./types";

const NAV: [string, string][] = [["/", "Scan"], ["/project", "Project"], ["/diff", "Compare"], ["/history", "History"], ["/evaluation", "Accuracy"], ["/about", "How it works"]];

function Shell() {
  const { path } = useRouter();
  const [prefs, setPrefs] = usePrefs();
  const [sys, setSys] = useState<SystemInfo | null>(null);
  const [menu, setMenu] = useState(false);
  const [needToken, setNeedToken] = useState(false);
  useEffect(() => {
    let timer = 0, tries = 0;
    const load = () => api.system().then((s) => {
      setSys(s);
      if (s.auth_required && !getToken()) setNeedToken(true);
      // a sandbox that is still starting (e.g. Docker booting in WSL) is re-checked for a few minutes
      if (!(s.sandbox.available && s.sandbox.image_ready) && ++tries < 16) timer = window.setTimeout(load, 15000);
    }).catch(() => {});
    load();
    const on = () => setNeedToken(true);
    window.addEventListener("vigil:auth", on);
    return () => { window.removeEventListener("vigil:auth", on); window.clearTimeout(timer); };
  }, []);

  let page = <NotFound />;
  let m: Record<string, string> | null;
  if (path === "/") page = <Home sys={sys} />;
  else if (path === "/project") page = <ProjectPage />;
  else if (path === "/diff") page = <DiffPage />;
  else if (path === "/history") page = <History />;
  else if (path === "/evaluation") page = <Evaluation />;
  else if (path === "/about") page = <About sys={sys} />;
  else if ((m = match("/job/:id", path))) page = <JobPage id={m.id} sys={sys} />;
  else if ((m = match("/r/:id", path))) page = <ResultPage id={m.id} sys={sys} />;

  return (
    <div className="app">
      <a href="#main" className="sr-only" style={{ position: "absolute", left: -9999 }}>Skip to content</a>
      <nav className="nav">
        <div className="container nav-inner">
          <Link to="/" className="brand"><Logo /> Vigil <small>v{sys?.version || "0.1"}</small></Link>
          <div className={`nav-links${menu ? " open" : ""}`}>
            {NAV.map(([to, l]) => (
              <Link key={to} to={to} onClick={() => setMenu(false)} className={(to === "/" ? path === "/" : path.startsWith(to)) ? "active" : ""}>{l}</Link>
            ))}
          </div>
          <div className="nav-right">
            {sys && (
              <span className="badge nav-badge" title={sys.sandbox.message}>
                <span className="dot" style={{ color: sys.sandbox.available && sys.sandbox.image_ready ? "var(--clean)" : "var(--muted)" }} />
                {sys.sandbox.available && sys.sandbox.image_ready ? "Sandbox ready" : "Sandbox off"}
              </span>
            )}
            <a className="icon-btn" href="https://github.com/Funkevi/vigil" target="_blank" rel="noreferrer" aria-label="GitHub"><I.github /></a>
            <ThemeMenu prefs={prefs} set={setPrefs} />
            <button className="icon-btn menu-btn" onClick={() => setMenu(!menu)} aria-label="Menu"><I.menu /></button>
          </div>
        </div>
      </nav>
      <main id="main">{page}</main>
      <footer>
        <div className="container">
          <span>Vigil · open-source supply-chain attack detection for npm and PyPI · MIT</span>
          <span>Threat intel from <a className="link" href="https://osv.dev" target="_blank" rel="noreferrer">OSV.dev</a> · provenance via <a className="link" href="https://www.sigstore.dev" target="_blank" rel="noreferrer">Sigstore</a></span>
        </div>
      </footer>
      {needToken && <TokenModal onDone={() => { setNeedToken(false); location.reload(); }} />}
    </div>
  );
}

function TokenModal({ onDone }: { onDone: () => void }) {
  const [t, setT] = useState("");
  return (
    <div className="modal-bg">
      <form className="card modal stack" onSubmit={(e) => { e.preventDefault(); setToken(t.trim()); onDone(); }}>
        <div className="row"><I.lock width={22} /> <h2 style={{ margin: 0 }}>This Vigil server is protected</h2></div>
        <p className="muted" style={{ margin: 0 }}>Enter the API token configured on the server (<code>VIGIL_API_TOKEN</code>). It is stored only in this browser.</p>
        <input type="password" autoFocus placeholder="API token" value={t} onChange={(e) => setT(e.target.value)} />
        <button className="btn primary" disabled={!t.trim()}>Unlock</button>
      </form>
    </div>
  );
}

function NotFound() {
  return (
    <div className="container empty" style={{ paddingTop: 80 }}>
      <h2>Nothing here</h2>
      <p>That page does not exist. <Link to="/" className="link">Go home</Link></p>
    </div>
  );
}

export default function App() {
  return (
    <Router>
      <ToastHost>
        <Shell />
      </ToastHost>
    </Router>
  );
}
