import { useEffect, useRef, useState } from "react";

type Line = { t: string; c?: string; type?: boolean; wait?: number };

const SCENES: { title: string; lines: Line[] }[] = [
  {
    title: "catching a typosquat",
    lines: [
      { t: "vigil scan npm:lodahs", type: true, c: "p" },
      { t: "✓ resolved lodahs@0.0.1-security", c: "dm" },
      { t: "✓ static analysis   2 files", c: "dm" },
      { t: "! name is 1 keystroke from 'lodash' (#3 most popular)", c: "wn" },
      { t: "! OSV: MAL-2025-25502 — malicious code in lodahs", c: "wn" },
      { t: "" },
      { t: "  MALICIOUS  100/100", c: "bad", wait: 500 },
      { t: "  Do not install. Did you mean: npm install lodash", c: "ok" },
    ],
  },
  {
    title: "detonating in the sandbox",
    lines: [
      { t: "vigil scan ./suspicious-pkg.tgz --dynamic", type: true, c: "p" },
      { t: "✓ postinstall: node setup.js (runs on install)", c: "dm" },
      { t: "→ gVisor sandbox · fake AWS, npm, GitHub keys planted", c: "dm" },
      { t: "→ read ~/.npmrc", c: "wn" },
      { t: "→ DNS 6368...3033.dns.attacker.example", c: "wn" },
      { t: "→ POST https://collector.attacker.example/c", c: "wn" },
      { t: "✗ 7 planted secrets left the box", c: "bad", wait: 400 },
      { t: "" },
      { t: "  MALICIOUS  100/100  proof of credential theft", c: "bad" },
    ],
  },
  {
    title: "guarding a whole project in CI",
    lines: [
      { t: "vigil project . --fail-on suspicious --sarif vigil.sarif", type: true, c: "p" },
      { t: "✓ package-lock.json  842 packages", c: "dm" },
      { t: "✓ requirements.txt   37 packages", c: "dm" },
      { t: "! acme-billing-utils is not on npm — anyone can claim it", c: "wn" },
      { t: "! colourama looks like colorama", c: "wn" },
      { t: "✓ deep-scanned the 10 riskiest", c: "dm" },
      { t: "" },
      { t: "  SUSPICIOUS  2 of 879 need attention · build failed", c: "wn" },
      { t: "  SARIF uploaded to GitHub code scanning", c: "ok" },
    ],
  },
];

export function TerminalDemo() {
  const [scene, setScene] = useState(0);
  const [shown, setShown] = useState<Line[]>([]);
  const [typing, setTyping] = useState("");
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches || document.documentElement.dataset.motion === "off";
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, reduce ? 0 : ms));
    (async () => {
      const lines = SCENES[scene].lines;
      setShown([]);
      setTyping("");
      for (const l of lines) {
        if (!alive.current) return;
        if (l.type && !reduce) {
          for (let i = 1; i <= l.t.length; i++) {
            if (!alive.current) return;
            setTyping(l.t.slice(0, i));
            await sleep(28 + Math.random() * 40);
          }
          await sleep(350);
          setTyping("");
        }
        setShown((s) => [...s, l]);
        await sleep(l.wait ?? (l.type ? 500 : 380));
      }
      if (reduce) return;
      await new Promise((r) => setTimeout(r, 3800));
      if (alive.current) setScene((x) => (x + 1) % SCENES.length);
    })();
    return () => { alive.current = false; };
  }, [scene]);
  return (
    <div className="term" aria-label="Animated example of Vigil in a terminal">
      <div className="term-bar">
        <i style={{ background: "#ff5f57" }} /><i style={{ background: "#febc2e" }} /><i style={{ background: "#28c840" }} />
        <span>vigil — {SCENES[scene].title}</span>
        <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
          {SCENES.map((_, i) => (
            <button key={i} onClick={() => setScene(i)} aria-label={`Show example ${i + 1}`}
              style={{ width: 8, height: 8, padding: 0, borderRadius: 99, border: 0, cursor: "pointer", background: i === scene ? "var(--accent-2)" : "var(--border-2)" }} />
          ))}
        </span>
      </div>
      <div className="term-body">
        {shown.map((l, i) => (
          <div key={i} className={l.c}>{l.type ? <><span className="dm">$ </span>{l.t}</> : l.t || " "}</div>
        ))}
        {typing && <div className="p"><span className="dm">$ </span>{typing}<span className="caret" /></div>}
        {!typing && shown.length < SCENES[scene].lines.length && <span className="caret" />}
      </div>
    </div>
  );
}
