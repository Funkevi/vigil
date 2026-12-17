import { useEffect, useRef, useState } from "react";
import { THEMES, type Prefs } from "../prefs";
import { I } from "./Icons";

export function ThemeMenu({ prefs, set }: { prefs: Prefs; set: (p: Partial<Prefs>) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const click = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    const key = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", click);
    document.addEventListener("keydown", key);
    return () => { document.removeEventListener("mousedown", click); document.removeEventListener("keydown", key); };
  }, [open]);
  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button className="icon-btn" onClick={() => setOpen(!open)} aria-haspopup="true" aria-expanded={open} aria-label="Appearance" title="Appearance">
        <I.palette />
      </button>
      {open && (
        <div className="theme-menu" role="dialog" aria-label="Appearance">
          <div className="theme-menu-head">
            <b>Appearance</b>
            <span className="tiny muted">Saved in this browser</span>
          </div>
          <div className="theme-grid" role="radiogroup" aria-label="Theme">
            {THEMES.map((t) => (
              <button key={t.id} role="radio" aria-checked={prefs.theme === t.id} className={`theme-opt${prefs.theme === t.id ? " on" : ""}`} onClick={() => set({ theme: t.id })} title={t.note}>
                <span className="theme-prev" style={{ background: t.id === "system" ? `linear-gradient(135deg, ${t.swatch[0]} 50%, ${t.swatch[1]} 50%)` : t.swatch[0] }}>
                  {t.id !== "system" && <span className="tp-card" style={{ background: t.swatch[1] }} />}
                  <span className="tp-dot" style={{ background: `linear-gradient(120deg, ${t.swatch[2]}, ${t.swatch[3]})` }} />
                  {prefs.theme === t.id && <span className="tp-check"><I.check width={12} /></span>}
                </span>
                <span className="theme-name">{t.name}</span>
              </button>
            ))}
          </div>
          <label className="toggle small" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={prefs.motion} onChange={(e) => set({ motion: e.target.checked })} />
            <span className="track" /> Animations
          </label>
        </div>
      )}
    </div>
  );
}
