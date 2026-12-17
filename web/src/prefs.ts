import { useEffect, useState } from "react";

export type ThemeId = "system" | "midnight" | "light" | "ocean" | "forest" | "sunset" | "paper" | "contrast";

/** swatch = [background, surface, accent, accent-2] used for the picker previews */
export const THEMES: { id: ThemeId; name: string; note: string; swatch: [string, string, string, string] }[] = [
  { id: "system", name: "System", note: "Follows your OS light or dark setting", swatch: ["#07070d", "#f6f5fb", "#8b5cf6", "#22d3ee"] },
  { id: "midnight", name: "Midnight", note: "Deep violet, the default", swatch: ["#07070d", "#11101d", "#8b5cf6", "#22d3ee"] },
  { id: "ocean", name: "Ocean", note: "Calm blues and teals", swatch: ["#03101a", "#0a1c2a", "#38bdf8", "#2dd4bf"] },
  { id: "forest", name: "Forest", note: "Dark greens, easy on the eyes", swatch: ["#050f0a", "#0c1d14", "#34d399", "#a3e635"] },
  { id: "sunset", name: "Sunset", note: "Warm rose and amber", swatch: ["#110708", "#1f0f11", "#fb7185", "#fbbf24"] },
  { id: "light", name: "Light", note: "Bright and clean", swatch: ["#f6f5fb", "#ffffff", "#7c3aed", "#0891b2"] },
  { id: "paper", name: "Paper", note: "Warm light, like a printed report", swatch: ["#f7f3ea", "#fffdf8", "#c2410c", "#0f766e"] },
  { id: "contrast", name: "High contrast", note: "Maximum readability", swatch: ["#000000", "#1a1a1a", "#ffd60a", "#00e5ff"] },
];

export type Prefs = { theme: ThemeId; motion: boolean };

const KEY = "vigil.prefs";

export function loadPrefs(): Prefs {
  try {
    const p = JSON.parse(localStorage.getItem(KEY) || "{}");
    const legacy = localStorage.getItem("vigil.theme"); // pre-themes builds stored "dark" | "light"
    const theme: ThemeId = THEMES.some((t) => t.id === p.theme) ? p.theme : legacy === "light" ? "light" : legacy === "dark" ? "midnight" : "system";
    return { theme, motion: p.motion !== false };
  } catch {
    return { theme: "system", motion: true };
  }
}

const sysDark = () => !matchMedia("(prefers-color-scheme: light)").matches;
export const resolveTheme = (t: ThemeId) => (t === "system" ? (sysDark() ? "midnight" : "light") : t);

export function applyPrefs(p: Prefs) {
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(p.theme);
  root.dataset.motion = p.motion ? "on" : "off";
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", getComputedStyle(root).getPropertyValue("--bg").trim() || "#07070d");
  window.dispatchEvent(new CustomEvent("vigil:prefs"));
}

export function usePrefs(): [Prefs, (p: Partial<Prefs>) => void] {
  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  useEffect(() => {
    applyPrefs(prefs);
    localStorage.setItem(KEY, JSON.stringify(prefs));
    if (prefs.theme !== "system") return;
    const mq = matchMedia("(prefers-color-scheme: light)");
    const on = () => applyPrefs(prefs);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [prefs]);
  return [prefs, (p) => setPrefs((old) => ({ ...old, ...p }))];
}
