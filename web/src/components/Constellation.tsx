import { useEffect, useRef, useState } from "react";

/** A drifting dependency graph. A scanner ring sweeps across it; when it passes a
 *  malicious node, the node flares red and its edges light up. */
export function Constellation({ density = 1 }: { density?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const [prefs, setPrefs] = useState(0);
  useEffect(() => {
    const on = () => setPrefs((x) => x + 1);
    window.addEventListener("vigil:prefs", on);
    return () => window.removeEventListener("vigil:prefs", on);
  }, []);
  useEffect(() => {
    const canvas = ref.current!;
    const ctx = canvas.getContext("2d")!;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches || document.documentElement.dataset.motion === "off";
    let w = 0, h = 0, dpr = 1, raf = 0, t0 = performance.now();
    type N = { x: number; y: number; vx: number; vy: number; r: number; bad: boolean; hit: number };
    let nodes: N[] = [];
    const resize = () => {
      dpr = Math.min(devicePixelRatio || 1, 2);
      w = canvas.clientWidth;
      h = canvas.clientHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.round(Math.min(110, (w * h) / 11000) * density);
      nodes = Array.from({ length: count }, (_, i) => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.18,
        vy: (Math.random() - 0.5) * 0.18,
        r: 1.2 + Math.random() * 1.8,
        bad: i % 17 === 5,
        hit: 0,
      }));
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    // colours come from the active theme's CSS variables; re-read twice a second so theme switches apply live
    let col = { node: "220,215,255", edge: "167,139,250", sweep: "34,211,238" }, lastRead = -1;
    const readColors = (now: number) => {
      if (now - lastRead < 500) return;
      lastRead = now;
      const cs = getComputedStyle(document.documentElement);
      const v = (n: string, d: string) => cs.getPropertyValue(n).trim() || d;
      col = { node: v("--node-rgb", col.node), edge: v("--edge-rgb", col.edge), sweep: v("--sweep-rgb", col.sweep) };
    };
    const frame = (now: number) => {
      const t = (now - t0) / 1000;
      ctx.clearRect(0, 0, w, h);
      readColors(now);
      const sweepX = ((t * 0.11) % 1.3) * w * 1.15 - w * 0.1;
      // edges
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x, dy = a.y - b.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < 125 * 125) {
            const k = 1 - Math.sqrt(d2) / 125;
            const hot = Math.max(a.hit, b.hit);
            ctx.strokeStyle = hot > 0.05 && (a.bad || b.bad)
              ? `rgba(255,77,109,${0.15 + 0.55 * hot * k})`
              : `rgba(${col.edge},${0.16 * k})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }
      // sweep band
      const g = ctx.createLinearGradient(sweepX - 120, 0, sweepX + 4, 0);
      g.addColorStop(0, `rgba(${col.sweep},0)`);
      g.addColorStop(1, `rgba(${col.sweep},0.10)`);
      ctx.fillStyle = g;
      ctx.fillRect(sweepX - 120, 0, 124, h);
      // nodes
      for (const n of nodes) {
        if (!reduce) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < -20) n.x = w + 20;
          if (n.x > w + 20) n.x = -20;
          if (n.y < -20) n.y = h + 20;
          if (n.y > h + 20) n.y = -20;
        }
        if (n.bad && Math.abs(n.x - sweepX) < 6) n.hit = 1;
        n.hit *= 0.985;
        if (n.bad && n.hit > 0.05) {
          const rr = n.r + 10 * n.hit;
          ctx.fillStyle = `rgba(255,77,109,${0.25 * n.hit})`;
          ctx.beginPath();
          ctx.arc(n.x, n.y, rr + 6, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = `rgba(255,77,109,${0.6 + 0.4 * n.hit})`;
        } else {
          ctx.fillStyle = `rgba(${col.node},0.6)`;
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }
      if (!reduce) raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [density, prefs]);
  return <canvas ref={ref} aria-hidden="true" />;
}
