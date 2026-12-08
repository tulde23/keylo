import { useEffect, useRef } from "react";

// A few small pulsing orbs that wander the lattice behind the lock screens and the splash, one
// line segment at a time, picking a new direction at each crossing. It only travels where the
// lattice shows: a crossing hidden under a card, a field or a dialog is never chosen.

const STEP = 22; // the lattice's line spacing, in px
const SPEED = 34; // px per second
// The lock card and the splash's logo and words have no background of their own: keep off them too.
const KEEP_CLEAR = ".lock-card, .vi-stage";
const SURFACES = ".lock-screen, .vault-intro:not(.leaving)"; // only the lock screens and the splash

type Node = { i: number; j: number };

/** The lattice for the current window: the two line families, as CSS draws them with
 * background-attachment: fixed (a repeating gradient at ±60° starts at the gradient line's start). */
function geometry(w: number, h: number) {
  const fam = [60, -60].map((deg) => {
    const a = (deg * Math.PI) / 180;
    const d = { x: Math.sin(a), y: -Math.cos(a) };
    const len = Math.abs(w * d.x) + Math.abs(h * d.y);
    const start = { x: w / 2 - (d.x * len) / 2, y: h / 2 - (d.y * len) / 2 };
    return { d, c: start.x * d.x + start.y * d.y + 0.5 }; // a line sits at dot(p, d) = c + STEP·k
  });
  const [A, B] = fam;
  const det = A.d.x * B.d.y - A.d.y * B.d.x;
  const point = ({ i, j }: Node) => {
    const ra = A.c + STEP * i, rb = B.c + STEP * j;
    return { x: (ra * B.d.y - rb * A.d.y) / det, y: (A.d.x * rb - B.d.x * ra) / det };
  };
  const nodeNear = (x: number, y: number): Node => ({
    i: Math.round((x * A.d.x + y * A.d.y - A.c) / STEP),
    j: Math.round((x * B.d.x + y * B.d.y - B.c) / STEP),
  });
  return { point, nodeNear };
}

/** Whether the lattice shows at a point: the topmost element there is one of the lattice surfaces,
 * or sits on one with nothing solid in between. */
function open(x: number, y: number): boolean {
  if (x < 4 || y < 4 || x > innerWidth - 4 || y > innerHeight - 4) return false;
  let el = document.elementFromPoint(x, y) as HTMLElement | null;
  while (el) {
    if (el.matches(KEEP_CLEAR)) return false;
    if (el.matches(SURFACES)) return true;
    const bg = getComputedStyle(el).backgroundColor;
    if (bg && bg !== "transparent" && !/rgba\(.*,\s*0\)$/.test(bg)) return false;
    el = el.parentElement;
  }
  return false;
}

const ORBS = 8;

/** A few orbs, each wandering on its own, with their pulses out of step. */
export default function LatticeOrbs() {
  return <>{Array.from({ length: ORBS }, (_, k) => <LatticeOrb key={k} />)}</>;
}

function LatticeOrb() {
  const ref = useRef<HTMLDivElement>(null);
  const delay = useRef(`${(-Math.random() * 2.4).toFixed(2)}s`).current;

  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const orb = ref.current!;
    let geo = geometry(innerWidth, innerHeight);
    let from: Node | null = null, to: Node | null = null, dir = { di: 0, dj: 1 };
    let nextTry = 0;
    let t = 0, seg = 1, last = performance.now(), raf = 0;

    const spawn = () => {
      for (let n = 0; n < 40; n++) {
        const node = geo.nodeNear(Math.random() * innerWidth, Math.random() * innerHeight);
        const p = geo.point(node);
        if (open(p.x, p.y)) return node;
      }
      return null;
    };
    const next = (at: Node): Node | null => {
      const moves = [{ di: 1, dj: 0 }, { di: -1, dj: 0 }, { di: 0, dj: 1 }, { di: 0, dj: -1 }]
        .filter((m) => !(m.di === -dir.di && m.dj === -dir.dj)) // never straight back, unless stuck
        .sort(() => Math.random() - 0.5);
      // Carry straight on about half the time, so it reads as travel rather than jitter.
      if (Math.random() < 0.5) moves.sort((m) => (m.di === dir.di && m.dj === dir.dj ? -1 : 1));
      for (const m of [...moves, { di: -dir.di, dj: -dir.dj }]) {
        const n = { i: at.i + m.di, j: at.j + m.dj };
        const p = geo.point(n);
        if (open(p.x, p.y)) { dir = m; return n; }
      }
      return null;
    };
    const place = (x: number, y: number, visible: boolean) => {
      orb.style.transform = `translate(${x}px, ${y}px)`;
      orb.style.opacity = visible ? "1" : "0";
    };

    const frame = (now: number) => {
      const dt = Math.min(0.1, (now - last) / 1000);
      last = now;
      if (!from && now >= nextTry) {
        // Off the lock and splash screens, just check twice a second whether one has come up.
        nextTry = now + 500;
        from = document.querySelector(SURFACES) ? spawn() : null;
        to = from && next(from);
        t = 0;
      }
      if (from && !document.querySelector(SURFACES)) {
        // The lock screen or splash just closed: fade out where it is, rather than vanish.
        from = to = null;
        nextTry = now + 800;
      }
      if (from && to) {
        const a = geo.point(from), b = geo.point(to);
        seg = Math.hypot(b.x - a.x, b.y - a.y) || 1;
        t = Math.min(1, t + (SPEED * dt) / seg);
        place(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, true);
        if (t >= 1) {
          from = to;
          to = next(from);
          t = 0;
          if (!to) from = null; // walled in (a dialog opened): start again somewhere open
        }
      } else {
        orb.style.opacity = "0"; // fades out in place (the CSS transition)
      }
      raf = requestAnimationFrame(frame);
    };
    const resize = () => { geo = geometry(innerWidth, innerHeight); from = null; };
    addEventListener("resize", resize);
    raf = requestAnimationFrame(frame);
    return () => { cancelAnimationFrame(raf); removeEventListener("resize", resize); };
  }, []);

  return <div ref={ref} className="lattice-orb" aria-hidden="true"><span style={{ animationDelay: delay }} /></div>;
}
