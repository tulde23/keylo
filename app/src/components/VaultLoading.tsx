import { useId } from "react";
import type { AppInfo } from "../api";

/**
 * Shown between unlocking and the first load finishing, so a slow vault (a large store, or just after a
 * reinstall while it migrates) never flashes an empty "no secrets" screen.
 *
 * The phone's intro (mobile/src/brand/Intro.tsx), in SVG and CSS: an aurora and a glow in the theme's
 * accent, the key easing out of the notch and clicking back in, the mark's pulse, a light bar sweeping
 * the lock and its facets brightening in turn. The key-and-sweep part repeats until the vault is open.
 * The mark stays violet (it's the logo); everything around it takes the theme (styles.css, .vi-*).
 */

// The mark's two pieces in its 256-unit box (app/public/keylo.svg; mobile/src/brand/KeyloMark.tsx).
const LOCK_OUTLINE =
  "M18.9,140.2 Q12.0,128.0 18.9,115.8 L55.1,52.2 Q62.0,40.0 76.0,40.0 L156.0,40.0 Q170.0,40.0 163.5,52.4 L130.5,115.6 Q124.0,128.0 130.5,140.4 L163.5,203.6 Q170.0,216.0 156.0,216.0 L76.0,216.0 Q62.0,216.0 55.1,203.8 Z";
const KEY_OUTLINE =
  "M150.5,136.7 Q146.0,128.0 150.5,119.3 L173.9,74.7 Q178.4,66.0 187.1,70.5 L227.3,91.5 Q236.0,96.0 236.0,105.8 L236.0,150.2 Q236.0,160.0 227.3,164.5 L187.1,185.5 Q178.4,190.0 173.9,181.3 Z";
const LOCK_FACETS = [
  { fill: "#9333EA", d: "M84,118 L62,216 L12,128 Z" },
  { fill: "#A855F7", d: "M84,118 L12,128 L62,40 Z" },
  { fill: "#8B5CF6", d: "M84,118 L62,40 L170,40 Z" },
  { fill: "#6D28D9", d: "M84,118 L170,40 L124,128 Z" },
  { fill: "#7C3AED", d: "M84,118 L124,128 L170,216 Z" },
  { fill: "#5B21B6", d: "M84,118 L170,216 L62,216 Z" },
];
const KEY_FACETS = [
  { fill: "#DDD6FE", d: "M146,128 L178.4,66 L236,96 Z" },
  { fill: "#A78BFA", d: "M146,128 L236,96 L236,160 Z" },
  { fill: "#7C3AED", d: "M146,128 L236,160 L178.4,190 Z" },
];

/** A colour with CSS `filter: brightness(k)` applied. */
function brighten(hex: string, k: number): string {
  const ch = (i: number) => Math.min(255, Math.round(parseInt(hex.slice(i, i + 2), 16) * k)).toString(16).padStart(2, "0");
  return `#${ch(1)}${ch(3)}${ch(5)}`;
}

/** The animated mark: the splash's, and the loading indicator's (Loading.tsx) at a smaller size. */
export function Mark({ className = "vi-mark" }: { className?: string }) {
  const id = "vi" + useId().replace(/[^A-Za-z0-9_-]/g, "");
  return (
    <svg className={className} viewBox="0 0 256 256" aria-hidden="true">
      <defs>
        <linearGradient id={`${id}s`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#fff" stopOpacity={0.2} />
          <stop offset="0.5" stopColor="#fff" stopOpacity={0} />
          <stop offset="1" stopColor="#1E1B4B" stopOpacity={0.1} />
        </linearGradient>
        <linearGradient id={`${id}g`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#fff" stopOpacity={0} />
          <stop offset="0.5" stopColor="#fff" stopOpacity={0.75} />
          <stop offset="1" stopColor="#fff" stopOpacity={0} />
        </linearGradient>
        <clipPath id={`${id}l`}>
          <path d={LOCK_OUTLINE} />
        </clipPath>
        <clipPath id={`${id}k`}>
          <path d={KEY_OUTLINE} />
        </clipPath>
      </defs>
      <g className="vi-click">
        <g clipPath={`url(#${id}l)`}>
          {LOCK_FACETS.map((f) => (
            <path key={f.d} fill={f.fill} d={f.d} />
          ))}
          <path fill={`url(#${id}s)`} d={LOCK_OUTLINE} />
          {LOCK_FACETS.map((f, i) => (
            <path key={`h${f.d}`} className="vi-facet" style={{ animationDelay: `${0.7 + i * 0.06}s` }} fill={brighten(f.fill, 1.35)} d={f.d} />
          ))}
          <g transform="rotate(20 128 128)">
            <rect className="vi-sheen" x={-140} y={-40} width={60} height={340} fill={`url(#${id}g)`} />
          </g>
        </g>
        <g className="vi-key">
          <g clipPath={`url(#${id}k)`}>
            {KEY_FACETS.map((f) => (
              <path key={f.d} fill={f.fill} d={f.d} />
            ))}
            <path fill={`url(#${id}s)`} d={KEY_OUTLINE} />
          </g>
        </g>
      </g>
    </svg>
  );
}

export default function VaultLoading({ info, leaving }: { info: AppInfo | null; leaving?: boolean }) {
  return (
    <main className={leaving ? "vault-intro leaving" : "vault-intro"} aria-busy={!leaving} aria-hidden={leaving || undefined}>
      <div className="vi-aurora" aria-hidden="true" />
      <div className="vi-grain" aria-hidden="true" />
      <div className="vi-stage">
        <div className="vi-glow" aria-hidden="true" />
        <Mark />
        <div className="vi-words">
          <h1>Opening your vault</h1>
          {/* Only the list loads here. Each value is decrypted only when you open, copy or use it. */}
          <p className="muted">Loading your list. Each secret stays locked until you use it.</p>
        </div>
      </div>
      {info && <p className="vi-version">Keylo {info.version}</p>}
    </main>
  );
}
