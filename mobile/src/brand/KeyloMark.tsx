/**
 * The Keylo mark (app/public/keylo.svg, a 256-unit box): a large six-facet "lock" piece and a small
 * three-facet "key" piece. Drawn whole, or one piece at a time so the intro can move the key.
 */
import React, { useId } from 'react';
import Svg, { ClipPath, Defs, G, LinearGradient, Path, Stop } from 'react-native-svg';

/** The native splash's background in dark mode (app.json). It's drawn before any app code runs, so it
 * follows the phone's light or dark mode, not the theme; the intro then fades to the theme. */
export const SPLASH_BG = '#14121B';
/** The native splash's background in light mode (app.json). */
export const SPLASH_BG_LIGHT = '#F5F4F8';
/** The splash and intro draw the mark's 256-unit box this many points wide. */
export const SPLASH_MARK_SIZE = 120;

export const LOCK_OUTLINE =
  'M18.9,140.2 Q12.0,128.0 18.9,115.8 L55.1,52.2 Q62.0,40.0 76.0,40.0 L156.0,40.0 Q170.0,40.0 163.5,52.4 L130.5,115.6 Q124.0,128.0 130.5,140.4 L163.5,203.6 Q170.0,216.0 156.0,216.0 L76.0,216.0 Q62.0,216.0 55.1,203.8 Z';
export const KEY_OUTLINE =
  'M150.5,136.7 Q146.0,128.0 150.5,119.3 L173.9,74.7 Q178.4,66.0 187.1,70.5 L227.3,91.5 Q236.0,96.0 236.0,105.8 L236.0,150.2 Q236.0,160.0 227.3,164.5 L187.1,185.5 Q178.4,190.0 173.9,181.3 Z';

export const LOCK_FACETS: readonly { fill: string; d: string }[] = [
  { fill: '#9333EA', d: 'M84,118 L62,216 L12,128 Z' },
  { fill: '#A855F7', d: 'M84,118 L12,128 L62,40 Z' },
  { fill: '#8B5CF6', d: 'M84,118 L62,40 L170,40 Z' },
  { fill: '#6D28D9', d: 'M84,118 L170,40 L124,128 Z' },
  { fill: '#7C3AED', d: 'M84,118 L124,128 L170,216 Z' },
  { fill: '#5B21B6', d: 'M84,118 L170,216 L62,216 Z' },
];
const KEY_FACETS: readonly { fill: string; d: string }[] = [
  { fill: '#DDD6FE', d: 'M146,128 L178.4,66 L236,96 Z' },
  { fill: '#A78BFA', d: 'M146,128 L236,96 L236,160 Z' },
  { fill: '#7C3AED', d: 'M146,128 L236,160 L178.4,190 Z' },
];

/** The key piece turns about this point (mark units) as it eases out of the notch. */
export const KEY_PIVOT = { x: 190, y: 128 };

/** A colour with CSS `filter: brightness(k)` applied. */
export function brighten(hex: string, k: number): string {
  const ch = (i: number) => Math.min(255, Math.round(parseInt(hex.slice(i, i + 2), 16) * k)).toString(16).padStart(2, '0');
  return `#${ch(1)}${ch(3)}${ch(5)}`;
}

/** SVG ids must be unique on web, where every <Svg> shares the document. */
function useSvgId(): string {
  return 'k' + useId().replace(/[^A-Za-z0-9_-]/g, '');
}

type Part = 'all' | 'lock' | 'key';

/** The mark (or one piece of it), its 256-unit box drawn `size` points wide. */
export function KeyloMark({ size, part = 'all' }: { size: number; part?: Part }) {
  const id = useSvgId();
  return (
    <Svg width={size} height={size} viewBox="0 0 256 256">
      <Defs>
        <LinearGradient id={`${id}s`} x1="0" y1="0" x2="1" y2="1">
          <Stop offset="0" stopColor="#fff" stopOpacity={0.2} />
          <Stop offset="0.5" stopColor="#fff" stopOpacity={0} />
          <Stop offset="1" stopColor="#1E1B4B" stopOpacity={0.1} />
        </LinearGradient>
        <ClipPath id={`${id}l`}>
          <Path d={LOCK_OUTLINE} />
        </ClipPath>
        <ClipPath id={`${id}k`}>
          <Path d={KEY_OUTLINE} />
        </ClipPath>
      </Defs>
      {part !== 'key' && (
        <G clipPath={`url(#${id}l)`}>
          {LOCK_FACETS.map((f) => (
            <Path key={f.d} fill={f.fill} d={f.d} />
          ))}
          <Path fill={`url(#${id}s)`} d={LOCK_OUTLINE} />
        </G>
      )}
      {part !== 'lock' && (
        <G clipPath={`url(#${id}k)`}>
          {KEY_FACETS.map((f) => (
            <Path key={f.d} fill={f.fill} d={f.d} />
          ))}
          <Path fill={`url(#${id}s)`} d={KEY_OUTLINE} />
        </G>
      )}
    </Svg>
  );
}

/** One lock facet, brightened, clipped to the lock piece: the intro fades these in and out in turn. */
export function FacetHighlight({ size, index, brightness }: { size: number; index: number; brightness: number }) {
  const id = useSvgId();
  const f = LOCK_FACETS[index];
  return (
    <Svg width={size} height={size} viewBox="0 0 256 256">
      <Defs>
        <ClipPath id={id}>
          <Path d={LOCK_OUTLINE} />
        </ClipPath>
      </Defs>
      <Path clipPath={`url(#${id})`} fill={brighten(f.fill, brightness)} d={f.d} />
    </Svg>
  );
}

export { useSvgId };
