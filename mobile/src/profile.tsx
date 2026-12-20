/**
 * The phone's security profile: the same four levels as Keylo on your computer, applied to what the
 * phone has: when Keylo locks, when a copied value is cleared, from Careful on, biometrics only, and
 * at Paranoid, keeping one-time codes out of logins that have a password.
 * The level isn't stored: it's read from those settings, and any other mix is Custom.
 */
import React from 'react';
import Svg, { Circle, Path, Rect } from 'react-native-svg';
import type { MobileSettings } from 'keylo-rn';

export type Level = 'relaxed' | 'balanced' | 'careful' | 'paranoid';

export const LEVELS: { id: Level; label: string; sub: string; color: string; lockAfterSeconds: number; clipboardClearSeconds: number; biometricsOnly: boolean; keepCodesSeparate: boolean }[] = [
  { id: 'relaxed', label: 'Relaxed', sub: 'Locks after 5 minutes. Clears copies after 1 minute.', color: '#16A34A', lockAfterSeconds: 300, clipboardClearSeconds: 60, biometricsOnly: false, keepCodesSeparate: false },
  { id: 'balanced', label: 'Balanced', sub: 'Locks after 1 minute. Clears copies after 30 seconds.', color: '#2563EB', lockAfterSeconds: 60, clipboardClearSeconds: 30, biometricsOnly: false, keepCodesSeparate: false },
  { id: 'careful', label: 'Careful', sub: 'Locks at once. Clears copies after 15 seconds. Biometrics only.', color: '#EA580C', lockAfterSeconds: 0, clipboardClearSeconds: 15, biometricsOnly: true, keepCodesSeparate: false },
  { id: 'paranoid', label: 'Paranoid', sub: 'Locks at once. Clears copies after 10 seconds. Biometrics only. Keeps one-time codes separate.', color: '#DC2626', lockAfterSeconds: 0, clipboardClearSeconds: 10, biometricsOnly: true, keepCodesSeparate: true },
];

export const CUSTOM_COLOR = '#8A8494';

/** The level these settings match, or null for Custom. */
export function levelOf(s: MobileSettings, biometricsOnly: boolean): Level | null {
  return LEVELS.find((l) => l.lockAfterSeconds === s.lockAfterSeconds && l.clipboardClearSeconds === s.clipboardClearSeconds && l.biometricsOnly === biometricsOnly
    && l.keepCodesSeparate === !!s.keepCodesSeparate)?.id ?? null;
}

const PATH = 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z';

/** The notched shield: one to four notches for Relaxed to Paranoid; gray with a slider mark for Custom. */
export function Shield({ level, size = 24, notch = '#FFFFFF' }: { level: Level | null; size?: number; notch?: string }) {
  const info = LEVELS.find((l) => l.id === level);
  const n = info ? LEVELS.indexOf(info) + 1 : 0;
  const on = (i: number) => (n >= i ? 1 : 0.28);
  return (
    <Svg width={size} height={size} viewBox="0 0 24 24" accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
      <Path d={PATH} fill={info?.color ?? CUSTOM_COLOR} />
      {info ? (
        <>
          <Rect x={8.5} y={16} width={7} height={1.5} rx={0.75} fill={notch} fillOpacity={on(1)} />
          <Rect x={8.5} y={13.2} width={7} height={1.5} rx={0.75} fill={notch} fillOpacity={on(2)} />
          <Rect x={8.5} y={10.4} width={7} height={1.5} rx={0.75} fill={notch} fillOpacity={on(3)} />
          <Rect x={8.5} y={7.6} width={7} height={1.5} rx={0.75} fill={notch} fillOpacity={on(4)} />
        </>
      ) : (
        <>
          <Path d="M8.5 9.5h7M8.5 14.5h7" stroke={notch} strokeWidth={1.3} strokeLinecap="round" />
          <Circle cx={10.5} cy={9.5} r={1.4} fill={notch} />
          <Circle cx={13.5} cy={14.5} r={1.4} fill={notch} />
        </>
      )}
    </Svg>
  );
}
