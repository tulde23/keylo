import { useColorScheme } from 'react-native';

import { PALETTES } from './palettes';
import { useSession } from './session';

/** A colour theme's palette in light or dark mode (the desktop app's themes, from src/palettes.ts). */
export interface Theme {
  dark: boolean;
  bg: string;
  surface: string;
  border: string;
  text: string;
  muted: string;
  accent: string;
  accentSoft: string;
  onAccent: string;
  danger: string;
}

/** The themes to choose from in Settings, as the desktop names them (Settings → Appearance). */
export const THEMES: { value: string; label: string; swatch: [string, string] }[] = [
  { value: 'quietviolet', label: 'Quiet violet', swatch: ['#6D28D9', '#A78BFA'] },
  { value: 'graphite', label: 'Graphite', swatch: ['#27272A', '#71717A'] },
  { value: 'ocean', label: 'Ocean', swatch: ['#1D4ED8', '#60A5FA'] },
  { value: 'evergreen', label: 'Evergreen', swatch: ['#065F46', '#34D399'] },
  { value: 'ember', label: 'Ember', swatch: ['#9A3412', '#FB923C'] },
];

export const MODES: { value: string; label: string }[] = [
  { value: 'system', label: 'Match system' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
];

/** The palette for a theme and mode; an unknown theme falls back to Quiet violet. */
export function themeFor(theme: string | undefined, mode: string | undefined, systemDark: boolean): Theme {
  const p = PALETTES[theme ?? ''] ?? PALETTES.quietviolet;
  const dark = mode === 'dark' || (mode !== 'light' && systemDark);
  return dark ? p.dark : p.light;
}

/** The theme chosen in Settings → Appearance, in light or dark as chosen (or as the phone is). */
export function useTheme(): Theme {
  const system = useColorScheme() === 'dark';
  const { settings } = useSession();
  return themeFor(settings.theme, settings.mode, system);
}
