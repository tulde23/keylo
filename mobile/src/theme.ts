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
export const THEMES: { value: string; label: string; swatch: [string, string]; description: string }[] = [
  { value: 'quietviolet', label: 'Quiet violet', swatch: ['#6D28D9', '#A78BFA'], description: 'Near-neutral grays; violet only where it matters. The default.' },
  { value: 'graphite', label: 'Graphite', swatch: ['#27272A', '#71717A'], description: 'Plain grays, no color at all.' },
  { value: 'ocean', label: 'Ocean', swatch: ['#1D4ED8', '#60A5FA'], description: 'Cool gray-blue surfaces with blue accents.' },
  { value: 'evergreen', label: 'Evergreen', swatch: ['#065F46', '#34D399'], description: 'Soft green-gray surfaces with emerald accents.' },
  { value: 'ember', label: 'Ember', swatch: ['#9A3412', '#FB923C'], description: 'Warm stone surfaces with burnt-orange accents.' },
  { value: 'rose', label: 'Rose', swatch: ['#BE185D', '#F472B6'], description: 'Soft blush surfaces with deep pink accents.' },
  { value: 'teal', label: 'Teal', swatch: ['#0F766E', '#2DD4BF'], description: 'Calm sea-glass surfaces with teal accents.' },
  { value: 'gold', label: 'Gold', swatch: ['#A16207', '#FACC15'], description: 'Warm cream surfaces with golden accents.' },
  { value: 'plum', label: 'Plum', swatch: ['#86198F', '#E879F9'], description: 'Muted mauve surfaces with rich plum accents.' },
  { value: 'sand', label: 'Sand', swatch: ['#78350F', '#D6A86A'], description: 'Natural beige surfaces with brown accents.' },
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
