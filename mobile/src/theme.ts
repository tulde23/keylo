import { useColorScheme } from 'react-native';

/** Keylo's "Quiet Violet" palette (the desktop app's default), light and dark. */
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

const light: Theme = {
  dark: false,
  bg: '#F5F4F8',
  surface: '#FFFFFF',
  border: '#E5E2EC',
  text: '#1C1A22',
  muted: '#6E6879',
  accent: '#6D28D9',
  accentSoft: '#F1ECFD',
  onAccent: '#FFFFFF',
  danger: '#C62828',
};

const dark: Theme = {
  dark: true,
  bg: '#1B1A21',
  surface: '#26242E',
  border: '#34313E',
  text: '#F4F2FA',
  muted: '#8C869B',
  accent: '#A78BFA',
  accentSoft: '#2A2540',
  onAccent: '#1B1A21',
  danger: '#EF5350',
};

export function useTheme(): Theme {
  return useColorScheme() === 'dark' ? dark : light;
}

/** A stable colour for a secret's initial badge. */
export function badgeColor(name: string, t: Theme): string {
  const palette = t.dark
    ? ['#A78BFA', '#60A5FA', '#34D399', '#FBBF24', '#F87171', '#F472B6', '#22D3EE']
    : ['#6D28D9', '#2563EB', '#059669', '#B45309', '#DC2626', '#DB2777', '#0891B2'];
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return palette[h % palette.length];
}
