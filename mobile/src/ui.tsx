/** Small shared pieces: icons, buttons, secret icons, the one-time code ring. */
import React from 'react';
import { ActivityIndicator, Image, Pressable, StyleSheet, Text, View, type ViewStyle } from 'react-native';
import {
  Building2, Check, ChevronDown, ChevronRight, Cloud, Copy, CreditCard, Database, Eye, EyeOff, FileText, Fingerprint, Folder, Globe, IdCard,
  KeyRound, LayoutGrid, Link2, Lock, Mail, Plus, QrCode, RefreshCw, Server, Settings, Shield, Smartphone, StickyNote,
  Search, Terminal, Timer, User, Wallet, Wifi, X, type LucideIcon,
} from 'lucide-react-native';
import Svg, { Circle } from 'react-native-svg';

import { getVault } from './keylo';
import { useTheme } from './theme';

// The desktop app's icons (Lucide, ISC licence), by the names the screens use.
const ICONS = {
  lock: Lock,
  settings: Settings,
  add: Plus,
  check: Check,
  chevronDown: ChevronDown,
  chevronRight: ChevronRight,
  search: Search,
  close: X,
  copy: Copy,
  eye: Eye,
  eyeOff: EyeOff,
  sync: RefreshCw,
  qr: QrCode,
  folder: Folder,
  timer: Timer,
  fingerprint: Fingerprint,
} satisfies Record<string, LucideIcon>;

export type IconName = keyof typeof ICONS;

export function Icon({ name, size = 22, color }: { name: IconName; size?: number; color?: string }) {
  const t = useTheme();
  const Glyph = ICONS[name];
  return <Glyph size={size} color={color ?? t.text} strokeWidth={2} />;
}

// Secrets, folders and types store Fluent icon names ("Person24"); these are the Lucide pictures the
// desktop draws for them (ICONS in app/src/components/ui.tsx). Keep the two in step.
const SECRET_ICONS: Record<string, LucideIcon> = {
  Person: User, Key: KeyRound, Database, Server, Note: StickyNote, Cloud, Globe, Mail, Lock, Shield,
  Payment: CreditCard, Wallet, Document: FileText, Code: Terminal, WindowConsole: Terminal, Link: Link2,
  Apps: LayoutGrid, LockClosed: Lock, Building: Building2, Phone: Smartphone, Wifi1: Wifi, Wifi,
  ContactCard: IdCard,
};

function secretIcon(name: string | undefined): LucideIcon {
  if (!name) return KeyRound;
  return SECRET_ICONS[name.replace(/\d+$/, '').replace(/(Regular|Filled)$/, '')] ?? KeyRound;
}

const isImageIcon = (icon: string | undefined): icon is string => !!icon && /^img[0-9a-f]{32}$/i.test(icon);
const images = new Map<string, string | null>();

/** An uploaded icon picture (synced from the desktop) as a data: URL; null if it hasn't arrived. */
function iconImage(icon: string): string | null {
  if (!images.has(icon)) {
    let url: string | null = null;
    try {
      url = getVault().iconImage(icon) ?? null;
    } catch {
      // Unreadable: the tile shows the default icon instead.
    }
    // Only remember a picture once it's here: a later sync may bring it.
    if (url === null) return null;
    images.set(icon, url);
  }
  return images.get(icon) ?? null;
}

/**
 * A secret's icon on its rounded tile, as the desktop draws it: its icon (its own, its folder's or its
 * type's: the vault works that out) in white on its colour, or in the accent on the accent tint when
 * it has no colour. An uploaded picture fills the tile.
 */
export function SecretIcon({ icon, color, size = 40 }: { icon?: string; color?: string; size?: number }) {
  const t = useTheme();
  const radius = size * 0.25;
  const image = isImageIcon(icon) ? iconImage(icon) : null;
  if (image) {
    return <Image source={{ uri: image }} style={{ width: size, height: size, borderRadius: radius }} resizeMode="contain" accessibilityIgnoresInvertColors />;
  }
  const Glyph = isImageIcon(icon) ? KeyRound : secretIcon(icon);
  return (
    <View style={{ width: size, height: size, borderRadius: radius, backgroundColor: color ?? t.accentSoft, alignItems: 'center', justifyContent: 'center' }}>
      <Glyph size={size * 0.5} color={color ? '#FFFFFF' : t.accent} strokeWidth={2} />
    </View>
  );
}

export function Button({
  title,
  onPress,
  kind = 'primary',
  busy,
  icon,
  style,
  testID,
}: {
  title: string;
  onPress: () => void;
  kind?: 'primary' | 'secondary' | 'danger';
  busy?: boolean;
  icon?: IconName;
  style?: ViewStyle;
  testID?: string;
}) {
  const t = useTheme();
  const bg = kind === 'primary' ? t.accent : kind === 'danger' ? 'transparent' : t.accentSoft;
  const fg = kind === 'primary' ? t.onAccent : kind === 'danger' ? t.danger : t.accent;
  return (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      onPress={onPress}
      disabled={busy}
      style={({ pressed }) => [styles.button, { backgroundColor: bg, opacity: pressed ? 0.75 : 1 }, kind === 'danger' && { borderWidth: 1, borderColor: t.danger }, style]}
    >
      {busy ? (
        <ActivityIndicator color={fg} />
      ) : (
        <View style={styles.buttonInner}>
          {icon && <Icon name={icon} size={20} color={fg} />}
          <Text style={[styles.buttonText, { color: fg }]}>{title}</Text>
        </View>
      )}
    </Pressable>
  );
}

export function IconButton({ name, onPress, label, color }: { name: IconName; onPress: () => void; label: string; color?: string }) {
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={label} onPress={onPress} hitSlop={10} style={({ pressed }) => ({ padding: 6, opacity: pressed ? 0.5 : 1 })}>
      <Icon name={name} color={color} />
    </Pressable>
  );
}

/** A ring that empties as the one-time code's period runs out. */
export function TotpRing({ secondsLeft, period, size = 30 }: { secondsLeft: number; period: number; size?: number }) {
  const t = useTheme();
  const stroke = 3;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const frac = Math.max(0, Math.min(1, secondsLeft / period));
  const color = secondsLeft <= 5 ? t.danger : t.accent;
  return (
    <View style={{ width: size, height: size, alignItems: 'center', justifyContent: 'center' }}>
      <Svg width={size} height={size} style={StyleSheet.absoluteFill}>
        <Circle cx={size / 2} cy={size / 2} r={r} stroke={t.border} strokeWidth={stroke} fill="none" />
        <Circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={color}
          strokeWidth={stroke}
          fill="none"
          strokeDasharray={`${c} ${c}`}
          strokeDashoffset={c * (1 - frac)}
          strokeLinecap="round"
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </Svg>
      <Text style={{ color: t.muted, fontSize: size * 0.36, fontVariant: ['tabular-nums'] }}>{secondsLeft}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  button: { minHeight: 48, borderRadius: 12, paddingHorizontal: 18, alignItems: 'center', justifyContent: 'center' },
  buttonInner: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  buttonText: { fontSize: 16, fontWeight: '600' },
});
