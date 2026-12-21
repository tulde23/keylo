/** Small shared pieces: icons, buttons, secret icons, the one-time code ring. */
import React, { useMemo } from 'react';
import { ActivityIndicator, Image, Platform, Pressable, StyleSheet, Switch, Text, View, type ViewStyle } from 'react-native';
import {
  Activity, ArrowDown, Bug, ListFilter, Link as LinkGlyph, Upload, Lightbulb, MessageCircleQuestion, ArrowUp, Archive, BookOpen, Building2, Camera, Check, ChevronDown, FolderTree, Hash, House, Star, ChevronLeft, ChevronRight, Clock, Cloud, Copy, CreditCard, Database, Dices, Eye, EyeOff, FileDown, FileText, FileUp,
  Fingerprint, ScanFace, Folder, GitMerge, Pencil, Globe, IdCard, Info, Image as ImageGlyph, KeyRound, LayoutGrid, Link2, Lock, Mail, Palette, Pin, PinOff, Plus, QrCode,
  RefreshCw, Server, Settings, Share2, Shield, ShieldCheck, Smartphone, StickyNote, Search, Terminal, Timer, Trash2, TriangleAlert, User, Wallet,
  Wifi, X, Stethoscope, Wrench, Minus, Bot, Laptop, OctagonAlert, Sun, Moon, Shapes, Smartphone as Phone2, Vault, ExternalLink, Square, SquareCheck, type LucideIcon,
  Briefcase, HeartPulse, Landmark, Scale, ShoppingCart, TrendingUp, Users, Ellipsis, Printer,
} from 'lucide-react-native';
import Svg, { Circle } from 'react-native-svg';

import { getVault } from './keylo';
import { useSession } from './session';
import { useTheme } from './theme';

// The desktop app's icons (Lucide, ISC licence), by the names the screens use.
const ICONS = {
  activity: Activity,
  bot: Bot,
  panic: OctagonAlert,
  globe: Globe,
  sun: Sun,
  moon: Moon,
  shapes: Shapes,
  mail: Mail,
  bug: Bug,
  lightbulb: Lightbulb,
  help: MessageCircleQuestion,
  vault: Vault,
  external: ExternalLink,
  box: Square,
  boxChecked: SquareCheck,
  device: Phone2,
  laptop: Laptop,
  user: User,
  lock: Lock,
  settings: Settings,
  add: Plus,
  check: Check,
  chevronDown: ChevronDown,
  chevronRight: ChevronRight,
  chevronLeft: ChevronLeft,
  home: House,
  folderTree: FolderTree,
  star: Star,
  hash: Hash,
  search: Search,
  filter: ListFilter,
  link: LinkGlyph,
  upload: Upload,
  close: X,
  copy: Copy,
  tools: Wrench,
  minus: Minus,
  eye: Eye,
  eyeOff: EyeOff,
  sync: RefreshCw,
  qr: QrCode,
  folder: Folder,
  timer: Timer,
  fingerprint: Fingerprint,
  scanFace: ScanFace,
  pin: Pin,
  unpin: PinOff,
  clock: Clock,
  camera: Camera,
  image: ImageGlyph,
  trash: Trash2,
  dice: Dices,
  warning: TriangleAlert,
  backup: Archive,
  print: Printer,
  import: FileUp,
  export: FileDown,
  share: Share2,
  merge: GitMerge,
  shieldCheck: ShieldCheck,
  shield: Shield,
  key: KeyRound,
  info: Info,
  book: BookOpen,
  palette: Palette,
  edit: Pencil,
  arrowUp: ArrowUp,
  arrowDown: ArrowDown,
  doctor: Stethoscope,
  more: Ellipsis,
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
  ContactCard: IdCard, Fingerprint,
  BuildingBank: Landmark, BuildingGovernment: Scale, ArrowTrending: TrendingUp, Heart: HeartPulse, Briefcase, Cart: ShoppingCart, People: Users,
};

/** Icons to choose for a secret, folder or type, by their stored Fluent names (ICON_CHOICES on the desktop). */
export const ICON_CHOICES = [
  'Key24', 'Person24', 'Database24', 'Server24', 'Cloud24', 'Globe24', 'Mail24', 'LockClosed24', 'Shield24',
  'Payment24', 'Wallet24', 'ContactCard24', 'Document24', 'Code24', 'Building24', 'Phone24', 'Wifi24', 'Note24', 'Apps24',
  'BuildingBank24', 'BuildingGovernment24', 'ArrowTrending24', 'Heart24', 'Briefcase24', 'Cart24', 'People24',
];

/** Colours to choose, stored as #RRGGBB (COLOR_CHOICES on the desktop). */
export const COLOR_CHOICES = ['#6366F1', '#0EA5E9', '#10B981', '#84CC16', '#F59E0B', '#F97316', '#EF4444', '#EC4899', '#8B5CF6', '#64748B'];

function secretIcon(name: string | undefined): LucideIcon {
  if (!name) return KeyRound;
  return SECRET_ICONS[name.replace(/\d+$/, '').replace(/(Regular|Filled)$/, '')] ?? KeyRound;
}

export const isImageIcon = (icon: string | undefined): icon is string => !!icon && /^img[0-9a-f]{32}$/i.test(icon);
const images = new Map<string, string | null>();
const darkMarks = new Map<string, boolean>();

/**
 * Whether a picture is a dark mark on a clear background (the core looks, once per picture). Those
 * get a light backing in dark mode so they don't vanish, as on the desktop.
 */
function isDarkMark(icon: string): boolean {
  if (!darkMarks.has(icon)) {
    let dark = false;
    try {
      dark = getVault().iconIsDarkMark(icon);
    } catch {
      // Unreadable: no backing.
    }
    darkMarks.set(icon, dark);
  }
  return darkMarks.get(icon) ?? false;
}

/** A picture icon, on a soft light plate in dark mode when it's a dark mark (else bare). */
function PictureIcon({ icon, uri, size, radius }: { icon: string; uri: string; size: number; radius: number }) {
  const t = useTheme();
  const img = <Image source={{ uri }} style={{ width: size, height: size, borderRadius: radius }} resizeMode="contain" accessibilityIgnoresInvertColors />;
  if (!t.dark || !isDarkMark(icon)) return img;
  const pad = Math.round(size * 0.12);
  return (
    <View style={{ width: size, height: size, borderRadius: radius, backgroundColor: '#F4F2F7', padding: pad }}>
      <Image source={{ uri }} style={{ width: size - pad * 2, height: size - pad * 2 }} resizeMode="contain" accessibilityIgnoresInvertColors />
    </View>
  );
}

/** An icon picture (made here, or synced from another device) as a data: URL; null if it hasn't arrived. */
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
/**
 * A folder's chip, as the desktop's folder tree draws it: its icon (its own or the nearest folder
 * above it's; a folder when none) in its colour on a faint tint of that colour, or in the accent.
 */
export function FolderChip({ look, size = 24, glyph }: { look?: { icon?: string; color?: string }; size?: number; glyph?: IconName }) {
  const t = useTheme();
  const radius = size * 0.3;
  const image = isImageIcon(look?.icon) ? iconImage(look.icon) : null;
  if (image) return <PictureIcon icon={look!.icon!} uri={image} size={size} radius={radius} />;
  const fg = look?.color ?? t.accent;
  const Glyph = glyph ? ICONS[glyph] : look?.icon && !isImageIcon(look.icon) ? secretIcon(look.icon) : Folder;
  return (
    <View style={{ width: size, height: size, borderRadius: radius, backgroundColor: look?.color ? `${look.color}29` : t.accentSoft, alignItems: 'center', justifyContent: 'center' }}>
      <Glyph size={Math.round(size * 0.6)} color={fg} strokeWidth={2} />
    </View>
  );
}

/** Every folder's look by its path in lower case, read again whenever the vault changes. */
export function useFolderLooks(): Map<string, { icon?: string; color?: string }> {
  const session = useSession();
  return useMemo(() => {
    const out = new Map<string, { icon?: string; color?: string }>();
    try {
      for (const l of getVault().folderLooks()) out.set(l.path.toLowerCase(), { icon: l.icon ?? undefined, color: l.color ?? undefined });
    } catch {
      // Locked or unreadable: plain folder chips.
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.revision, session.unlocked]);
}

export function SecretIcon({ icon, color, size = 40 }: { icon?: string; color?: string; size?: number }) {
  const t = useTheme();
  const radius = size * 0.25;
  const image = isImageIcon(icon) ? iconImage(icon) : null;
  if (image) return <PictureIcon icon={icon!} uri={image} size={size} radius={radius} />;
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
  retryWhileBusy,
  disabled,
  disabledReason,
}: {
  title: string;
  onPress: () => void;
  kind?: 'primary' | 'secondary' | 'danger';
  busy?: boolean;
  icon?: IconName;
  style?: ViewStyle;
  testID?: string;
  /** A tap while it spins still calls onPress (to try again when what it waits for never answers). */
  retryWhileBusy?: boolean;
  /** Can't be used yet: dimmed, takes no taps, and read out as dimmed. */
  disabled?: boolean;
  /** Why it's dimmed, shown under it (and read out with it), so a tap that can't work never seems broken. */
  disabledReason?: string;
}) {
  const t = useTheme();
  const bg = kind === 'primary' ? t.accent : kind === 'danger' ? 'transparent' : t.accentSoft;
  const fg = kind === 'primary' ? t.onAccent : kind === 'danger' ? t.danger : t.accent;
  const button = (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      accessibilityState={{ disabled: !!disabled, busy: !!busy }}
      accessibilityHint={disabled ? disabledReason : undefined}
      onPress={onPress}
      disabled={disabled || (busy && !retryWhileBusy)}
      style={({ pressed }) => [styles.button, { backgroundColor: bg, opacity: disabled ? 0.45 : pressed ? 0.75 : 1 }, kind === 'danger' && { borderWidth: 1, borderColor: t.danger }, style]}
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
  if (!disabled || !disabledReason) return button;
  return (
    <View style={{ gap: 6 }}>
      {button}
      <Text style={{ color: t.muted, fontSize: 13, textAlign: 'center' }} importantForAccessibility="no" accessibilityElementsHidden>{disabledReason}</Text>
    </View>
  );
}

/** A bare icon you can tap: at least 44 points square, whatever the icon's size. */
export function IconButton({ name, onPress, label, color, testID, size, disabled }: {
  name: IconName; onPress: () => void; label: string; color?: string; testID?: string; size?: number; disabled?: boolean;
}) {
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={label} accessibilityState={{ disabled: !!disabled }} disabled={disabled} testID={testID} onPress={onPress} hitSlop={4}
      style={({ pressed }) => [styles.iconButton, { opacity: disabled ? 0.4 : pressed ? 0.5 : 1 }]}>
      <Icon name={name} color={color} size={size} />
    </Pressable>
  );
}

/**
 * The top of every bottom sheet, one way everywhere: its title on the left and an X on the right that
 * closes it (Back, and a tap above the sheet, close it too). No grabber: these sheets don't drag.
 */
export function SheetHeader({ title, onClose, right, style }: { title: string; onClose: () => void; right?: React.ReactNode; style?: ViewStyle }) {
  const t = useTheme();
  return (
    <View style={[styles.sheetHeader, style]}>
      <Text style={{ flex: 1, color: t.text, fontSize: 18, fontWeight: '600' }} accessibilityRole="header" numberOfLines={2}>{title}</Text>
      {right}
      <IconButton name="close" label="Close" color={t.muted} onPress={onClose} />
    </View>
  );
}

/** A switch in the theme's colors (Android's own teal thumb clashes with every theme). */
export function ThemedSwitch({ value, onValueChange, disabled, ...rest }: React.ComponentProps<typeof Switch>) {
  const t = useTheme();
  return (
    <Switch value={value} disabled={disabled} onValueChange={onValueChange}
      trackColor={{ true: t.accent, false: t.border }}
      thumbColor={Platform.OS === 'android' ? (value ? t.onAccent : t.dark ? t.muted : '#FFFFFF') : undefined}
      ios_backgroundColor={t.border}
      {...rest} />
  );
}

/** A small button with words (and an icon, if given): for a tablet, where a bare icon has no hover to name it. */
export function TextButton({ title, onPress, label, icon, primary, danger, quiet, testID, disabled }: {
  title: string; onPress: () => void; label?: string; icon?: IconName; primary?: boolean; danger?: boolean; testID?: string; disabled?: boolean;
  /** No box until pressed, like the desktop's ghost buttons: for a row of secondary actions. */
  quiet?: boolean;
}) {
  const t = useTheme();
  // Primary and danger together: filled red, like the desktop's danger-fill button.
  const fill = primary ? (danger ? t.danger : t.accent) : undefined;
  const fg = primary ? (danger ? '#FFFFFF' : t.onAccent) : danger ? t.danger : quiet ? t.muted : t.text;
  return (
    <Pressable testID={testID} accessibilityRole="button" accessibilityLabel={label ?? title} onPress={onPress} disabled={disabled} accessibilityState={{ disabled: !!disabled }}
      style={({ pressed }) => [styles.textButton, quiet && styles.quietButton, { backgroundColor: fill ?? (pressed ? t.accentSoft : quiet ? 'transparent' : t.surface), borderColor: fill ?? (quiet ? 'transparent' : t.border), opacity: disabled ? 0.45 : pressed && primary ? 0.8 : 1 }]}>
      {icon && <Icon name={icon} size={16} color={fg} />}
      <Text style={{ color: fg, fontSize: 14, fontWeight: '600' }}>{title}</Text>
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

/** A settings-style group: a small title, a rounded card of rows, an optional footnote. */
export function Group({ title, footer, children }: { title?: string; footer?: string; children: React.ReactNode }) {
  const t = useTheme();
  return (
    <View style={{ gap: 6 }}>
      {title && <Text style={[styles.groupTitle, { color: t.muted }]}>{title}</Text>}
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>
      {footer && <Text style={[styles.footer, { color: t.muted }]}>{footer}</Text>}
    </View>
  );
}

/** A row in a Group: an optional icon, a label (and a second line), a value or a chevron when it opens something. */
export function Row({
  label, sub, value, icon, iconColor, first, onPress, danger, testID, right, checked,
}: {
  label: string; sub?: string; value?: string; icon?: IconName; iconColor?: string; first?: boolean; onPress?: () => void; danger?: boolean; testID?: string; right?: React.ReactNode;
  /** An on/off setting the row's tap turns on and off: read out as a switch, on or off. */
  checked?: boolean;
}) {
  const t = useTheme();
  return (
    <Pressable
      testID={testID}
      accessibilityRole={checked !== undefined ? 'switch' : onPress ? 'button' : undefined}
      accessibilityState={checked !== undefined ? { checked, disabled: !onPress } : undefined}
      disabled={!onPress}
      onPress={onPress}
      style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
    >
      {icon && <Icon name={icon} size={20} color={iconColor ?? (danger ? t.danger : t.accent)} />}
      <View style={{ flex: 1, paddingVertical: sub ? 12 : 0 }}>
        <Text style={{ color: danger ? t.danger : t.text, fontSize: 16 }} numberOfLines={2}>{label}</Text>
        {!!sub && <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={3}>{sub}</Text>}
      </View>
      {!!value && <Text style={{ color: t.muted, fontSize: 15, maxWidth: '45%', textAlign: 'right' }} numberOfLines={2}>{value}</Text>}
      {right}
      {checked !== undefined && !right && (
        <ThemedSwitch value={checked} disabled={!onPress} onValueChange={() => onPress?.()} accessibilityElementsHidden importantForAccessibility="no-hide-descendants" />
      )}
      {onPress && !right && checked === undefined && <Icon name="chevronRight" size={18} color={t.muted} />}
    </Pressable>
  );
}

/**
 * A row with a switch: a tap anywhere on it (its label too) turns it on or off, and it reads out as
 * one switch with its label and state.
 */
export function SwitchRow({
  label, sub, icon, value, onValueChange, disabled, first, testID,
}: {
  label: string; sub?: string; icon?: IconName; value: boolean; onValueChange: (on: boolean) => void; disabled?: boolean; first?: boolean; testID?: string;
}) {
  const t = useTheme();
  return (
    <Pressable
      testID={testID}
      accessibilityRole="switch"
      accessibilityLabel={label}
      accessibilityHint={sub}
      accessibilityState={{ checked: value, disabled: !!disabled }}
      disabled={disabled}
      onPress={() => onValueChange(!value)}
      style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
    >
      {icon && <Icon name={icon} size={20} color={t.accent} />}
      <View style={{ flex: 1, paddingVertical: sub ? 12 : 0 }}>
        <Text style={{ color: t.text, fontSize: 16 }} numberOfLines={2}>{label}</Text>
        {!!sub && <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={3}>{sub}</Text>}
      </View>
      {/* The row is the control for screen readers; the switch still takes a tap of its own. */}
      <ThemedSwitch value={value} disabled={disabled} onValueChange={onValueChange}
        accessibilityElementsHidden importantForAccessibility="no-hide-descendants" />
    </Pressable>
  );
}

/** Plain explanatory text between groups. */
export function Para({ children, small, danger }: { children: React.ReactNode; small?: boolean; danger?: boolean }) {
  const t = useTheme();
  return <Text style={{ color: danger ? t.danger : t.muted, fontSize: small ? 13 : 15, lineHeight: small ? 18 : 21, marginHorizontal: 4 }}>{children}</Text>;
}

/** A two-or-more way switch, as pills: "Password | Passphrase". */
export function Segmented<T extends string>({ options, value, onChange, compact, label, tabs }: {
  options: { value: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
  /** Sized to its labels, as in the desktop's toolbars, instead of filling the row. */
  compact?: boolean;
  label?: string;
  /** Text tabs with an underline, as the desktop's secret tabs, instead of a filled block. */
  tabs?: boolean;
}) {
  const t = useTheme();
  if (tabs) return (
    <View accessibilityRole="tablist" accessibilityLabel={label} style={[styles.underTabs, { borderBottomColor: t.border }]}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <Pressable key={o.value} accessibilityRole="tab" accessibilityState={{ selected: on }} onPress={() => onChange(o.value)}
            style={[styles.underTab, { borderBottomColor: on ? t.accent : 'transparent' }]}>
            <Text style={{ color: on ? t.accent : t.muted, fontWeight: on ? '600' : '500', fontSize: 15 }}>{o.label}</Text>
          </Pressable>
        );
      })}
    </View>
  );
  return (
    <View accessibilityRole="radiogroup" accessibilityLabel={label} style={[styles.segments, compact && styles.segmentsCompact, { backgroundColor: t.surface, borderColor: t.border }]}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <Pressable key={o.value} accessibilityRole="radio" accessibilityState={{ checked: on }} onPress={() => onChange(o.value)}
            style={[styles.segment, compact && styles.segmentCompact, on && { backgroundColor: t.accent }]}>
            <Text style={{ color: on ? t.onAccent : t.text, fontWeight: on ? '600' : '400', fontSize: compact ? 13 : 15 }}>{o.label}</Text>
          </Pressable>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  groupTitle: { fontSize: 13, marginLeft: 16 },
  footer: { fontSize: 13, marginHorizontal: 16, lineHeight: 18 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, minHeight: 50 },
  underTabs: { flexDirection: 'row', gap: 22, borderBottomWidth: StyleSheet.hairlineWidth },
  underTab: { minHeight: 44, justifyContent: 'center', borderBottomWidth: 2, marginBottom: -StyleSheet.hairlineWidth },
  segments: { flexDirection: 'row', borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, padding: 3, gap: 3 },
  segment: { flex: 1, alignItems: 'center', justifyContent: 'center', minHeight: 44, paddingVertical: 6, borderRadius: 9 },
  segmentsCompact: { borderRadius: 9, padding: 2, gap: 2 },
  segmentCompact: { flex: 0, minHeight: 40, paddingHorizontal: 12, borderRadius: 7 },
  button: { minHeight: 48, borderRadius: 12, paddingHorizontal: 18, alignItems: 'center', justifyContent: 'center' },
  buttonInner: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  buttonText: { fontSize: 16, fontWeight: '600' },
  textButton: { flexDirection: 'row', alignItems: 'center', gap: 6, minHeight: 44, paddingHorizontal: 14, borderRadius: 9, borderWidth: StyleSheet.hairlineWidth },
  quietButton: { paddingHorizontal: 10 },
  iconButton: { minWidth: 44, minHeight: 44, alignItems: 'center', justifyContent: 'center' },
  sheetHeader: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingLeft: 4, paddingTop: 8, minHeight: 56 },
});
