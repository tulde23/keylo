import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type EarlierValue, type FieldInfo, type ItemStyle, type SecretDetail, type SecretVisibility, type TotpCode } from 'keylo-rn';
import React, { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { Image, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticate, copySecret, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, IconButton, Row, SecretIcon, SwitchRow, TextButton, TotpRing, type IconName } from '../ui';
import { showAlert } from '../Dialog';
import StylePicker from '../StylePicker';
import { hostOf } from '../iconImages';
import TagEditor from '../TagEditor';
import { dateLabel } from '../dates';

const MASK = '••••••••••';

/** A secret's page on a phone (and on a tablet, when opened from Check passwords or Conflicts). */
export default function DetailScreen() {
  const { name } = useRoute<RouteProp<Routes, 'Detail'>>().params;
  return <SecretView name={name} />;
}

/** In a pane beside or over the list (a tablet), not a screen of its own: its own buttons, labeled. */
export interface PaneProps {
  onClose: () => void;
  onDeleted: () => void;
}

/** A secret's details: a screen on a phone, or with `pane`, the details pane on a tablet. */
export function SecretView({ name, pane }: { name: string; pane?: PaneProps }) {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const session = useSession();
  const [detail, setDetail] = useState<SecretDetail>();
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [toast, setToast] = useState<string>();
  const [pinned, setPinned] = useState(false);
  const [access, setAccess] = useState<SecretVisibility>();
  const [style, setStyle] = useState<ItemStyle>();
  const [styling, setStyling] = useState(false);
  const [changingAccess, setChangingAccess] = useState(false);
  /** Its earlier passwords (no values), and the ones revealed, by index. */
  const [earlier, setEarlier] = useState<EarlierValue[]>([]);
  const [shownEarlier, setShownEarlier] = useState<Record<number, string>>({});

  const fail = useCallback(
    (e: unknown) => {
      if (isLockedError(e)) session.lock();
      else showAlert('Keylo', errorText(e));
    },
    [session],
  );

  useEffect(() => {
    try {
      const v = getVault();
      setDetail(v.secret(name));
      setAccess(v.secretVisibility(name));
      setStyle(v.secretStyle(name));
      setPinned(v.pinned().some((n) => n.toLowerCase() === name.toLowerCase()));
      setEarlier(v.earlierValues(name));
      setShownEarlier({});
    } catch (e) {
      fail(e);
    }
  }, [name, fail, session.revision]);

  // Remembered for the list's Recent section (on this device only).
  useEffect(() => {
    try {
      getVault().opened(name);
    } catch {
      // Not worth bothering anyone about.
    }
  }, [name]);

  const togglePin = useCallback(() => {
    try {
      const list = getVault().setPinned(name, !pinned);
      setPinned(list.some((n) => n.toLowerCase() === name.toLowerCase()));
      setToast(pinned ? 'Unpinned' : 'Pinned to the top of your list');
      session.changed();
    } catch (e) {
      fail(e);
    }
  }, [name, pinned, fail, session]);

  useLayoutEffect(() => {
    if (pane) return; // the pane has its own buttons; the screen's header is the list's
    nav.setOptions({
      title: detail?.summary.title ?? '',
      headerRight: () => (
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 14 }}>
          <IconButton name={pinned ? 'unpin' : 'pin'} label={pinned ? 'Unpin' : 'Pin to the top of the list'} onPress={togglePin} color={pinned ? t.accent : t.muted} />
          <Pressable accessibilityRole="button" onPress={() => nav.navigate('Edit', { name })} hitSlop={10}>
            <Text style={{ color: t.accent, fontSize: 17 }}>Edit</Text>
          </Pressable>
        </View>
      ),
    });
  }, [nav, pane, detail, name, t.accent, t.muted, pinned, togglePin]);

  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(() => setToast(undefined), 1800);
    return () => clearTimeout(id);
  }, [toast]);

  const value = (f: FieldInfo): string => getVault().fieldValue(name, f.def.id);

  const copy = (f: FieldInfo, text?: string) => {
    try {
      copySecret(text ?? (f.def.secret ? value(f) : (f.value ?? '')), f.def.secret ? session.settings.clipboardClearSeconds : 0);
      setToast(f.def.secret ? `${f.def.label} copied · clears in ${session.settings.clipboardClearSeconds}s` : `${f.def.label} copied`);
    } catch (e) {
      fail(e);
    }
  };

  const toggle = (f: FieldInfo) => {
    if (revealed[f.def.id] !== undefined) {
      const { [f.def.id]: _, ...rest } = revealed;
      setRevealed(rest);
      return;
    }
    try {
      setRevealed({ ...revealed, [f.def.id]: value(f) });
    } catch (e) {
      fail(e);
    }
  };

  // Earlier passwords: shown and copied the same way as the current one.
  const toggleEarlier = (e: EarlierValue) => {
    if (shownEarlier[e.index] !== undefined) {
      const { [e.index]: _, ...rest } = shownEarlier;
      setShownEarlier(rest);
      return;
    }
    try {
      setShownEarlier({ ...shownEarlier, [e.index]: getVault().earlierValue(name, e.index) });
    } catch (err) {
      fail(err);
    }
  };
  const copyEarlier = (e: EarlierValue) => {
    try {
      copySecret(getVault().earlierValue(name, e.index), session.settings.clipboardClearSeconds);
      setToast(`Earlier ${e.label.toLowerCase()} copied · clears in ${session.settings.clipboardClearSeconds}s`);
    } catch (err) {
      fail(err);
    }
  };

  const remove = () =>
    showAlert(`Delete "${detail?.summary.title}"?`, 'It is removed from this device. This can’t be undone.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: () => {
          try {
            getVault().delete_(name);
            session.changed();
            if (pane) pane.onDeleted();
            else nav.goBack();
          } catch (e) {
            fail(e);
          }
        },
      },
    ]);

  const saveStyle = (icon: string | undefined, color: string | undefined) => {
    setStyling(false);
    try {
      const v = getVault();
      v.setSecretStyle(name, icon, color);
      setDetail(v.secret(name));
      setStyle(v.secretStyle(name));
      session.changed();
    } catch (e) {
      fail(e);
    }
  };

  // Tags change at once; a tag too long, or too many, says why.
  const saveTags = (tags: string[]): boolean => {
    try {
      const v = getVault();
      v.setTags(name, tags);
      setDetail(v.secret(name));
      session.changed();
      return true;
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else showAlert("Couldn't change the tags", errorText(e));
      return false;
    }
  };

  // A change to who can use it is a change to its rules: confirm it's you first.
  const changeAccess = async (on: boolean) => {
    const title = detail?.summary.title ?? name;
    setChangingAccess(true);
    try {
      const auth = await authenticate(on ? `Make ${title} Keylo app only` : `Let agents and the command line use ${title}`);
      if (!auth.ok) {
        if (!auth.canceled) showAlert("Couldn't confirm it's you", auth.message);
        return;
      }
      const v = getVault();
      v.setAppOnly(name, on);
      setDetail(v.secret(name));
      setAccess(v.secretVisibility(name));
      session.changed();
      setToast(on ? 'Now Keylo app only' : 'Agents can use it too');
    } catch (e) {
      fail(e);
    } finally {
      setChangingAccess(false);
    }
  };

  /** A field's button: an icon on a phone, as before; words in a tablet's pane, where there's no hover to name it. */
  const act = (icon: IconName, text: string, label: string, onPress: () => void, color: string) =>
    pane ? <TextButton title={text} label={label} onPress={onPress} /> : <IconButton name={icon} label={label} onPress={onPress} color={color} />;

  if (!detail) return <View style={{ flex: 1, backgroundColor: 'transparent' }} />;
  const s = detail.summary;
  const shown = detail.fields.filter((f) => f.isSet && f.def.kind !== FieldKind.Image);
  const photos = photoRows(detail.fields.filter((f) => f.isSet && f.def.kind === FieldKind.Image));

  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <ScrollView contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
        {pane && (
          <View style={styles.paneBar}>
            <TextButton title="Edit" icon="edit" primary onPress={() => nav.navigate('Edit', { name })} testID="pane-edit" />
            <TextButton title={pinned ? 'Unpin' : 'Pin'} icon={pinned ? 'unpin' : 'pin'} onPress={togglePin} testID="pane-pin" />
            <TextButton title="Delete" icon="trash" danger onPress={remove} testID="pane-delete" />
            <View style={{ flex: 1 }} />
            <IconButton name="close" label="Close details" onPress={pane.onClose} color={t.muted} />
          </View>
        )}
        <View style={styles.head}>
          <Pressable accessibilityRole="button" accessibilityLabel="Change its icon and color" onPress={() => setStyling(true)} hitSlop={6}>
            <SecretIcon icon={s.icon} color={s.color} size={56} />
          </Pressable>
          <View style={{ flex: 1 }}>
            <Text style={[styles.title, { color: t.text }]}>{s.title}</Text>
            <Text style={{ color: t.muted, fontSize: 14 }}>{[s.typeName, s.folder].filter(Boolean).join('  ·  ')}</Text>
          </View>
        </View>

        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {shown.length === 0 && <Text style={{ color: t.muted, padding: 16 }}>No fields are filled in.</Text>}
          {shown.map((f, i) => (
            <View key={f.def.id} style={[styles.field, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
              {f.def.kind === FieldKind.Totp ? (
                <TotpField name={name} field={f} onCopy={(code) => copy(f, code)} onError={fail} words={!!pane} />
              ) : (
                <>
                  <View style={{ flex: 1 }}>
                    <Text style={[styles.label, { color: t.muted }]}>{f.def.label}</Text>
                    <Text
                      selectable={!f.def.secret}
                      style={[styles.value, { color: t.text }, f.def.secret && revealed[f.def.id] === undefined && styles.masked, f.def.kind === FieldKind.SecretText && styles.mono]}
                    >
                      {f.def.secret ? (revealed[f.def.id] ?? MASK) : f.value}
                    </Text>
                  </View>
                  {f.def.secret && act(revealed[f.def.id] !== undefined ? 'eyeOff' : 'eye', revealed[f.def.id] !== undefined ? 'Hide' : 'Show', revealed[f.def.id] !== undefined ? `Hide ${f.def.label}` : `Reveal ${f.def.label}`, () => toggle(f), t.muted)}
                  {act('copy', 'Copy', `Copy ${f.def.label}`, () => copy(f), t.accent)}
                </>
              )}
            </View>
          ))}
        </View>

        {photos.map((row) => (
          <View key={row.title} style={{ gap: 6 }}>
            <Text style={[styles.label, { color: t.text, fontWeight: '600' }]}>{row.title}</Text>
            {/* A front and back side by side, on one line. */}
            <View style={styles.photoRow}>
              {row.items.map(({ field, label }) => {
                const uri = revealed[field.def.id];
                return (
                  <View key={field.def.id} style={styles.photoSlot}>
                    <Pressable accessibilityRole="button" accessibilityLabel={uri ? `Hide ${field.def.label}` : `Show ${field.def.label}`}
                      onPress={() => toggle(field)}
                      style={[styles.photoCard, { borderColor: t.border, backgroundColor: uri ? '#111' : t.surface }]}>
                      {uri
                        ? <Image source={{ uri }} style={StyleSheet.absoluteFill} resizeMode="cover" />
                        : <Text style={{ color: t.accent, fontWeight: '600' }}>Show</Text>}
                    </Pressable>
                    <Text style={{ color: t.muted, fontSize: 12, fontWeight: '600' }}>{label}</Text>
                  </View>
                );
              })}
            </View>
          </View>
        ))}

        {earlier.length > 0 && (
          <View style={{ gap: 6 }}>
            <Text style={[styles.label, { color: t.muted, marginLeft: 4 }]}>Password history</Text>
            <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]} testID="detail-history">
              {earlier.map((e, i) => {
                const value = shownEarlier[e.index];
                const multi = new Set(earlier.map((x) => x.field)).size > 1;
                return (
                  <View key={e.index} style={[styles.field, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
                    <View style={{ flex: 1 }}>
                      <Text style={[styles.label, { color: t.muted }]}>
                        {[multi ? e.label : undefined, `Replaced ${dateLabel(Number(e.savedMs)).replace(/^(Just now|Yesterday)$/, (w) => w.toLowerCase())}`, e.from === 'import' ? 'from an import' : e.from ? `from ${e.from}` : undefined].filter(Boolean).join('  ·  ')}
                      </Text>
                      <Text style={[styles.value, { color: t.text }, value === undefined && styles.masked]}>{value ?? MASK}</Text>
                    </View>
                    {act(value !== undefined ? 'eyeOff' : 'eye', value !== undefined ? 'Hide' : 'Show', value !== undefined ? 'Hide earlier password' : 'Reveal earlier password', () => toggleEarlier(e), t.muted)}
                    {act('copy', 'Copy', 'Copy earlier password', () => copyEarlier(e), t.accent)}
                  </View>
                );
              })}
            </View>
          </View>
        )}

        {!!detail.notes && (
          <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 16 }]}>
            <Text style={[styles.label, { color: t.muted }]}>Notes</Text>
            <Text style={[styles.value, { color: t.text }]} selectable>
              {detail.notes}
            </Text>
          </View>
        )}

        <View style={{ gap: 6 }}>
          <Text style={[styles.label, { color: t.muted, marginLeft: 4 }]}>Tags</Text>
          <TagEditor tags={s.tags} onSave={saveTags} onOpen={(tag) => nav.navigate('List', { tag })} />
        </View>

        <Group title="LOOK">
          <Row first icon="palette" label="Icon and color" value={style?.icon || style?.color ? 'Its own' : 'Default'} onPress={() => setStyling(true)} testID="detail-style" />
        </Group>

        {access && (
          <Group title="WHO CAN USE IT"
            footer={access.locked ?? (access.appOnly
              ? `${access.reason ?? ''} Only the Keylo app shows it: on your computer and here. AI agents, the command line and servers can't use it.`.trim()
              : 'AI agents and the command line can use it too, within their access and the rules you set on your computer.')}>
            <SwitchRow first icon="shield" label="Keylo app only" testID="detail-app-only"
              value={access.appOnly} disabled={!!access.locked || changingAccess} onValueChange={(on) => void changeAccess(on)} />
          </Group>
        )}

        <Group title="DATES">
          {(() => {
            const isPassword = detail.fields.some((f) => f.def.kind === FieldKind.Password);
            const ms = (v: bigint | number | undefined) => (v === undefined ? undefined : Number(v));
            const oldest = Math.min(...[ms(s.secretChangedMs), ms(s.updatedMs)].filter((v): v is number => v !== undefined));
            const created = ms(s.createdMs), changed = ms(s.secretChangedMs), used = ms(s.lastUsedMs);
            return (
              <>
                <Row first label="Added" value={created !== undefined ? dateLabel(created) : `Before ${dateLabel(oldest)}`} />
                <Row label={isPassword ? 'Password changed' : 'Value changed'} value={changed !== undefined ? dateLabel(changed) : 'Not since added'} />
                <Row label="Last used" value={used !== undefined ? dateLabel(used) : 'No use on record'} />
                <Row label="Updated" value={dateLabel(Number(s.updatedMs))} />
              </>
            );
          })()}
        </Group>
        {!pane && <Button title="Delete" kind="danger" onPress={remove} />}
      </ScrollView>
      <StylePicker
        visible={styling}
        title={`Icon and color for ${s.title}`}
        icon={style?.icon}
        color={style?.color}
        fallbackIcon={style?.defaultIcon}
        fallbackColor={style?.defaultColor}
        note="Default shows its folder's icon and color, or its type's."
        sites={[...new Set(detail.fields.filter((f) => f.def.kind === FieldKind.Url && f.value).flatMap((f) => f.value!.split('\n')).map(hostOf).filter((h): h is string => !!h))]}
        onSave={saveStyle}
        onClose={() => setStyling(false)}
      />
      {toast && (
        <View style={[styles.toast, { backgroundColor: t.text }]} accessibilityLiveRegion="polite">
          <Text style={{ color: t.bg, fontSize: 14 }}>{toast}</Text>
        </View>
      )}
    </View>
  );
}

/** The current one-time code, with a ring counting down to the next. */
function TotpField({ name, field, onCopy, onError, words }: { name: string; field: FieldInfo; onCopy: (code: string) => void; onError: (e: unknown) => void; words?: boolean }) {
  const t = useTheme();
  const [code, setCode] = useState<TotpCode>();
  const [left, setLeft] = useState(0);

  useEffect(() => {
    let current: TotpCode | undefined;
    let fetchedAt = 0;
    const refresh = () => {
      try {
        current = getVault().totp(name, field.def.id);
        fetchedAt = Date.now();
        setCode(current);
        setLeft(current.secondsLeft);
      } catch (e) {
        clearInterval(id);
        onError(e);
      }
    };
    refresh();
    const id = setInterval(() => {
      if (!current) return;
      const remaining = current.secondsLeft - Math.floor((Date.now() - fetchedAt) / 1000);
      if (remaining <= 0) refresh();
      else setLeft(remaining);
    }, 500);
    return () => clearInterval(id);
  }, [name, field.def.id, onError]);

  const digits = code?.code ?? '';
  const pretty = digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
  return (
    <>
      <Pressable style={{ flex: 1 }} onPress={() => code && onCopy(code.code)} accessibilityRole="button" accessibilityLabel={`One-time code ${digits}. Tap to copy.`}>
        <Text style={[styles.label, { color: t.muted }]}>{field.def.label}</Text>
        <Text style={[styles.code, { color: t.accent }]}>{pretty}</Text>
      </Pressable>
      {code && <TotpRing secondsLeft={left} period={code.period} />}
      {words
        ? <TextButton title="Copy" label="Copy one-time code" onPress={() => code && onCopy(code.code)} />
        : <IconButton name="copy" label="Copy one-time code" onPress={() => code && onCopy(code.code)} color={t.accent} />}
    </>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 16, paddingBottom: 48 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingVertical: 4 },
  paneBar: { flexDirection: 'row', alignItems: 'center', flexWrap: 'wrap', gap: 8 },
  title: { fontSize: 22, fontWeight: '700' },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  field: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16, paddingVertical: 12, minHeight: 64 },
  label: { fontSize: 13, marginBottom: 3 },
  value: { fontSize: 16 },
  masked: { letterSpacing: 2 },
  mono: { fontFamily: 'monospace', fontSize: 14 },
  code: { fontSize: 28, fontWeight: '600', letterSpacing: 2, fontVariant: ['tabular-nums'] },
  photoRow: { flexDirection: 'row', gap: 10 },
  photoSlot: { flex: 1, maxWidth: '50%', gap: 4 },
  photoCard: { aspectRatio: 85.6 / 54, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden', alignItems: 'center', justifyContent: 'center' },
  toast: { position: 'absolute', bottom: 150, alignSelf: 'center', paddingHorizontal: 16, paddingVertical: 10, borderRadius: 20 },
});

/** Photo fields by document: "Driver's license or ID (front)" and "(back)" share one row, titled
 *  "Driver's license or ID" (as on the desktop: photoRows in app/src/components/PhotoCard.tsx). */
function photoRows(fields: FieldInfo[]): { title: string; items: { field: FieldInfo; label: string }[] }[] {
  const rows: { title: string; items: { field: FieldInfo; label: string }[] }[] = [];
  for (const field of fields) {
    const m = /^(.*?)\s*\(([^)]+)\)$/.exec(field.def.label);
    const title = m ? m[1] : field.def.label;
    const label = m ? m[2].charAt(0).toUpperCase() + m[2].slice(1) : 'Photo';
    const row = rows.find((r) => r.title === title);
    if (row) row.items.push({ field, label });
    else rows.push({ title, items: [{ field, label }] });
  }
  return rows;
}
