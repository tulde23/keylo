import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type ActivityEntry, type EarlierValue, type FieldInfo, type ItemStyle, type SecretDetail, type SecretVisibility, type TotpCode } from 'keylo-rn';
import React, { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { Image, Linking, Pressable, StyleSheet, Text, View } from 'react-native';

import { FormScroll } from '../FormScroll';
import PhotoViewer from '../PhotoViewer';

import { authenticate, copySecret, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Icon, IconButton, Row, SecretIcon, Segmented, SwitchRow, TextButton, TotpRing, type IconName } from '../ui';
import { sentence } from './ActivityScreen';
import { showAlert } from '../Dialog';
import StylePicker from '../StylePicker';
import FolderSheet, { type FolderRow } from '../FolderSheet';
import { MenuButton } from '../Menu';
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
  /** It moved to another folder: its new name, so the pane follows it. */
  onMoved?: (name: string) => void;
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
  /** Whether the vault syncs with a computer, where agents and the command line live. */
  const [withComputer, setWithComputer] = useState(false);
  /** The in-page title has scrolled away: the header shows it instead (never both at once). */
  const [titleGone, setTitleGone] = useState(false);
  /** A revealed photo open full screen. */
  const [viewing, setViewing] = useState<{ uri: string; title: string }>();
  /**
   * The desktop's tabs, minus Use (a terminal command builder, with no terminal here): Details is
   * what you came for; Rules holds who can use it; History its earlier passwords and activity.
   */
  const [tab, setTab] = useState<'details' | 'rules' | 'history'>('details');
  /** This secret's activity, newest first: loaded when History opens. */
  const [activity, setActivity] = useState<ActivityEntry[]>();
  useEffect(() => { setTab('details'); setActivity(undefined); }, [name]);
  useEffect(() => {
    if (tab !== 'history') return;
    try {
      const key = name.toLowerCase();
      setActivity(getVault().activity(2000, true).filter((e) => e.secrets.some((n) => n.toLowerCase() === key)));
    } catch {
      setActivity([]);
    }
  }, [tab, name, session.revision]);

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
      setWithComputer(syncsWithComputer());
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
      title: titleGone ? (detail?.summary.title ?? '') : '',
      headerRight: () => (
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 14 }}>
          <IconButton name={pinned ? 'unpin' : 'pin'} label={pinned ? 'Unpin' : 'Pin to the top of the list'} onPress={togglePin} color={pinned ? t.accent : t.muted} />
          <Pressable accessibilityRole="button" onPress={() => nav.navigate('Edit', { name })} hitSlop={10} style={{ minHeight: 44, justifyContent: 'center' }}>
            <Text style={{ color: t.accent, fontSize: 17 }}>Edit</Text>
          </Pressable>
        </View>
      ),
    });
  }, [nav, pane, detail, name, t.accent, t.muted, pinned, togglePin, titleGone]);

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

  // Move to folder… (the pane's … menu): every folder, with its count, to pick from.
  const [moveRows, setMoveRows] = useState<FolderRow[]>();
  const startMove = () => {
    try {
      const v = getVault();
      const list = v.list();
      const under = (f: string | undefined, p: string) => !!f && (f.toLowerCase() === p.toLowerCase() || f.toLowerCase().startsWith(`${p.toLowerCase()}/`));
      setMoveRows(v.folders().map((path) => ({ path, count: list.filter((x) => under(x.folder, path)).length })));
    } catch (e) {
      fail(e);
    }
  };
  const moveTo = (folder: string | undefined) => {
    setMoveRows(undefined);
    if ((folder ?? '').toLowerCase() === (detail?.summary.folder ?? '').toLowerCase()) return;
    try {
      getVault().moveSecrets([name], folder ?? '');
      session.changed();
      const leafName = name.split('/').pop() ?? name;
      const to = folder ? `${folder}/${leafName}` : leafName;
      if (pane) pane.onMoved?.(to);
      else nav.replace('Detail', { name: to });
    } catch (e) {
      fail(e);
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
  // Its custom fields, shown and copied like its type's fields: a hidden one like a password (its
  // value read by name only when revealed or copied), a plain one as text. Their names never clash
  // with the type's field ids, so they share the revealed values.
  const custom: FieldInfo[] = (detail.customFields ?? []).map((c) => ({
    def: { id: c.name, label: c.name, kind: c.hidden ? FieldKind.Password : FieldKind.Text, secret: c.hidden, options: [] },
    value: c.value,
    isSet: true,
  }));

  const fieldRow = (f: FieldInfo, i: number) => (
            <View key={f.def.id} style={[styles.field, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
              {f.def.kind === FieldKind.Totp ? (
                <TotpField name={name} field={f} onCopy={(code) => copy(f, code)} onError={fail} words={!!pane} />
              ) : (
                <>
                  <View style={{ flex: 1 }}>
                    <Text style={[styles.label, { color: t.muted }]}>{f.def.label}</Text>
                    <Text
                      selectable={!f.def.secret}
                      accessibilityLabel={f.def.secret && revealed[f.def.id] === undefined ? `${f.def.label}, hidden` : undefined}
                      style={[styles.value, { color: t.text }, f.def.secret && revealed[f.def.id] === undefined && styles.masked, f.def.kind === FieldKind.SecretText && styles.mono]}
                    >
                      {f.def.secret ? (revealed[f.def.id] ?? MASK) : f.value}
                    </Text>
                  </View>
                  {f.def.secret && act(revealed[f.def.id] !== undefined ? 'eyeOff' : 'eye', revealed[f.def.id] !== undefined ? 'Hide' : 'Show', revealed[f.def.id] !== undefined ? `Hide ${f.def.label}` : `Reveal ${f.def.label}`, () => toggle(f), t.muted)}
                  {f.def.kind === FieldKind.Url && !f.def.secret && !!webAddress(f.value) &&
                    act('external', 'Open', `Open ${webAddress(f.value)}`, () => void Linking.openURL(webAddress(f.value)!).catch(() => showAlert("Couldn't open it", 'No app on this device opens that address.')), t.accent)}
                  {act('copy', 'Copy', `Copy ${f.def.label}`, () => copy(f), t.accent)}
                </>
              )}
            </View>
  );

  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <FormScroll contentContainerStyle={styles.content} scrollEventThrottle={32}
        onScroll={pane ? undefined : (e) => {
          const gone = e.nativeEvent.contentOffset.y > 70;
          if (gone !== titleGone) setTitleGone(gone);
        }}>
        {/* As on the desktop: who it is first (icon, name, close), then a quiet row of actions. */}
        <View style={styles.head}>
          {/* The icon changes the look, with the palette badge that says so. */}
          <Pressable accessibilityRole="button" accessibilityLabel="Change its icon and color" onPress={() => setStyling(true)} hitSlop={6} testID="detail-style">
            <SecretIcon icon={s.icon} color={s.color} size={pane ? 48 : 56} />
            <View style={[styles.badge, { backgroundColor: t.surface, borderColor: t.border }]}><Icon name="palette" size={12} color={t.accent} /></View>
          </Pressable>
          <View style={{ flex: 1 }}>
            <Text style={[styles.title, { color: t.text }]} accessibilityRole="header" numberOfLines={2}>{s.title}</Text>
            <Text style={{ color: t.muted, fontSize: 14 }} numberOfLines={1}>{[s.typeName, s.folder].filter(Boolean).join('  ·  ')}</Text>
          </View>
          {pane && <IconButton name="close" label="Close details" onPress={pane.onClose} color={t.muted} />}
        </View>
        {pane && (
          <View style={styles.paneBar}>
            <TextButton title="Edit" icon="edit" onPress={() => nav.navigate('Edit', { name })} testID="pane-edit" />
            <View style={{ flex: 1 }} />
            <IconButton name={pinned ? 'unpin' : 'pin'} label={pinned ? 'Unpin' : 'Pin to the top of Secrets'} onPress={togglePin} color={pinned ? t.accent : t.muted} testID="pane-pin" />
            <MenuButton label="More actions" testID="pane-more" items={[
              { label: 'Move to folder…', icon: 'folder', onPress: startMove, testID: 'pane-move' },
              'separator',
              { label: 'Delete…', icon: 'trash', danger: true, onPress: remove, testID: 'pane-delete' },
            ]} />
          </View>
        )}

        <Segmented label="Secret" value={tab} onChange={setTab} tabs={!!pane}
          options={[{ value: 'details', label: 'Details' }, { value: 'rules', label: 'Rules' }, { value: 'history', label: 'History' }]} />

        {tab === 'details' && (<>
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {shown.length === 0 && custom.length === 0 && <Text style={{ color: t.muted, padding: 16 }}>No fields are filled in.</Text>}
          {shown.map(fieldRow)}
        </View>

        {custom.length > 0 && (
          <View style={{ gap: 6 }}>
            <Text style={[styles.label, { color: t.text, fontWeight: '600' }]} accessibilityRole="header">Custom fields</Text>
            <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]} testID="detail-custom-fields">
              {custom.map(fieldRow)}
            </View>
          </View>
        )}

        {photos.map((row) => (
          <View key={row.title} style={{ gap: 6 }}>
            <Text style={[styles.label, { color: t.text, fontWeight: '600' }]}>{row.title}</Text>
            {/* A front and back side by side, on one line. */}
            <View style={styles.photoRow}>
              {row.items.map(({ field, label }) => {
                const uri = revealed[field.def.id];
                return (
                  <View key={field.def.id} style={styles.photoSlot}>
                    <Pressable accessibilityRole="button" accessibilityLabel={uri ? `Open ${field.def.label} full screen` : `Show ${field.def.label}`}
                      onPress={() => (uri ? setViewing({ uri, title: field.def.label }) : toggle(field))}
                      style={[styles.photoCard, { borderColor: t.border, backgroundColor: uri ? '#111' : t.surface }]}>
                      {uri
                        ? <Image source={{ uri }} style={StyleSheet.absoluteFill} resizeMode="cover" />
                        : <Text style={{ color: t.accent, fontWeight: '600' }}>Show</Text>}
                    </Pressable>
                    {(!!label || !!uri) && (
                      <View style={{ flexDirection: 'row', alignItems: 'center' }}>
                        <Text style={{ flex: 1, color: t.muted, fontSize: 12, fontWeight: '600' }}>{label}</Text>
                        {uri && (
                          <Pressable accessibilityRole="button" accessibilityLabel={`Hide ${field.def.label}`} onPress={() => toggle(field)} hitSlop={8} style={{ minHeight: 32, justifyContent: 'center' }}>
                            <Text style={{ color: t.accent, fontSize: 13, fontWeight: '600' }}>Hide</Text>
                          </Pressable>
                        )}
                      </View>
                    )}
                  </View>
                );
              })}
            </View>
          </View>
        ))}

        </>)}

        {tab === 'history' && earlier.length > 0 && (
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

        {tab === 'history' && (
          <View style={{ gap: 6 }} testID="detail-activity">
            <Text style={[styles.label, { color: t.muted, marginLeft: 4 }]}>Activity</Text>
            <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
              {activity === undefined ? <Text style={{ color: t.muted, padding: 16 }}>Loading…</Text>
                : activity.length === 0 ? <Text style={{ color: t.muted, padding: 16 }}>Nothing yet. Uses and changes show here.</Text>
                : activity.slice(0, 40).map((e, i) => {
                  const { line, sub } = sentence(e);
                  return (
                    <View key={`${e.time}:${i}`} style={[styles.field, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
                      <View style={{ flex: 1 }}>
                        <Text style={{ color: t.text, fontSize: 15 }}>{line}</Text>
                        <Text style={{ color: t.muted, fontSize: 13 }}>{[...sub, dateLabel(new Date(e.time).getTime()), e.device ?? undefined].filter(Boolean).join('  ·  ')}</Text>
                      </View>
                    </View>
                  );
                })}
            </View>
            {!!activity && activity.length > 40 && <Text style={{ color: t.muted, fontSize: 13, marginLeft: 4 }}>Showing the newest 40 of {activity.length}. See them all in Settings → Activity.</Text>}
          </View>
        )}

        {tab === 'details' && (<>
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


        </>)}

        {/* Agents and the command line only exist on a computer: the choice shows once this vault
            syncs with one (or when it's already been made). */}
        {tab === 'rules' && !!access && (access.sites.length > 0 || access.commands.length > 0) && (
          <Group title="Its own rules" footer="Set in Keylo on your computer. Agents can only send it to these sites, and only these programs get it.">
            {access.sites.length > 0 && <Row first label="Sites" value={access.sites.join(', ')} />}
            {access.commands.length > 0 && <Row first={access.sites.length === 0} label="Commands" value={access.commands.join(', ')} />}
          </Group>
        )}
        {tab === 'rules' && !(access && (withComputer || access.choice === 'app')) && (
          <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 16 }]} testID="detail-rules-none">
            <Text style={{ color: t.text, fontSize: 15, lineHeight: 21 }}>
              Rules decide which AI agents, commands and websites can use this secret. They're set in Keylo on your computer, and show here once this vault syncs with one.
            </Text>
          </View>
        )}
        {tab === 'rules' && access && (withComputer || access.choice === 'app') && (
          <Group title="Who can use it"
            footer={access.locked ?? (access.appOnly
              ? `${access.reason ?? ''} Only the Keylo app shows it: on your computer and here. AI agents, the command line and servers can't use it.`.trim()
              : 'AI agents and the command line can use it too, within their access and the rules you set on your computer.')}>
            <SwitchRow first icon="shield" label="Keylo app only" testID="detail-app-only"
              value={access.appOnly} disabled={!!access.locked || changingAccess} onValueChange={(on) => void changeAccess(on)} />
          </Group>
        )}

        {tab === 'details' && (
        <Group title="Dates">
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
        )}
        {!pane && <Button title="Delete" kind="danger" onPress={remove} />}
      </FormScroll>
      <PhotoViewer uri={viewing?.uri} title={viewing?.title ?? ''} onClose={() => setViewing(undefined)} />
      <FolderSheet visible={!!moveRows} choosing folders={moveRows ?? []} total={0} current={detail?.summary.folder ?? undefined}
        onPick={moveTo} onClose={() => setMoveRows(undefined)} />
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
  badge: { position: 'absolute', right: -5, bottom: -5, width: 22, height: 22, borderRadius: 11, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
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
    // A lone photo has no caption: its title above says what it is.
    const label = m ? m[2].charAt(0).toUpperCase() + m[2].slice(1) : '';
    const row = rows.find((r) => r.title === title);
    if (row) row.items.push({ field, label });
    else rows.push({ title, items: [{ field, label }] });
  }
  return rows;
}

/** A field's first address, as a link a browser can open (https:// added when it has no scheme). */
function webAddress(value: string | undefined): string | undefined {
  const first = value?.split('\n').map((v) => v.trim()).find(Boolean);
  if (!first) return undefined;
  if (/^https?:\/\//i.test(first)) return first;
  if (/^[a-z][a-z0-9+.-]*:/i.test(first)) return undefined; // another kind of link (android://…): not a website
  return /^[^\s/]+\.[^\s/]+/.test(first) ? `https://${first}` : undefined;
}

/** Whether this vault syncs with a computer (Windows, macOS or Linux), where agents can use secrets.
 *  Syncing but with no device list to read (offline): assume it might. */
const COMPUTERS = /^(windows|macos|linux)/i;
function syncsWithComputer(): boolean {
  try {
    const sync = getVault().syncStatus();
    if (!sync) return false;
    if (sync.devices.length === 0) return true;
    return sync.devices.some((d) => !d.thisDevice && COMPUTERS.test(d.platform));
  } catch {
    return false;
  }
}
