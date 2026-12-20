/**
 * One Doctor group, opened: why Keylo matched them, the secrets side by side, which one to keep,
 * whose username or password it gets ("Use this"), a preview of the result, and renaming. The
 * desktop's Doctor dialog (app/src/components/DoctorTab.tsx, GroupPanel), so nobody relearns it:
 * a table on a tablet, one card per secret on a phone.
 */
import type { DoctorGroup, DoctorMergePreview } from 'keylo-rn';
import React, { useEffect, useState } from 'react';
import { ActivityIndicator, Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

import { FormScroll } from './FormScroll';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { errorText, getVault } from './keylo';
import { useLayout } from './layout';
import { useTheme } from './theme';
import { Icon, IconButton, SecretIcon, SheetHeader, TextButton } from './ui';

export type Choices = Record<string, string>;

const TAG: Record<string, string> = { same: 'Exact duplicate', newer: 'Same login', linkCopy: 'Copy of a link', apart: 'Look alike' };

/**
 * Also opened from the list's Select mode for secrets the person picked (`picked`): then there's
 * nothing to dismiss or rename, only combine or cancel.
 */
export default function DoctorGroupSheet({ group: g, busy, onClose, onCombine, onDismiss, onRename, onRenameOne, picked: chosenByYou }: {
  group: DoctorGroup | undefined;
  busy: boolean;
  onClose: () => void;
  onCombine: (keeper: string, others: string[], choices: Choices) => void;
  onDismiss?: () => void;
  onRename?: () => void;
  /** Renames one secret; true when it worked (the group is then scanned again). */
  onRenameOne?: (from: string, to: string) => Promise<boolean>;
  picked?: boolean;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const { wide } = useLayout();
  const [keeper, setKeeper] = useState('');
  const [choices, setChoices] = useState<Choices>({});
  const [asSame, setAsSame] = useState(false);
  const [editing, setEditing] = useState<string>();
  const [draft, setDraft] = useState('');
  const [preview, setPreview] = useState<DoctorMergePreview>();
  const [previewError, setPreviewError] = useState('');
  const [previewing, setPreviewing] = useState(false);

  // A new group (or the same one scanned again after a rename) starts fresh.
  const gid = g?.id;
  useEffect(() => {
    setKeeper(g?.keeper ?? '');
    setAsSame(false);
    setEditing(undefined);
  }, [gid]); // eslint-disable-line react-hooks/exhaustive-deps
  // Picks and a preview are for one keeper: choosing another clears them.
  useEffect(() => setChoices({}), [keeper, gid]);
  useEffect(() => {
    setPreview(undefined);
    setPreviewError('');
  }, [keeper, choices, gid]);

  if (!g) return null;
  const apart = g.section === 'apart' && !asSame;
  const others = g.members.filter((m) => m.name !== keeper).map((m) => m.name);
  const otherText = others.length === 1 ? others[0] : `${others.slice(0, -1).join(', ')} and ${others[others.length - 1]}`;
  const valueDiffers = g.rows.some((r) => (r.label === 'Password' || r.label === 'Value') && r.differs);
  const keeperIsLink = g.members.find((m) => m.name === keeper)?.linked ?? false;
  const picked: Choices = Object.fromEntries(Object.entries(choices).filter(([, from]) => from !== keeper));
  const plan = apart
    ? [...g.renames.map((r) => `Rename ${r.from} to ${r.to}.`), 'Mark them as different, so this check and imports leave them alone.']
    : [
        `Keep ${keeper}. ${otherText} ${others.length === 1 ? 'is' : 'are'} deleted.`,
        ...(valueDiffers && !keeperIsLink ? [`The older password is kept in ${keeper}’s history.`] : []),
        ...(valueDiffers && keeperIsLink ? ['The saved copy is deleted; the link keeps reading the live value.'] : []),
        ...(!keeperIsLink ? ['Fields only the other has (like one-time codes) are copied over. Websites and notes add up.'] : []),
        `Agent, app and sync rules that named ${others.length === 1 ? 'it' : 'them'} now point to ${keeper}.`,
      ];
  const action = apart ? (g.renames.length === 2 ? 'Rename both' : 'Rename them') : keeperIsLink && g.kind === 'linkCopy' ? 'Use the link only' : `Combine into ${keeper}`;

  const showPreview = async () => {
    setPreviewing(true);
    setPreviewError('');
    try {
      setPreview(getVault().doctorMergePreview(keeper, others, new Map(Object.entries(picked))));
    } catch (e) {
      setPreviewError(errorText(e));
    } finally {
      setPreviewing(false);
    }
  };
  const saveName = async () => {
    const from = editing;
    const to = draft.trim();
    if (!from || !to || to === from) return setEditing(undefined);
    if (await onRenameOne?.(from, to)) setEditing(undefined);
  };

  /** A member's name, with Keep / Remove (when combining) and the rename pencil. */
  const nameCell = (name: string, linked: boolean) =>
    editing === name ? (
      <View style={{ gap: 6 }}>
        <TextInput value={draft} onChangeText={setDraft} autoFocus autoCapitalize="none" autoCorrect={false} editable={!busy}
          accessibilityLabel={`New name for ${name}`} onSubmitEditing={() => void saveName()} returnKeyType="done"
          style={[styles.input, { color: t.text, borderColor: t.border, backgroundColor: t.bg }]} />
        <View style={{ flexDirection: 'row', gap: 6 }}>
          <TextButton title="Save" primary onPress={() => void saveName()} />
          <TextButton title="Cancel" onPress={() => setEditing(undefined)} />
        </View>
      </View>
    ) : (
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}>
        {apart ? (
          <Text style={[styles.name, { color: t.text }]} numberOfLines={2}>{name}</Text>
        ) : (
          <Pressable accessibilityRole="radio" accessibilityState={{ checked: keeper === name }} accessibilityLabel={`Keep ${name}`}
            onPress={() => setKeeper(name)} style={{ flex: 1, flexDirection: 'row', alignItems: 'center', gap: 8, minHeight: 44 }}>
            <Icon name={keeper === name ? 'boxChecked' : 'box'} size={18} color={keeper === name ? t.accent : t.muted} />
            <View style={{ flex: 1 }}>
              <Text style={[styles.name, { color: t.text }]} numberOfLines={2}>{name}</Text>
              <Text style={{ color: keeper === name ? t.accent : t.muted, fontSize: 12, fontWeight: '600' }}>{keeper === name ? 'Keep' : 'Remove'}</Text>
            </View>
          </Pressable>
        )}
        {!linked && onRenameOne && <IconButton name="edit" label={`Rename ${name}`} color={t.muted} onPress={() => { setEditing(name); setDraft(name); }} />}
      </View>
    );

  /** A value, with Use this / Using when the kept secret can take it from any of them. */
  const valueCell = (field: string | undefined, name: string, value: string, label: string) => {
    const using = !!field && (choices[field] ?? keeper) === name;
    return (
      <View style={{ gap: 4 }}>
        <Text style={{ color: t.text, fontSize: 14 }} selectable>{value || '—'}</Text>
        {field && !apart && (
          <Pressable accessibilityRole="button" accessibilityState={{ selected: using }}
            accessibilityLabel={using ? `${keeper} gets this ${label.toLowerCase()}` : `Give ${keeper} this ${label.toLowerCase()}`}
            onPress={() => setChoices((c) => ({ ...c, [field]: name }))} hitSlop={6}
            style={[styles.use, { borderColor: using ? t.accent : t.border, backgroundColor: using ? t.accentSoft : 'transparent' }]}>
            {using && <Icon name="check" size={12} color={t.accent} />}
            <Text style={{ color: using ? t.accent : t.text, fontSize: 12, fontWeight: '600' }}>{using ? 'Using' : 'Use this'}</Text>
          </Pressable>
        )}
      </View>
    );
  };

  // A tablet: the desktop's table, members across. A phone: one card per member.
  const COL = 210;
  const pickable = (r: { field?: string }) => !!r.field && !apart;
  const same = g.rows.filter((r) => !r.differs && !pickable(r));
  const own = g.rows.filter((r) => r.differs || pickable(r));
  const compare = wide ? (
    <ScrollView horizontal contentContainerStyle={{ flexGrow: 1 }}>
      <View style={[styles.table, { borderColor: t.border, minWidth: 140 + COL * g.members.length }]}>
        <View style={[styles.tr, { backgroundColor: t.surface }]}>
          <View style={styles.th} />
          {g.members.map((m) => (
            <View key={m.name} style={[styles.td, { width: COL }]}>
              <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                <SecretIcon icon={m.icon} color={m.color} size={22} />
                <Text style={{ color: t.muted, fontSize: 12 }}>{m.typeName}</Text>
              </View>
              {nameCell(m.name, m.linked)}
            </View>
          ))}
        </View>
        {g.rows.map((r) => (
          <View key={r.label} style={[styles.tr, { borderTopColor: t.border }, r.differs && { backgroundColor: t.accentSoft }]}>
            <View style={styles.th}>
              <Text style={{ color: t.muted, fontSize: 13, fontWeight: '600' }}>{r.differs ? '● ' : ''}{r.label}</Text>
            </View>
            {r.values.map((v, i) => (
              <View key={i} style={[styles.td, { width: COL }]}>{valueCell(r.field, g.members[i]?.name ?? '', v, r.label)}</View>
            ))}
          </View>
        ))}
      </View>
    </ScrollView>
  ) : (
    <View style={{ gap: 10 }}>
      {/* What they share, once; each card then shows only what differs or can be picked. */}
      {same.length > 0 && (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {same.map((r, i) => (
            <View key={r.label} style={[styles.pRow, i === 0 && { borderTopWidth: 0 }, { borderTopColor: t.border }]}>
              <Text style={{ color: t.muted, fontSize: 13, fontWeight: '600', width: 120 }}>{r.label}</Text>
              <Text style={{ color: t.text, fontSize: 14, flex: 1 }} selectable>{r.values[0] || '—'}</Text>
            </View>
          ))}
        </View>
      )}
      {g.members.map((m, i) => (
        <View key={m.name} style={[styles.card, { backgroundColor: t.surface, borderColor: keeper === m.name && !apart ? t.accent : t.border }]}>
          <View style={{ padding: 12, gap: 6 }}>
            <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
              <SecretIcon icon={m.icon} color={m.color} size={22} />
              <Text style={{ color: t.muted, fontSize: 12 }}>{m.typeName}</Text>
            </View>
            {nameCell(m.name, m.linked)}
          </View>
          {own.map((r) => (
            <View key={r.label} style={[styles.cardRow, { borderTopColor: t.border }, r.differs && { backgroundColor: t.accentSoft }]}>
              <Text style={{ color: t.muted, fontSize: 12, fontWeight: '600' }}>{r.differs ? '● ' : ''}{r.label}</Text>
              {valueCell(r.field, m.name, r.values[i] ?? '', r.label)}
            </View>
          ))}
        </View>
      ))}
    </View>
  );

  const label = (s: string) => <Text style={[styles.label, { color: t.muted }]}>{s}</Text>;
  const body = (
    // The rename field opens with the keyboard: the form scroll keeps it above it (a Modal doesn't resize).
    <FormScroll inModal contentInsetAdjustmentBehavior="never" contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}>
      <Text style={[styles.chip, { color: t.accent, backgroundColor: t.accentSoft }]}>{chosenByYou ? 'Chosen by you' : TAG[g.kind] ?? g.section}</Text>
      <View style={{ gap: 4 }}>
        {label('Why Keylo matched them')}
        <Text style={{ color: t.text, fontSize: 14, lineHeight: 20 }}>{g.detail || g.why}</Text>
      </View>
      <View style={{ gap: 6 }}>
        {label('Side by side')}
        {!wide && same.length > 0 && <Text style={{ color: t.muted, fontSize: 13 }}>The same in all of them:</Text>}
        {compare}
        <Text style={{ color: t.muted, fontSize: 12, lineHeight: 17 }}>
          ● Differs · Values stay hidden: Keylo compares them without showing them.
          {!apart && g.rows.some((r) => r.field) ? ' Use this picks whose value the one you keep gets; a password it replaces is kept in its earlier passwords.' : ''}
        </Text>
      </View>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 14, gap: 8 }]}>
        {label(apart ? 'What Keylo suggests' : 'If you combine them')}
        {plan.map((p) => <Text key={p} style={{ color: t.text, fontSize: 14, lineHeight: 20 }}>•  {p}</Text>)}
        <View style={styles.actions}>
          <TextButton title={busy ? 'Working…' : action} primary
            onPress={() => { if (busy) return; if (apart) { if (g.renames.length) onRename?.(); } else onCombine(keeper, others, picked); }} testID="doctor-act" />
          {!apart && (
            <TextButton title={previewing ? 'Working it out…' : preview ? 'Hide preview' : 'Preview'} icon="eye"
              onPress={() => (preview ? setPreview(undefined) : void showPreview())} testID="doctor-preview" />
          )}
          {g.section === 'apart' && (
            <TextButton title={asSame ? 'Back to renaming' : 'They’re one account: combine'} onPress={() => setAsSame(!asSame)} />
          )}
          {onDismiss
            ? <TextButton title={apart || asSame ? 'Leave as is' : 'Not duplicates'} onPress={onDismiss} />
            : <TextButton title="Cancel" onPress={onClose} />}
        </View>
        {previewing && <ActivityIndicator color={t.accent} />}
        {!!previewError && <Text style={{ color: t.danger, fontSize: 13 }}>{previewError}</Text>}
        {preview && <PreviewView p={preview} />}
      </View>
    </FormScroll>
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <SheetHeader title={g.members.map((m) => m.title).join(' · ')} onClose={onClose} style={{ paddingHorizontal: 12 }} />
    </View>
  );
  if (Platform.OS === 'ios' || !wide) {
    return (
      <Modal visible animationType="slide" presentationStyle={Platform.OS === 'ios' ? 'pageSheet' : undefined} onRequestClose={onClose}>
        <View style={{ flex: 1, backgroundColor: t.bg, paddingTop: Platform.OS === 'ios' ? 0 : insets.top }}>{header}{body}</View>
      </Modal>
    );
  }
  // An Android tablet: a wide dialog over the screen, as on the desktop.
  return (
    <Modal visible transparent animationType="fade" statusBarTranslucent onRequestClose={onClose}>
      <View style={styles.scrim}>
        <View style={[styles.dialog, { backgroundColor: t.bg, borderColor: t.border }]}>{header}{body}</View>
      </View>
    </Modal>
  );
}

/** What combining would leave: the kept secret's fields afterwards (secret ones never shown). */
function PreviewView({ p }: { p: DoctorMergePreview }) {
  const t = useTheme();
  const row = (key: string, label: string, value: React.ReactNode, changed?: boolean) => (
    <View key={key} style={[styles.pRow, { borderTopColor: t.border }, changed && { backgroundColor: t.accentSoft }]}>
      <Text style={{ color: t.muted, fontSize: 13, fontWeight: '600', width: 120 }}>{changed ? '● ' : ''}{label}</Text>
      <View style={{ flex: 1 }}>{typeof value === 'string' ? <Text style={{ color: t.text, fontSize: 14 }}>{value}</Text> : value}</View>
    </View>
  );
  const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
  return (
    <View style={{ gap: 6, marginTop: 4 }} accessibilityLabel="Preview of the result" testID="doctor-preview-result">
      <Text style={[styles.label, { color: t.muted }]}>{p.keeper} afterwards</Text>
      <View style={[styles.card, { borderColor: t.border }]}>
        {p.fields.map((f) =>
          row(f.label, f.label, f.secret
            ? <Text style={{ color: t.muted, fontSize: 14 }}>Hidden{f.changed ? ' · added from the other' : ''}</Text>
            : <View>{(f.value ?? '').split('\n').map((line, i) => <Text key={i} style={{ color: t.text, fontSize: 14 }} selectable>{line}</Text>)}</View>,
          f.changed))}
        {!!p.notes && row('notes', 'Notes', p.notes, p.copied.includes('Notes'))}
        {p.earlierFrom.length > 0 && row('earlier', 'Earlier passwords', `${plural(p.earlierFrom.length, 'password')} kept, from ${[...new Set(p.earlierFrom)].join(', ')}`, true)}
        {p.siteRules.length > 0 && row('sites', 'Site rules', p.siteRules.join(', '))}
        {p.commandRules.length > 0 && row('commands', 'Command rules', p.commandRules.join(', '))}
        {p.appOnly && row('access', 'Access', 'Keylo app only')}
      </View>
      <Text style={{ color: t.muted, fontSize: 12 }}>● Changes · Deleted: {p.removed.join(', ')}</Text>
      {p.warnings.map((w) => <Text key={w} style={{ color: t.danger, fontSize: 13 }}>{w}</Text>)}
    </View>
  );
}

const styles = StyleSheet.create({
  header: { borderBottomWidth: StyleSheet.hairlineWidth, paddingBottom: 4 },
  content: { padding: 20, gap: 18 },
  // Sentence case, as every heading in the app.
  label: { fontSize: 13, fontWeight: '600' },
  chip: { alignSelf: 'flex-start', fontSize: 12, fontWeight: '700', paddingHorizontal: 8, paddingVertical: 3, borderRadius: 6, overflow: 'hidden' },
  table: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 12, overflow: 'hidden', flexGrow: 1 },
  tr: { flexDirection: 'row', borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: 'transparent' },
  th: { width: 140, padding: 10, justifyContent: 'center' },
  td: { padding: 10, flexGrow: 1 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  cardRow: { paddingHorizontal: 12, paddingVertical: 8, gap: 4, borderTopWidth: StyleSheet.hairlineWidth },
  name: { fontSize: 15, fontWeight: '600' },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, fontSize: 15 },
  use: { alignSelf: 'flex-start', flexDirection: 'row', alignItems: 'center', gap: 4, borderWidth: 1, borderRadius: 6, paddingHorizontal: 10, minHeight: 36 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 4 },
  pRow: { flexDirection: 'row', gap: 10, paddingHorizontal: 12, paddingVertical: 8, borderTopWidth: StyleSheet.hairlineWidth },
  scrim: { flex: 1, backgroundColor: 'rgba(0,0,0,0.45)', alignItems: 'center', justifyContent: 'center', padding: 32 },
  dialog: { width: '100%', maxWidth: 1100, maxHeight: '100%', flexShrink: 1, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
});
