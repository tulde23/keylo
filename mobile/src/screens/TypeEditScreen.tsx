/**
 * Make or change one of your own secret types (its name, icon, color and fields), or change a
 * built-in type's icon and color. The same checks as Keylo on your computer (TypesSection.tsx).
 */
import { useNavigation, usePreventRemove, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type SecretType, type TypeFieldDraft } from 'keylo-rn';
import React, { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

import { errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import SelectRow from '../SelectRow';
import StylePicker from '../StylePicker';
import { Button, Group, Icon, IconButton, Para, SecretIcon } from '../ui';
import { DialogHost, showAlert } from '../Dialog';

const KINDS: { value: FieldKind; label: string; help: string }[] = [
  { value: FieldKind.Text, label: 'Text', help: 'Shows without unlocking and can be searched.' },
  { value: FieldKind.Username, label: 'Username', help: 'The account name. One per type.' },
  { value: FieldKind.Url, label: 'Web address', help: 'Shows without unlocking. AutoFill matches it.' },
  { value: FieldKind.Number, label: 'Number', help: 'Shows without unlocking.' },
  { value: FieldKind.Password, label: 'Password', help: 'Secret, one line.' },
  { value: FieldKind.SecretText, label: 'Secret text', help: 'Secret, several lines (keys, certificates).' },
  { value: FieldKind.Totp, label: 'One-time code', help: 'A two-factor setup key. Keylo shows its current code.' },
  { value: FieldKind.Image, label: 'Photo', help: 'Secret. Name a front and back "Card (front)" and "Card (back)" to show them side by side.' },
];

const isSecret = (k: FieldKind) => k === FieldKind.Password || k === FieldKind.SecretText || k === FieldKind.Totp || k === FieldKind.Image;

export default function TypeEditScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'TypeEdit'>>();
  const id = useRoute<RouteProp<Routes, 'TypeEdit'>>().params?.id;
  const session = useSession();

  const type: SecretType | undefined = useMemo(() => (id ? getVault().types().find((x) => x.id === id) : undefined), [id]);
  const builtIn = !!type && !type.custom;
  const inUse = useMemo(() => (type?.custom ? getVault().typeUseCount(type.id) : 0), [type]);

  const [name, setName] = useState(type?.name ?? '');
  const [icon, setIcon] = useState<string | undefined>(type ? type.icon : 'Apps24');
  const [color, setColor] = useState<string | undefined>(type?.color);
  const [fields, setFields] = useState<TypeFieldDraft[]>(() =>
    type?.fields.map((f) => ({ id: f.id, label: f.label, kind: f.kind, options: f.options })) ?? [
      { id: '', label: 'Username', kind: FieldKind.Username, options: [] },
      { id: '', label: 'Password', kind: FieldKind.Password, options: [] },
    ]);
  const [styling, setStyling] = useState(false);
  const [busy, setBusy] = useState(false);
  // Unsaved changes: leaving (Cancel, Back, a swipe down) asks first. Saving or deleting leaves freely.
  const snapshot = JSON.stringify([name, icon, color, fields]);
  const opened = useRef(snapshot);
  const leaving = useRef(false);
  const dirty = snapshot !== opened.current;
  usePreventRemove(dirty, ({ data }) => {
    // Saved or deleted: nothing to lose.
    if (leaving.current) {
      nav.dispatch(data.action);
      return;
    }
    showAlert('Discard changes?', 'Your changes to this type aren’t saved.', [
      { text: 'Keep editing', style: 'cancel' },
      { text: 'Discard', style: 'destructive', onPress: () => nav.dispatch(data.action) },
    ]);
  });
  const leave = () => {
    leaving.current = true;
    nav.goBack();
  };

  // The same checks Keylo makes when saving, shown before you try.
  const problem = builtIn ? undefined
    : !name.trim() ? 'Give the type a name.'
    : fields.length === 0 ? 'Add at least one field.'
    : !fields.some((f) => isSecret(f.kind)) ? 'Add at least one secret field, like a password.'
    : fields.filter((f) => f.kind === FieldKind.Username).length > 1 ? 'Only one field can be the username.'
    : fields.some((f) => !f.label.trim()) ? 'Every field needs a label.'
    : undefined;
  const mainIndex = fields.findIndex((f) => isSecret(f.kind) && f.kind !== FieldKind.Image);

  const fail = (title: string, e: unknown) => {
    if (isLockedError(e)) session.lock();
    else showAlert(title, errorText(e));
  };

  const save = () => {
    if (problem) {
      showAlert("Can't save yet", problem);
      return;
    }
    setBusy(true);
    try {
      getVault().saveType(type?.id, { name: name.trim(), icon, color, fields: fields.map((f) => ({ ...f, label: f.label.trim() })) });
      session.changed();
      leave();
    } catch (e) {
      fail("Couldn't save", e);
    } finally {
      setBusy(false);
    }
  };

  const remove = () => {
    if (!type) return;
    if (inUse > 0) {
      showAlert(`Can't delete ${type.name}`, inUse === 1 ? '1 secret uses it. Change its type, or delete it, first.' : `${inUse} secrets use it. Change their type, or delete them, first.`);
      return;
    }
    showAlert(`Delete ${type.name}?`, 'No secrets use it. This can’t be undone.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: () => {
          try {
            getVault().deleteType(type.id);
            session.changed();
            leave();
          } catch (e) {
            fail("Couldn't delete it", e);
          }
        },
      },
    ]);
  };

  useLayoutEffect(() => {
    nav.setOptions({
      title: !type ? 'New type' : builtIn ? type.name : `Edit ${type.name}`,
      headerLeft: () => (
        <Pressable accessibilityRole="button" onPress={() => nav.goBack()} hitSlop={10} style={{ marginRight: Platform.OS === 'android' ? 20 : 0, minHeight: 44, justifyContent: 'center' }}>
          <Text style={{ color: t.accent, fontSize: 17 }}>Cancel</Text>
        </Pressable>
      ),
      headerRight: () => (
        <Pressable testID="type-save" accessibilityRole="button" disabled={busy} onPress={save} hitSlop={10} style={{ minHeight: 44, justifyContent: 'center' }}>
          <Text style={{ color: t.accent, fontSize: 17, fontWeight: '600' }}>{type ? 'Save' : 'Add'}</Text>
        </Pressable>
      ),
    });
  });

  const update = (i: number, change: Partial<TypeFieldDraft>) => setFields((list) => list.map((f, j) => (j === i ? { ...f, ...change } : f)));
  const move = (i: number, by: number) =>
    setFields((list) => {
      const next = [...list];
      [next[i], next[i + by]] = [next[i + by], next[i]];
      return next;
    });

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];

  return (
    <KeyboardAvoidingView style={{ flex: 1, backgroundColor: 'transparent' }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <ScrollView contentInsetAdjustmentBehavior="automatic" keyboardShouldPersistTaps="handled" contentContainerStyle={styles.content}>
        <Pressable accessibilityRole="button" accessibilityLabel="Change the icon and color" onPress={() => setStyling(true)} style={styles.head}>
          <SecretIcon icon={icon} color={color} size={56} />
          <Text style={{ color: t.accent, fontSize: 15 }}>Change icon and color</Text>
        </Pressable>

        {builtIn ? (
          <Para>Built-in types keep their fields: {type!.fields.map((f) => f.label).join(', ')}.</Para>
        ) : (
          <>
            <Text style={[styles.section, { color: t.muted }]}>Name</Text>
            <TextInput testID="type-name" style={input} value={name} onChangeText={setName} placeholder="Wi-Fi network, Library card…" placeholderTextColor={t.muted} autoCapitalize="sentences" />

            <Text style={[styles.section, { color: t.muted }]}>Fields</Text>
            {inUse > 0 && (
              <Para small>{inUse === 1 ? '1 secret uses' : `${inUse} secrets use`} this type. Renaming a field keeps its data. Removing one hides it.</Para>
            )}
            {fields.map((f, i) => (
              <View key={i} style={[styles.field, { backgroundColor: t.surface, borderColor: t.border }]}>
                <View style={styles.fieldTop}>
                  <TextInput style={[input, { flex: 1 }]} value={f.label} onChangeText={(v) => update(i, { label: v })} placeholder="Label" placeholderTextColor={t.muted}
                    accessibilityLabel={`Field ${i + 1} label`} />
                  <IconButton name="arrowUp" label="Move up" color={i === 0 ? t.border : t.muted} onPress={() => i > 0 && move(i, -1)} />
                  <IconButton name="arrowDown" label="Move down" color={i === fields.length - 1 ? t.border : t.muted} onPress={() => i < fields.length - 1 && move(i, 1)} />
                  <IconButton name="trash" label={`Remove ${f.label || 'this field'}`} color={t.danger} onPress={() => setFields((l) => l.filter((_, j) => j !== i))} />
                </View>
                <View style={[styles.kind, { borderColor: t.border }]}>
                  <SelectRow first label="Kind" value={f.kind} options={KINDS.map((k) => ({ value: k.value, label: k.label }))} onChange={(k) => update(i, { kind: k })} />
                </View>
                {f.kind === FieldKind.Text ? (
                  <TextInput style={input} value={f.options.join(', ')} placeholder="Suggestions, with commas (optional)" placeholderTextColor={t.muted}
                    onChangeText={(v) => update(i, { options: v ? v.split(',').map((o) => o.trimStart()) : [] })} accessibilityLabel="Suggestions" />
                ) : (
                  <View style={styles.help}>
                    {isSecret(f.kind) && <Icon name="lock" size={14} color={t.muted} />}
                    <Text style={{ color: t.muted, fontSize: 13, flex: 1 }}>
                      {KINDS.find((k) => k.value === f.kind)?.help}{i === mainIndex ? ' The main value: copied and used first.' : ''}
                    </Text>
                  </View>
                )}
              </View>
            ))}
            <Button title="Add field" icon="add" kind="secondary" style={{ marginTop: 4 }}
              onPress={() => setFields((l) => [...l, { id: '', label: `Field ${l.length + 1}`, kind: FieldKind.Text, options: [] }])} />
            {problem && <Para small danger>{problem}</Para>}
          </>
        )}

        {type?.custom && (
          <Group>
            <Pressable accessibilityRole="button" onPress={remove} testID="type-delete"
              style={({ pressed }) => [styles.deleteRow, pressed && { backgroundColor: t.accentSoft }]}>
              <Icon name="trash" size={20} color={t.danger} />
              <Text style={{ color: t.danger, fontSize: 16 }}>Delete this type</Text>
            </Pressable>
          </Group>
        )}
      </ScrollView>
      <StylePicker
        visible={styling}
        title={`Icon and color for ${name.trim() || 'this type'}`}
        icon={icon}
        color={color}
        fallbackIcon={builtIn ? undefined : 'Apps24'}
        note={builtIn ? 'Default is Keylo’s own icon for this type.' : 'Secrets of this type show it, unless their folder or the secret has its own.'}
        onSave={(i, c) => {
          setIcon(i);
          setColor(c);
          setStyling(false);
        }}
        onClose={() => setStyling(false)}
      />
      {/* Shown as a sheet: on iPhone, dialogs from the app's root can't show over it. */}
      <DialogHost />
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 8, paddingBottom: 48 },
  head: { alignItems: 'center', gap: 8, paddingVertical: 8 },
  section: { fontSize: 13, marginTop: 12, marginBottom: 2 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
  field: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 10, gap: 8 },
  fieldTop: { flexDirection: 'row', alignItems: 'center', gap: 2 },
  kind: { borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  help: { flexDirection: 'row', alignItems: 'flex-start', gap: 6, paddingHorizontal: 4 },
  deleteRow: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, minHeight: 50 },
});
