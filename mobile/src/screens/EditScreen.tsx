import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type FieldDef } from 'keylo-rn';
import React, { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { Alert, KeyboardAvoidingView, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

import { errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { PLAIN, TypeField, TypePicker } from '../TypePicker';

export default function EditScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Edit'>>();
  const params = useRoute<RouteProp<Routes, 'Edit'>>().params ?? {};
  const editing = params.name;
  const session = useSession();

  /** Keylo's types and the user's own, from the core (the same catalog as the desktop app). */
  const types = useMemo(() => getVault().types(), []);

  // New secrets start untyped (one value); choosing a type switches the form to its fields.
  const [typeId, setTypeId] = useState('');
  const [picking, setPicking] = useState(false);
  const [name, setName] = useState('');
  const [folder, setFolder] = useState(params.folder ?? '');
  const [notes, setNotes] = useState('');
  const [values, setValues] = useState<Record<string, string>>({});
  /** Secret fields already set on the secret being edited (left blank: unchanged). */
  const [isSet, setIsSet] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!editing) return;
    try {
      const d = getVault().secret(editing);
      setTypeId(d.summary.typeId ?? '');
      setName(d.summary.title);
      setFolder(d.summary.folder ?? '');
      setNotes(d.notes ?? '');
      const v: Record<string, string> = {};
      const set: Record<string, boolean> = {};
      for (const f of d.fields) {
        if (f.def.secret) set[f.def.id] = f.isSet;
        else if (f.value) v[f.def.id] = f.value;
      }
      setValues(v);
      setIsSet(set);
    } catch (e) {
      Alert.alert('Keylo', errorText(e));
    }
  }, [editing]);

  const type = (typeId && types.find((x) => x.id === typeId)) || PLAIN;

  const save = () => {
    const fields = new Map<string, string>();
    for (const f of type.fields) {
      const v = values[f.id];
      // Editing: a blank secret field keeps its value; a non-secret field is always sent (so it can be cleared).
      if (f.secret ? !!v : v !== undefined || !editing) fields.set(f.id, v ?? '');
    }
    const input = { name: name.trim(), folder: folder.trim() || undefined, typeId: type.id || undefined, fields, notes: notes.trim() || undefined };
    if (!input.name) {
      Alert.alert('Keylo', 'Give it a name.');
      return;
    }
    setBusy(true);
    try {
      const saved = editing ? getVault().update(editing, input) : getVault().add(input);
      session.changed();
      if (editing && saved.name !== editing) {
        nav.popToTop();
        nav.navigate('Detail', { name: saved.name });
      } else if (editing) {
        nav.goBack();
      } else {
        nav.replace('Detail', { name: saved.name });
      }
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else Alert.alert("Couldn't save", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  useLayoutEffect(() => {
    nav.setOptions({
      title: editing ? 'Edit' : 'New secret',
      headerLeft: () => (
        <Pressable accessibilityRole="button" onPress={() => nav.goBack()} hitSlop={10} style={{ marginRight: Platform.OS === 'android' ? 20 : 0 }}>
          <Text style={{ color: t.accent, fontSize: 17 }}>Cancel</Text>
        </Pressable>
      ),
      headerRight: () => (
        <Pressable testID="save" accessibilityRole="button" disabled={busy} onPress={save} hitSlop={10}>
          <Text style={{ color: t.accent, fontSize: 17, fontWeight: '600' }}>Save</Text>
        </Pressable>
      ),
    });
  });

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];

  return (
    <KeyboardAvoidingView style={{ flex: 1, backgroundColor: t.bg }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <ScrollView contentInsetAdjustmentBehavior="automatic" keyboardShouldPersistTaps="handled" contentContainerStyle={styles.content}>
        <Text style={[styles.section, { color: t.muted }]}>Type</Text>
        <TypeField value={type} onPress={() => setPicking(true)} />

        <Text style={[styles.section, { color: t.muted }]}>Name</Text>
        <TextInput testID="name" style={input} value={name} onChangeText={setName} placeholder="GitHub" placeholderTextColor={t.muted} autoCapitalize="sentences" />
        <Text style={[styles.section, { color: t.muted }]}>Folder</Text>
        <TextInput testID="folder" style={input} value={folder} onChangeText={setFolder} placeholder="work/dev (optional)" placeholderTextColor={t.muted} autoCapitalize="none" autoCorrect={false} />

        {/* Values are kept by field id, so switching type keeps the ones the new type also has. */}
        {type.fields.some((f) => f.kind === FieldKind.Image) && (
          <Text style={{ color: t.muted, fontSize: 13 }}>Add or change photos in Keylo on your computer.</Text>
        )}
        {type.fields.filter((f) => f.kind !== FieldKind.Image).map((f) => (
          <Field key={`${type.id}:${f.id}`} def={f} value={values[f.id] ?? ''} wasSet={!!editing && !!isSet[f.id]} onChange={(v) => setValues({ ...values, [f.id]: v })} />
        ))}

        <Text style={[styles.section, { color: t.muted }]}>Notes</Text>
        <TextInput style={[input, { minHeight: 88, textAlignVertical: 'top' }]} value={notes} onChangeText={setNotes} multiline placeholder="Optional" placeholderTextColor={t.muted} />
      </ScrollView>
      <TypePicker
        visible={picking}
        types={types}
        selected={type.id}
        onSelect={(x) => {
          setTypeId(x.id);
          setPicking(false);
        }}
        onClose={() => setPicking(false)}
      />
    </KeyboardAvoidingView>
  );
}

function Field({ def, value, wasSet, onChange }: { def: FieldDef; value: string; wasSet: boolean; onChange: (v: string) => void }) {
  const t = useTheme();
  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  const placeholder = wasSet
    ? 'Unchanged'
    : def.kind === FieldKind.Totp
      ? 'otpauth:// link or setup key'
      : def.kind === FieldKind.Url
        ? 'https://'
        : '';
  return (
    <View>
      <Text style={[styles.section, { color: t.muted }]}>{def.label}</Text>
      {def.options.length > 0 ? (
        <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }}>
          {def.options.map((o) => {
            const on = o === value;
            return (
              <Pressable key={o} onPress={() => onChange(on ? '' : o)} style={[styles.chip, { backgroundColor: on ? t.accent : t.surface, borderColor: on ? t.accent : t.border }]}>
                <Text style={{ color: on ? t.onAccent : t.text }}>{o}</Text>
              </Pressable>
            );
          })}
        </View>
      ) : (
        <TextInput
          testID={`field-${def.id}`}
          style={[input, def.kind === FieldKind.SecretText && { minHeight: 96, textAlignVertical: 'top', fontFamily: 'monospace' }]}
          value={value}
          onChangeText={onChange}
          placeholder={placeholder}
          placeholderTextColor={t.muted}
          secureTextEntry={def.kind === FieldKind.Password}
          multiline={def.kind === FieldKind.SecretText}
          autoCapitalize="none"
          autoCorrect={false}
          keyboardType={def.kind === FieldKind.Url ? 'url' : def.kind === FieldKind.Number ? 'number-pad' : 'default'}
          textContentType="none"
          importantForAutofill="no"
        />
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 6, paddingBottom: 48 },
  section: { fontSize: 13, marginTop: 12, marginBottom: 6 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
  chip: { paddingHorizontal: 14, height: 34, borderRadius: 17, alignItems: 'center', justifyContent: 'center', borderWidth: StyleSheet.hairlineWidth },
});
