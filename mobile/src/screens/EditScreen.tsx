import { useNavigation, usePreventRemove, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type CustomFieldRecord, type FieldDef } from 'keylo-rn';
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, Image, Platform, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import KeyloAutofill from '../../modules/keylo-autofill';
import { FormScroll } from '../FormScroll';

import { Generator } from '../Generator';
import { goodMoment } from '../feedback';
import { errorText, getVault, isLockedError } from '../keylo';
import { takePhoto, type PhotoSource } from '../photos';
import type { Routes } from '../navigation';
import { useLayout } from '../layout';
import { useSession } from '../session';
import { useTheme } from '../theme';
import FolderField from '../FolderField';
import { PLAIN, TypeField, TypePicker } from '../TypePicker';
import { Icon, ThemedSwitch } from '../ui';
import { DialogHost, showAlert } from '../Dialog';
import { paint } from './BackupScreen';

export default function EditScreen() {
  const t = useTheme();
  const { wide } = useLayout();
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
  /** The password field the generator is filling, while it's open. */
  const [generating, setGenerating] = useState<string>();
  /** The form as it opened, to tell whether leaving would lose changes (set once it's loaded). */
  const opened = useRef<string | undefined>(editing ? undefined : snapshot('', '', params.folder ?? '', '', {}));
  /** The secret's name as it opened, for the title ("Edit netflix"). */
  const [title, setTitle] = useState('');
  /** Why the name can't be saved, shown under the field. */
  const [nameError, setNameError] = useState<string>();
  const nameInput = useRef<TextInput>(null);
  /** Its custom fields (a typed secret's extra fields), in order. */
  const [custom, setCustom] = useState<CustomRow[]>([]);
  /** The custom fields as they opened, to tell whether they changed. */
  const customOpened = useRef(customSnapshot([]));

  useEffect(() => {
    if (!editing) return;
    try {
      const d = getVault().secret(editing);
      setTypeId(d.summary.typeId ?? '');
      setName(d.summary.title);
      setTitle(d.summary.title);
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
      const rows = (d.customFields ?? []).map((c) => ({
        key: nextKey++, name: c.name, value: c.value ?? '', hidden: c.hidden,
        // A hidden one comes without its value: left blank, it keeps the stored one.
        original: c.hidden ? c.name : undefined,
      }));
      setCustom(rows);
      customOpened.current = customSnapshot(rows);
      opened.current = snapshot(d.summary.typeId ?? '', d.summary.title, d.summary.folder ?? '', d.notes ?? '', v);
    } catch (e) {
      showAlert('Keylo', errorText(e));
    }
  }, [editing]);

  const type = (typeId && types.find((x) => x.id === typeId)) || PLAIN;

  // One save at a time: the button is disabled and shows a spinner from the first tap.
  const saving = useRef(false);
  const save = async () => {
    if (saving.current) return;
    const fields = new Map<string, string>();
    for (const f of type.fields) {
      const v = values[f.id];
      // A photo is sent only when it changed: a new picture, or "" to remove it.
      if (f.kind === FieldKind.Image) {
        if (v !== undefined) fields.set(f.id, v);
        continue;
      }
      // Editing: a blank secret field keeps its value; a non-secret field is always sent (so it can be cleared).
      if (f.secret ? !!v : v !== undefined || !editing) fields.set(f.id, f.kind === FieldKind.Url && !f.secret ? withHttps(v ?? '') : v ?? '');
    }
    // Custom fields (a typed secret only): the whole list. A hidden one left blank keeps its stored
    // value; renamed, that value is read first under its old name.
    let customFields: CustomFieldRecord[] | undefined;
    if (type.id) {
      try {
        customFields = custom
          .filter((c) => c.name.trim() !== '' || c.value !== '')
          .map((c) => {
            const name = c.name.trim();
            if (c.value === '' && c.original !== undefined && editing) {
              if (name.toLowerCase() === c.original.toLowerCase()) return { name, value: undefined, hidden: c.hidden };
              return { name, value: getVault().fieldValue(editing, c.original), hidden: c.hidden };
            }
            return { name, value: c.value, hidden: c.hidden };
          });
      } catch (e) {
        showAlert("Couldn't save", errorText(e));
        return;
      }
      if (!editing && customFields.length === 0) customFields = undefined;
    }
    const input = { name: name.trim(), folder: folder.trim() || undefined, typeId: type.id || undefined, fields, notes: notes.trim() || undefined, customFields };
    if (!input.name) {
      setNameError('Give it a name.');
      nameInput.current?.focus();
      return;
    }
    saving.current = true;
    setBusy(true);
    // Let the spinner show before the save (it can take a moment), so the tap is seen to work.
    await paint();
    let saved;
    try {
      saved = editing ? getVault().update(editing, input) : getVault().add(input);
    } catch (e) {
      saving.current = false;
      setBusy(false);
      if (isLockedError(e)) session.lock();
      else showAlert("Couldn't save", errorText(e));
      return;
    }
    // Leave the editor once, for the secret's details: never another editor on top. The button
    // stays disabled while the screen goes.
    if (editing && saved.name === editing) {
      nav.goBack();
    } else if (wide) {
      // A tablet: back to the page it came from (Secrets or Folders), with the new or renamed
      // secret open in its details there: the way back stays as it was.
      const routes = nav.getState().routes;
      if (routes[routes.length - 2]?.name === 'Folders') nav.popTo('Folders', { open: saved.name });
      else nav.popTo('List', { open: saved.name });
    } else if (editing) {
      nav.popToTop();
      nav.navigate('Detail', { name: saved.name });
    } else {
      nav.replace('Detail', { name: saved.name });
    }
    session.changed();
    void goodMoment();
  };
  const saveRef = useRef(save);
  saveRef.current = save;

  // Leaving with unsaved changes (Cancel, Android's back, a swipe) asks first. Saving leaves freely.
  const dirty = opened.current !== undefined && (opened.current !== snapshot(typeId, name, folder, notes, values) || customOpened.current !== customSnapshot(custom));
  // The phone's own password manager (Google's on Android, Apple's Passwords on iOS) offers to save
  // a password whenever a password field that still holds text leaves the screen. Keylo is the
  // password manager, so before the screen goes the fields are emptied (on screen only: what's saved
  // is already saved) and Android's autofill session is dropped.
  const holdsPassword = type.fields.some((f) => f.kind === FieldKind.Password && !!values[f.id]) || custom.some((c) => c.hidden && !!c.value);
  const [leaving, setLeaving] = useState(false);
  usePreventRemove(!leaving && (dirty || holdsPassword || busy), ({ data }) => {
    const go = () => {
      setLeaving(true);
      try {
        KeyloAutofill?.cancelSession?.();
      } catch {
        // Older native module: the blank fields alone keep the save prompt away.
      }
      void paint().then(() => nav.dispatch(data.action));
    };
    if (!dirty || saving.current) return go();
    showAlert('Discard changes?', 'Your changes to this secret aren\u2019t saved.', [
      { text: 'Keep editing', style: 'cancel' },
      { text: 'Discard', style: 'destructive', onPress: go },
    ]);
  });

  useLayoutEffect(() => {
    nav.setOptions({
      title: editing ? (title ? `Edit ${title}` : 'Edit') : 'New secret',
      headerLeft: () => (
        <Pressable accessibilityRole="button" accessibilityState={{ disabled: busy }} disabled={busy} onPress={() => nav.goBack()} hitSlop={10}
          style={{ marginRight: Platform.OS === 'android' ? 20 : 0, minHeight: 44, justifyContent: 'center' }}>
          <Text style={{ color: t.accent, fontSize: 17 }}>Cancel</Text>
        </Pressable>
      ),
      headerRight: () => (
        <Pressable testID="save" accessibilityRole="button" accessibilityLabel="Save" accessibilityState={{ disabled: busy, busy }} disabled={busy}
          onPress={() => void saveRef.current()} hitSlop={10} style={{ minWidth: 44, minHeight: 44, alignItems: 'flex-end', justifyContent: 'center' }}>
          {busy ? <ActivityIndicator color={t.accent} /> : <Text style={{ color: t.accent, fontSize: 17, fontWeight: '600' }}>Save</Text>}
        </Pressable>
      ),
    });
  }, [nav, editing, title, busy, t.accent]);

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];

  return (
    // Keylo's own form is never offered to the phone's password manager, for filling or for saving:
    // every field says importantForAutofill="no" (React Native has no such switch for a whole view).
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <FormScroll contentContainerStyle={styles.content}>
        <Text style={[styles.section, { color: t.muted }]}>Type</Text>
        <TypeField value={type} onPress={() => setPicking(true)} />

        <Text style={[styles.section, { color: t.muted }]}>Name</Text>
        <TextInput testID="name" ref={nameInput} style={[input, !!nameError && { borderColor: t.danger, borderWidth: 1 }]} value={name}
          onChangeText={(v) => {
            setName(v);
            if (nameError && v.trim()) setNameError(undefined);
          }}
          placeholder="GitHub" placeholderTextColor={t.muted} autoCapitalize="sentences"
          importantForAutofill="no" autoComplete="off" textContentType="none"
          accessibilityLabel="Name" accessibilityHint={nameError} />
        {!!nameError && <Text style={{ color: t.danger, fontSize: 13, marginTop: 4 }} accessibilityLiveRegion="polite" accessibilityRole="alert">{nameError}</Text>}
        <Text style={[styles.section, { color: t.muted }]}>Folder</Text>
        <FolderField value={folder} onChange={setFolder} />

        {/* Values are kept by field id, so switching type keeps the ones the new type also has. */}
        {type.fields.filter((f) => f.kind !== FieldKind.Image).map((f) => (
          <Field key={`${type.id}:${f.id}`} def={f} value={values[f.id] ?? ''} blank={leaving} wasSet={!!editing && !!isSet[f.id]} secretName={editing} onChange={(v) => setValues({ ...values, [f.id]: v })}
            onGenerate={f.kind === FieldKind.Password && canGenerate(type.id, f.id) ? () => setGenerating(f.id) : undefined} />
        ))}
        {photoRows(type.fields.filter((f) => f.kind === FieldKind.Image)).map((row) => (
          <View key={row.title}>
            <Text style={[styles.section, { color: t.muted }]}>{row.title}</Text>
            <View style={{ flexDirection: 'row', gap: 10 }}>
              {row.items.map(({ field, label }) => (
                <PhotoInput key={`${type.id}:${field.id}`} label={label} secretName={editing} def={field}
                  value={values[field.id]} wasSet={!!editing && !!isSet[field.id]}
                  onChange={(v) => setValues({ ...values, [field.id]: v })} />
              ))}
            </View>
          </View>
        ))}

        {!!type.id ? (
          <CustomFields rows={custom} onChange={setCustom} secretName={editing} blank={leaving} />
        ) : (
          // A plain secret holds one value and can't have custom fields. A new one becomes a secure
          // note, its value carried over; a saved one's value isn't loaded here, so changing its
          // type means entering the value again (as for any type change on the phone).
          <PlainCustomFields
            canConvert={!editing}
            onConvert={() => {
              const { value, ...rest } = values;
              setValues(value ? { ...rest, note: value } : rest);
              setTypeId('note');
              setCustom([...custom, { key: nextKey++, name: '', value: '', hidden: false }]);
            }}
          />
        )}

        <Text style={[styles.section, { color: t.muted }]}>Notes</Text>
        <TextInput style={[input, { minHeight: 88, textAlignVertical: 'top' }]} value={notes} onChangeText={setNotes} multiline placeholder="Optional" placeholderTextColor={t.muted}
          importantForAutofill="no" autoComplete="off" textContentType="none" accessibilityLabel="Notes" accessibilityHint="Optional" />
      </FormScroll>
      <TypePicker
        visible={picking}
        // Passkeys come from signing up on a website or app, never by hand.
        types={types.filter((x) => x.id !== 'passkey' || x.id === type.id)}
        selected={type.id}
        onSelect={(x) => {
          setTypeId(x.id);
          setPicking(false);
        }}
        onClose={() => setPicking(false)}
      />
      <Generator
        visible={!!generating}
        onClose={() => setGenerating(undefined)}
        onUse={(v) => {
          if (generating) setValues({ ...values, [generating]: v });
          setGenerating(undefined);
        }}
      />
      {/* Shown as a sheet: on iPhone, dialogs from the app's root can't show over it. */}
      <DialogHost />
    </View>
  );
}

/** A custom field as the editor holds it. `original`: a stored hidden field's name, whose value
 *  wasn't read (left blank, it's kept). */
type CustomRow = { key: number; name: string; value: string; hidden: boolean; original?: string };
// Generate is for secrets you choose, like a password. Not for ones someone else issues: a card's
// number, security code and PIN, a bank account's numbers, an API key's secret, a token.
const ISSUED: Record<string, string[] | "all"> = { credit_card: "all", bank_account: "all", api_key: ["secret"], jwt: ["token", "refresh_token"] };
const canGenerate = (typeId: string, fieldId: string) => {
  const issued = ISSUED[typeId];
  return !(issued === "all" || issued?.includes(fieldId));
};

let nextKey = 1;

function customSnapshot(rows: CustomRow[]): string {
  return JSON.stringify(rows.filter((r) => r.name.trim() || r.value).map((r) => [r.name.trim(), r.value, r.hidden]));
}

/** A typed secret's custom fields: each a name, a value and whether it's hidden (masked, like a
 *  password); remove one, or add another. Keylo checks the names when it saves. */
function PlainCustomFields({ canConvert, onConvert }: { canConvert: boolean; onConvert: () => void }) {
  const t = useTheme();
  return (
    <View>
      <Text style={[styles.section, { color: t.muted }]}>Custom fields</Text>
      <Text style={{ color: t.muted, fontSize: 13, marginBottom: 6 }}>
        {canConvert
          ? 'A plain secret holds one value. To add fields like a member number or a security answer, make it a secure note. Its value comes along.'
          : "A plain secret holds one value. To add fields, change its Type above, then enter its value again."}
      </Text>
      {canConvert && (
        <View style={styles.fieldActions}>
          <Pressable testID="plain-to-note" accessibilityRole="button" onPress={onConvert} hitSlop={6} style={styles.fieldAction}>
            <Icon name="add" size={16} color={t.accent} />
            <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>Make it a secure note and add a field</Text>
          </Pressable>
        </View>
      )}
    </View>
  );
}

function CustomFields({ rows, onChange, secretName, blank }: { rows: CustomRow[]; onChange: (rows: CustomRow[]) => void; secretName?: string; blank?: boolean }) {
  const t = useTheme();
  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  const update = (key: number, change: Partial<CustomRow>) => onChange(rows.map((r) => (r.key === key ? { ...r, ...change } : r)));
  return (
    <View>
      <Text style={[styles.section, { color: t.muted }]}>Custom fields</Text>
      {rows.map((r, i) => (
        <CustomFieldRow key={r.key} row={r} index={i} input={input} secretName={secretName} blank={blank}
          onChange={(change) => update(r.key, change)} onRemove={() => onChange(rows.filter((x) => x.key !== r.key))} />
      ))}
      <View style={styles.fieldActions}>
        <Pressable testID="add-custom-field" accessibilityRole="button" onPress={() => onChange([...rows, { key: nextKey++, name: '', value: '', hidden: false }])} hitSlop={6} style={styles.fieldAction}>
          <Icon name="add" size={16} color={t.accent} />
          <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>Add field</Text>
        </Pressable>
      </View>
    </View>
  );
}

function CustomFieldRow({ row, index, input, secretName, blank, onChange, onRemove }: {
  row: CustomRow; index: number; input: object[]; secretName?: string; blank?: boolean; onChange: (change: Partial<CustomRow>) => void; onRemove: () => void;
}) {
  const t = useTheme();
  const [shown, setShown] = useState(false);
  /** A stored hidden value, read only when asked for (Show current). */
  const [current, setCurrent] = useState<string>();
  const label = row.name.trim() || `Custom field ${index + 1}`;
  const showCurrent = () => {
    if (current !== undefined) return setCurrent(undefined);
    if (!secretName || row.original === undefined) return;
    try {
      setCurrent(getVault().fieldValue(secretName, row.original));
    } catch (e) {
      showAlert("Couldn't show it", errorText(e));
    }
  };
  const kept = row.original !== undefined && row.value === '';
  return (
    <View style={[styles.customRow, { borderColor: t.border }]} testID={`custom-field-${index}`}>
      <View style={styles.urlRow}>
        <TextInput testID={`custom-name-${index}`} style={[input, { flex: 1 }]} value={row.name} onChangeText={(v) => onChange({ name: v })}
          placeholder="Field name" placeholderTextColor={t.muted} autoCapitalize="sentences" autoCorrect={false}
          importantForAutofill="no" autoComplete="off" textContentType="none" accessibilityLabel={`Name of ${label}`} />
        <Pressable accessibilityRole="button" accessibilityLabel={`Remove ${label}`} hitSlop={8} onPress={onRemove} testID={`custom-remove-${index}`}>
          <Icon name="trash" size={18} color={t.muted} />
        </Pressable>
      </View>
      <TextInput testID={`custom-value-${index}`} style={input} value={blank && row.hidden ? '' : row.value} onChangeText={(v) => onChange({ value: v })}
        placeholder={kept ? 'Unchanged' : 'Value'} placeholderTextColor={t.muted}
        secureTextEntry={row.hidden && !shown} autoCapitalize="none" autoCorrect={false} spellCheck={false}
        keyboardType={row.hidden ? 'default' : Platform.OS === 'android' ? 'visible-password' : 'default'}
        importantForAutofill="no" autoComplete="off" textContentType="none"
        accessibilityLabel={`Value of ${label}`} accessibilityHint={kept ? 'Leave blank to keep the current one' : undefined} />
      {kept && current !== undefined && (
        <Text selectable style={[styles.current, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]} accessibilityLabel={`Current value of ${label}: ${current}`}>
          {current || '(empty)'}
        </Text>
      )}
      <View style={styles.fieldActions}>
        <View style={styles.fieldAction}>
          <Text style={{ color: t.text, fontSize: 15 }}>Hidden</Text>
          <ThemedSwitch value={row.hidden} onValueChange={(on) => onChange({ hidden: on })} accessibilityLabel={`Hide ${label}, like a password`} testID={`custom-hidden-${index}`} />
        </View>
        {row.hidden && !!row.value && (
          <Pressable accessibilityRole="button" onPress={() => setShown(!shown)} hitSlop={6} style={styles.fieldAction}>
            <Icon name={shown ? 'eyeOff' : 'eye'} size={16} color={t.muted} />
            <Text style={{ color: t.muted, fontSize: 15 }}>{shown ? 'Hide' : 'Show'}</Text>
          </Pressable>
        )}
        {kept && !!secretName && (
          <Pressable accessibilityRole="button" onPress={showCurrent} hitSlop={6} style={styles.fieldAction}>
            <Icon name={current !== undefined ? 'eyeOff' : 'eye'} size={16} color={t.muted} />
            <Text style={{ color: t.muted, fontSize: 15 }}>{current !== undefined ? 'Hide current' : 'Show current'}</Text>
          </Pressable>
        )}
      </View>
    </View>
  );
}

function Field({ def, value, blank, wasSet, secretName, onChange, onGenerate }: {
  def: FieldDef; value: string; blank?: boolean; wasSet: boolean; secretName?: string; onChange: (v: string) => void; onGenerate?: () => void;
}) {
  const t = useTheme();
  const [shown, setShown] = useState(false);
  /** The saved value of a secret field, read only when you ask to see it (Show current). */
  const [current, setCurrent] = useState<string>();
  const showCurrent = () => {
    if (current !== undefined) return setCurrent(undefined);
    if (!secretName) return;
    try {
      setCurrent(getVault().fieldValue(secretName, def.id) ?? '');
    } catch (e) {
      showAlert("Couldn't show it", errorText(e));
    }
  };
  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  const placeholder = wasSet
    ? 'Unchanged'
    : def.kind === FieldKind.Totp
      ? 'otpauth:// link or setup key'
      : def.kind === FieldKind.Url
        ? 'https://'
        : '';
  if (def.kind === FieldKind.Url && !def.secret) {
    // Several addresses, one per line: a login used on more than one site or sign-in page.
    const rows = value === '' ? [''] : value.split('\n');
    const setRows = (next: string[]) => onChange(next.join('\n'));
    return (
      <View>
        <Text style={[styles.section, { color: t.muted }]}>{rows.length > 1 ? `${def.label}s` : def.label}</Text>
        {rows.map((r, i) => (
          <View key={i} style={styles.urlRow}>
            <TextInput
              testID={i === 0 ? `field-${def.id}` : `field-${def.id}-${i + 1}`}
              style={[input, { flex: 1 }]}
              value={r}
              onChangeText={(v) => setRows(rows.map((x, j) => (j === i ? v : x)))}
              placeholder="https://"
              placeholderTextColor={t.muted}
              autoCapitalize="none"
              autoCorrect={false}
              spellCheck={false}
              autoFocus={i > 0 && i === rows.length - 1 && r === ''}
              keyboardType="url"
              textContentType="none"
              importantForAutofill="no"
              accessibilityLabel={i === 0 ? def.label : `${def.label} ${i + 1}`}
            />
            {rows.length > 1 && (
              <Pressable accessibilityRole="button" accessibilityLabel={`Remove ${r.trim() || 'this address'}`} hitSlop={8}
                onPress={() => setRows(rows.filter((_, j) => j !== i))}>
                <Icon name="close" size={18} color={t.muted} />
              </Pressable>
            )}
          </View>
        ))}
        {rows[rows.length - 1].trim() !== '' && (
          <View style={styles.fieldActions}>
            <Pressable testID={`add-${def.id}`} accessibilityRole="button" onPress={() => setRows([...rows, ''])} hitSlop={6} style={styles.fieldAction}>
              <Icon name="add" size={16} color={t.accent} />
              <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>Add another {def.label.toLowerCase()}</Text>
            </Pressable>
          </View>
        )}
      </View>
    );
  }
  return (
    <View>
      <Text style={[styles.section, { color: t.muted }]}>{def.label}</Text>
      {def.options.length > 0 ? (
        <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }} accessibilityRole="radiogroup" accessibilityLabel={def.label}>
          {def.options.map((o) => {
            const on = o === value;
            return (
              <Pressable key={o} accessibilityRole="radio" accessibilityState={{ checked: on }} accessibilityLabel={o}
                onPress={() => onChange(on ? '' : o)} style={[styles.chip, { backgroundColor: on ? t.accent : t.surface, borderColor: on ? t.accent : t.border }]}>
                <Text style={{ color: on ? t.onAccent : t.text }}>{o}</Text>
              </Pressable>
            );
          })}
        </View>
      ) : (
        <TextInput
          testID={`field-${def.id}`}
          style={[input, def.kind === FieldKind.SecretText && { minHeight: 96, textAlignVertical: 'top', fontFamily: 'monospace' }]}
          value={blank && def.kind === FieldKind.Password ? '' : value}
          onChangeText={onChange}
          placeholder={placeholder}
          placeholderTextColor={t.muted}
          secureTextEntry={def.kind === FieldKind.Password && !shown}
          multiline={def.kind === FieldKind.SecretText}
          autoCapitalize="none"
          autoCorrect={false}
          spellCheck={false}
          keyboardType={keyboardFor(def)}
          textContentType="none"
          importantForAutofill="no"
          autoComplete="off"
          accessibilityLabel={def.label}
          accessibilityHint={wasSet ? 'Leave blank to keep the current one' : undefined}
        />
      )}
      {def.secret && wasSet && !value && !blank && current !== undefined && (
        <Text selectable style={[styles.current, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]} accessibilityLabel={`Current ${def.label.toLowerCase()}: ${current}`}>
          {current || '(empty)'}
        </Text>
      )}
      {(onGenerate || (def.secret && wasSet && !!secretName && def.options.length === 0 && def.kind !== FieldKind.Image)) && (
        <View style={styles.fieldActions}>
          {onGenerate && (
            <Pressable testID={`generate-${def.id}`} accessibilityRole="button" onPress={onGenerate} hitSlop={6} style={styles.fieldAction}>
              <Icon name="dice" size={16} color={t.accent} />
              <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>Make a strong one</Text>
            </Pressable>
          )}
          {def.secret && wasSet && !value && !!secretName && (
            <Pressable testID={`current-${def.id}`} accessibilityRole="button" onPress={showCurrent} hitSlop={6} style={styles.fieldAction}>
              <Icon name={current !== undefined ? 'eyeOff' : 'eye'} size={16} color={t.muted} />
              <Text style={{ color: t.muted, fontSize: 15 }}>{current !== undefined ? 'Hide current' : 'Show current'}</Text>
            </Pressable>
          )}
          {!!value && onGenerate && (
            <Pressable accessibilityRole="button" onPress={() => setShown(!shown)} hitSlop={6} style={styles.fieldAction}>
              <Icon name={shown ? 'eyeOff' : 'eye'} size={16} color={t.muted} />
              <Text style={{ color: t.muted, fontSize: 15 }}>{shown ? 'Hide' : 'Show'}</Text>
            </Pressable>
          )}
        </View>
      )}
    </View>
  );
}

/** Words in a field's id or label that mean it holds a name a machine reads: never autocorrected. */
const IDENTIFIER = /user|login|account|email|e-mail|host|server|domain|ip_address|mac_address|endpoint|url|key|token|id$|_id|ssid|port|database|schema|region|bucket|tenant|client|iban|routing|number/i;

/**
 * The keyboard for a field. Usernames, hosts, keys and IDs get one that never autocorrects:
 * Android's keyboards ignore "no suggestions" on a plain text field ("tomsmith" became "to Smith"),
 * so there it's the visible-password keyboard, which they never correct.
 */
function keyboardFor(def: FieldDef): 'default' | 'url' | 'number-pad' | 'email-address' | 'visible-password' {
  if (def.kind === FieldKind.Url) return 'url';
  if (def.kind === FieldKind.Number) return 'number-pad';
  if (def.kind !== FieldKind.Username && def.kind !== FieldKind.Text) return 'default';
  if (/e-?mail/i.test(`${def.id} ${def.label}`)) return 'email-address';
  if (def.kind === FieldKind.Username || IDENTIFIER.test(`${def.id} ${def.label}`)) return Platform.OS === 'android' ? 'visible-password' : 'default';
  return 'default';
}

/**
 * A photo slot shaped like a card. Empty, it offers the camera or the phone's photos; filled, it
 * shows the picture with Replace and Remove. `value`: a new picture (data URL), "" once removed, or
 * undefined while unchanged (then a saved photo shows when tapped).
 */
function PhotoInput({ label, def, secretName, value, wasSet, onChange }: {
  label: string; def: FieldDef; secretName?: string; value: string | undefined; wasSet: boolean; onChange: (v: string) => void;
}) {
  const t = useTheme();
  const [saved, setSaved] = useState<string>();
  const [busy, setBusy] = useState(false);
  const has = value !== undefined ? value !== '' : wasSet;
  const uri = value || (value === undefined ? saved : undefined);

  const pick = async (source: PhotoSource) => {
    setBusy(true);
    try {
      const url = await takePhoto(source);
      if (url) onChange(url);
    } catch (e) {
      showAlert("Couldn't add the photo", errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const choose = () =>
    showAlert(def.label, undefined, [
      { text: 'Take a photo', onPress: () => void pick('camera') },
      { text: 'Choose from photos', onPress: () => void pick('library') },
      ...(has ? [{ text: 'Remove', style: 'destructive' as const, onPress: () => onChange('') }] : []),
      { text: 'Cancel', style: 'cancel' as const },
    ]);
  const press = () => {
    if (has && !uri && secretName) {
      try {
        setSaved(getVault().fieldValue(secretName, def.id));
      } catch (e) {
        showAlert('Keylo', errorText(e));
      }
      return;
    }
    choose();
  };

  return (
    <View style={{ flex: 1, maxWidth: '50%', gap: 4 }}>
      <Pressable testID={`photo-${def.id}`} accessibilityRole="button" accessibilityLabel={has ? `${def.label}: change` : `${def.label}: add a photo`}
        onPress={press} onLongPress={choose}
        style={[styles.photo, { borderColor: t.border, backgroundColor: uri ? '#111' : t.surface, borderStyle: has ? 'solid' : 'dashed' }]}>
        {uri ? <Image source={{ uri }} style={StyleSheet.absoluteFill} resizeMode="cover" /> : null}
        {busy ? <ActivityIndicator color={t.accent} /> : !uri && (
          <View style={{ alignItems: 'center', gap: 4 }}>
            <Icon name={has ? 'image' : 'camera'} size={22} color={t.accent} />
            <Text style={{ color: t.accent, fontWeight: '600', fontSize: 13 }}>{has ? 'Show' : 'Add photo'}</Text>
          </View>
        )}
      </Pressable>
      <View style={{ flexDirection: 'row', alignItems: 'center' }}>
        <Text style={{ flex: 1, color: t.muted, fontSize: 12, fontWeight: '600' }}>{label}</Text>
        {uri && <Pressable accessibilityRole="button" hitSlop={8} onPress={choose}><Text style={{ color: t.accent, fontSize: 13, fontWeight: '600' }}>Change</Text></Pressable>}
      </View>
    </View>
  );
}

/** Photo fields by document: "… (front)" and "… (back)" share a row, as in DetailScreen. */
function photoRows(fields: FieldDef[]): { title: string; items: { field: FieldDef; label: string }[] }[] {
  const rows: { title: string; items: { field: FieldDef; label: string }[] }[] = [];
  for (const field of fields) {
    const m = /^(.*?)\s*\(([^)]+)\)$/.exec(field.label);
    const title = m ? m[1] : field.label;
    const label = m ? m[2].charAt(0).toUpperCase() + m[2].slice(1) : 'Photo';
    const row = rows.find((r) => r.title === title);
    if (row) row.items.push({ field, label });
    else rows.push({ title, items: [{ field, label }] });
  }
  return rows;
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 6, paddingBottom: 48 },
  section: { fontSize: 13, marginTop: 12, marginBottom: 6 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
  fieldActions: { flexDirection: 'row', flexWrap: 'wrap', columnGap: 20, paddingHorizontal: 2 },
  current: { marginTop: 8, borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16, fontFamily: 'monospace' },
  urlRow: { flexDirection: 'row', alignItems: 'center', gap: 10, marginBottom: 8 },
  fieldAction: { flexDirection: 'row', alignItems: 'center', gap: 6, minHeight: 44 },
  customRow: { borderTopWidth: StyleSheet.hairlineWidth, paddingTop: 10, marginBottom: 6, gap: 8 },
  photo: { aspectRatio: 85.6 / 54, borderRadius: 10, borderWidth: 1, overflow: 'hidden', alignItems: 'center', justifyContent: 'center' },
  chip: { paddingHorizontal: 16, minHeight: 44, paddingVertical: 8, borderRadius: 22, alignItems: 'center', justifyContent: 'center', borderWidth: StyleSheet.hairlineWidth },
});

/** A form's contents, compared to tell whether anything changed. Empty values count as unset. */
function snapshot(typeId: string, name: string, folder: string, notes: string, values: Record<string, string>): string {
  const kept = Object.entries(values).filter(([, v]) => v !== '').sort(([a], [b]) => a.localeCompare(b));
  return JSON.stringify([typeId, name.trim(), folder.trim(), notes.trim(), kept]);
}

/** Hosts on your own network: a router, a printer, a local tool. */
const LOCAL_HOST = /^(localhost|\[.*\]|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)|\.(local|lan|home|internal|home\.arpa)$/i;

/** A website typed without its scheme ("netflix.com") gets https:// when saved, line by line. Addresses
 *  that have one (http://, https://, androidapp://, mailto:), addresses on your own network and text
 *  that isn't an address stay as typed. */
function withHttps(value: string): string {
  return value.split('\n').map((line) => {
    const a = line.trim();
    if (!a || /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(a)) return line; // empty, or already has a scheme ("host:8080" doesn't count)
    const m = /^(\[[0-9a-f:]+\]|[^\s/:@]+\.[^\s/:@]+|localhost)(:\d+)?(\/\S*)?$/i.exec(a);
    // Something on your own network (a router, a local tool) may only answer on http://: leave it as typed.
    return m && !LOCAL_HOST.test(m[1]) ? `https://${a}` : line;
  }).join('\n');
}
