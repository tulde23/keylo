import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { FieldKind, type FieldInfo, type SecretDetail, type TotpCode } from 'keylo-rn';
import React, { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { copySecret, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, IconButton, SecretIcon, TotpRing } from '../ui';

const MASK = '••••••••••';

export default function DetailScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Detail'>>();
  const { name } = useRoute<RouteProp<Routes, 'Detail'>>().params;
  const session = useSession();
  const [detail, setDetail] = useState<SecretDetail>();
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [toast, setToast] = useState<string>();

  const fail = useCallback(
    (e: unknown) => {
      if (isLockedError(e)) session.lock();
      else Alert.alert('Keylo', errorText(e));
    },
    [session],
  );

  useEffect(() => {
    try {
      setDetail(getVault().secret(name));
    } catch (e) {
      fail(e);
    }
  }, [name, fail, session.revision]);

  useLayoutEffect(() => {
    nav.setOptions({
      title: detail?.summary.title ?? '',
      headerRight: () => (
        <Pressable accessibilityRole="button" onPress={() => nav.navigate('Edit', { name })} hitSlop={10}>
          <Text style={{ color: t.accent, fontSize: 17 }}>Edit</Text>
        </Pressable>
      ),
    });
  }, [nav, detail, name, t.accent]);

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

  const remove = () =>
    Alert.alert(`Delete "${detail?.summary.title}"?`, 'It is removed from this phone. This can’t be undone.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: () => {
          try {
            getVault().delete_(name);
            session.changed();
            nav.goBack();
          } catch (e) {
            fail(e);
          }
        },
      },
    ]);

  if (!detail) return <View style={{ flex: 1, backgroundColor: t.bg }} />;
  const s = detail.summary;
  const shown = detail.fields.filter((f) => f.isSet);

  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <ScrollView contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
        <View style={styles.head}>
          <SecretIcon icon={s.icon} color={s.color} size={56} />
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
                <TotpField name={name} field={f} onCopy={(code) => copy(f, code)} onError={fail} />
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
                  {f.def.secret && <IconButton name={revealed[f.def.id] !== undefined ? 'eyeOff' : 'eye'} label={revealed[f.def.id] !== undefined ? `Hide ${f.def.label}` : `Reveal ${f.def.label}`} onPress={() => toggle(f)} color={t.muted} />}
                  <IconButton name="copy" label={`Copy ${f.def.label}`} onPress={() => copy(f)} color={t.accent} />
                </>
              )}
            </View>
          ))}
        </View>

        {!!detail.notes && (
          <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 16 }]}>
            <Text style={[styles.label, { color: t.muted }]}>Notes</Text>
            <Text style={[styles.value, { color: t.text }]} selectable>
              {detail.notes}
            </Text>
          </View>
        )}

        <Text style={{ color: t.muted, fontSize: 13, textAlign: 'center' }}>Updated {new Date(Number(s.updatedMs)).toLocaleString()}</Text>
        <Button title="Delete" kind="danger" onPress={remove} />
      </ScrollView>
      {toast && (
        <View style={[styles.toast, { backgroundColor: t.text }]} accessibilityLiveRegion="polite">
          <Text style={{ color: t.bg, fontSize: 14 }}>{toast}</Text>
        </View>
      )}
    </View>
  );
}

/** The current one-time code, with a ring counting down to the next. */
function TotpField({ name, field, onCopy, onError }: { name: string; field: FieldInfo; onCopy: (code: string) => void; onError: (e: unknown) => void }) {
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
      <IconButton name="copy" label="Copy one-time code" onPress={() => code && onCopy(code.code)} color={t.accent} />
    </>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 16, paddingBottom: 48 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingVertical: 4 },
  title: { fontSize: 22, fontWeight: '700' },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  field: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16, paddingVertical: 12, minHeight: 64 },
  label: { fontSize: 13, marginBottom: 3 },
  value: { fontSize: 16 },
  masked: { letterSpacing: 2 },
  mono: { fontFamily: 'monospace', fontSize: 14 },
  code: { fontSize: 28, fontWeight: '600', letterSpacing: 2, fontVariant: ['tabular-nums'] },
  toast: { position: 'absolute', bottom: 150, alignSelf: 'center', paddingHorizontal: 16, paddingVertical: 10, borderRadius: 20 },
});
