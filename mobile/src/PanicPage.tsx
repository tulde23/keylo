/**
 * Security → Panic button, as on the desktop (PanicTab) but for what a phone or tablet has: say
 * what was exposed, then change the passwords that matter most, in order, and check them off.
 * Cutting off agents' keys and replacing the vault key are the computer's steps, so this page
 * points there instead. Lock now is here for a device you're worried about.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { PanicKind, PanicPlanView } from 'keylo-rn';
import React, { useEffect, useMemo, useState } from 'react';
import { Linking, Modal, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

import { FormScroll } from './FormScroll';
import { useLayout } from './layout';

import { showAlert } from './Dialog';
import { authenticate, errorText, getVault, isLockedError } from './keylo';
import type { Routes } from './navigation';
import { useSession } from './session';
import { useTheme } from './theme';
import { Icon, TextButton, type IconName } from './ui';

type Choice = 'email' | 'password' | 'device' | 'vault';
const CHOICES: { id: Choice; label: string; hint: string; icon: IconName; reach: string }[] = [
  { id: 'email', label: 'An email account', hint: 'Someone may be able to reset your other passwords through it.', icon: 'mail', reach: 'Every account it can reset' },
  { id: 'password', label: 'One password', hint: "It leaked, or you typed it somewhere you shouldn't have.", icon: 'key', reach: 'Every login that uses it' },
  { id: 'device', label: 'A phone or computer', hint: "Lost, stolen, or running something you don't trust.", icon: 'device', reach: "That device's access" },
  { id: 'vault', label: 'My whole Keylo vault', hint: 'A copy of your vault, or a backup and its password, may be out there.', icon: 'vault', reach: 'Everything in Keylo' },
];

export function PanicPage() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const [plan, setPlan] = useState<PanicPlanView | null>(null);
  const [preview, setPreview] = useState<PanicPlanView | null>(null);
  const [choice, setChoice] = useState<Choice>('email');
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [kinds, setKinds] = useState<PanicKind[]>([]);
  const [picking, setPicking] = useState<string>();

  const fail = (e: unknown) => (isLockedError(e) ? session.lock() : showAlert('Panic button', errorText(e)));
  useEffect(() => {
    try {
      setPlan(getVault().panicPlan() ?? null);
      setKinds(getVault().panicKinds());
    } catch (e) {
      fail(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const emails = useMemo(() => {
    try { return getVault().panicEmails(); } catch { return []; }
  }, []);
  const names = useMemo(() => {
    try { return getVault().list().map((s) => s.name); } catch { return []; }
  }, []);
  const needsValue = choice === 'email' || choice === 'password';
  const ready = !needsValue || value.trim() !== '';
  const suggestions = (choice === 'email' ? emails : choice === 'password' ? names : [])
    .filter((x) => x.toLowerCase().includes(value.trim().toLowerCase()) && x !== value.trim()).slice(0, 6);

  // Both compare passwords (in memory), so they ask for your fingerprint or face, as Doctor does.
  const run = async (what: 'preview' | 'start') => {
    if (!ready) return;
    const auth = await authenticate(what === 'start' ? 'Start the panic plan' : 'Preview the panic plan');
    if (!auth.ok) return;
    setBusy(true);
    try {
      const v = needsValue ? value.trim() : undefined;
      if (what === 'start') {
        setPlan(getVault().panicStart(choice, v));
        setPreview(null);
      } else {
        setPreview(getVault().panicPreview(choice, v));
      }
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const mark = (name: string, done: boolean) => {
    setPlan((p) => p && {
      ...p,
      accounts: p.accounts.map((a) => (a.name === name ? { ...a, done } : a)),
      keys: p.keys.map((k) => (k.name === name ? { ...k, done } : k)),
      done: p.done + (done ? 1 : -1),
    });
    try { getVault().panicMark(name, done); } catch (e) { fail(e); }
  };
  const setKind = (name: string, kind: string | undefined) => {
    setPicking(undefined);
    try {
      getVault().panicSetKind(name, kind);
      if (plan) setPlan(getVault().panicPlan() ?? null);
      if (preview) setPreview(getVault().panicPreview(preview.exposure, preview.value ?? undefined));
    } catch (e) {
      fail(e);
    }
  };
  const finish = () => showAlert("You're done?", "The plan and its checkmarks are cleared. Make a new backup now, so an old one isn't your only copy.", [
    { text: 'Not yet', style: 'cancel' },
    { text: "I'm done", onPress: () => { try { getVault().panicFinish(); setPlan(null); } catch (e) { fail(e); } } },
  ]);
  const open = (name: string) => nav.navigate('Detail', { name });

  const card = [styles.card, { backgroundColor: t.surface, borderColor: t.border }];
  const { wide } = useLayout();
  // The computer's steps (agents' keys, a new vault key) only matter when this vault syncs with one.
  const synced = useMemo(() => {
    try { return !!getVault().syncStatus(); } catch { return false; }
  }, []);
  const exposedWords = plan && (plan.exposure === 'email' ? `the email account ${plan.value}` : plan.exposure === 'password' ? `the password of ${plan.value}` : plan.exposure === 'device' ? 'a phone or computer' : 'your whole vault');

  return (
    <FormScroll contentContainerStyle={[styles.content, !wide && { padding: 16 }]}>
      <Text style={{ color: t.muted, fontSize: 15, lineHeight: 21 }}>
        Think an account, a device or your vault was exposed? Change the passwords that matter most, in order.
      </Text>

      {!plan ? (
        <>
          <View style={[card, { gap: 14 }]}>
            <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>What do you think was exposed?</Text>
            <View accessibilityRole="radiogroup" style={[styles.choices, !wide && styles.choicesPhone]}>
              {CHOICES.map((c) => {
                const on = choice === c.id;
                return (
                  <Pressable key={c.id} accessibilityRole="radio" accessibilityState={{ checked: on }} testID={`panic-${c.id}`}
                    onPress={() => { setChoice(c.id); setValue(''); setPreview(null); }}
                    style={[styles.choice, !wide && styles.choicePhone, { borderColor: on ? t.danger : t.border, borderWidth: on ? 2 : 1, backgroundColor: on ? `${t.danger}14` : t.surface }]}>
                    <View style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' }}>
                      <Icon name={c.icon} size={22} color={on ? t.danger : t.muted} />
                      {on && <Icon name="check" size={16} color={t.danger} />}
                    </View>
                    <Text style={{ color: t.text, fontSize: 15, fontWeight: '700' }}>{c.label}</Text>
                    <Text style={{ color: t.muted, fontSize: 12, lineHeight: 17 }}>{c.hint}</Text>
                    <Text style={{ color: t.text, fontSize: 12, fontWeight: '600', marginTop: wide ? 'auto' : 2 }}>{c.reach}</Text>
                  </Pressable>
                );
              })}
            </View>
            {needsValue && (
              <View style={{ gap: 8 }}>
                <Text style={{ color: t.muted, fontSize: 13, fontWeight: '600' }}>{choice === 'email' ? 'Which email address?' : "Which secret's password?"}</Text>
                <TextInput accessibilityLabel={choice === 'email' ? 'Email address' : 'Secret'} value={value} onChangeText={(v) => { setValue(v); setPreview(null); }} autoCapitalize="none" autoCorrect={false}
                  placeholder={choice === 'email' ? 'you@gmail.com' : 'Start typing a name'} placeholderTextColor={t.muted}
                  keyboardType={choice === 'email' ? 'email-address' : 'default'} testID="panic-value"
                  style={[styles.input, { color: t.text, borderColor: t.border, backgroundColor: t.bg }]} />
                {suggestions.length > 0 && (
                  <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 6 }}>
                    {suggestions.map((x) => (
                      <Pressable key={x} accessibilityRole="button" onPress={() => { setValue(x); setPreview(null); }}
                        style={[styles.chip, { borderColor: t.border }]}>
                        <Text style={{ color: t.text, fontSize: 13 }}>{x}</Text>
                      </Pressable>
                    ))}
                  </View>
                )}
              </View>
            )}
            {synced && (
              <Text style={{ color: t.muted, fontSize: 13, lineHeight: 19 }}>
                On your computer, the panic button also cuts off every agent's access and gives the vault a new key when it
                locks. If your computer may be affected, press it there too.
              </Text>
            )}
            <View style={{ flexDirection: 'row', gap: 10, flexWrap: 'wrap' }}>
              <TextButton title="Start the plan" icon="panic" danger primary onPress={() => void run('start')} testID="panic-start" />
              <TextButton title="Preview the plan" icon="eye" onPress={() => void run('preview')} testID="panic-preview" />
              <View style={{ flex: 1 }} />
              <TextButton title="Lock now" icon="lock" onPress={session.lock} testID="panic-lock" />
            </View>
            {!ready && <Text style={{ color: t.muted, fontSize: 12 }}>{choice === 'email' ? 'Type the email address first.' : 'Type the secret first.'}</Text>}
            {busy && <Text style={{ color: t.muted, fontSize: 12 }}>Working it out…</Text>}
            <Text style={{ color: t.muted, fontSize: 12 }}>Preview the plan to see what you'd change, in order. It changes nothing.</Text>
          </View>
          {preview && (
            <View style={[card, { gap: 10 }]} testID="panic-preview-card">
              <View style={styles.h2}>
                <Icon name="eye" size={18} color={t.text} />
                <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>Preview: the passwords you'd change</Text>
              </View>
              <Text style={{ color: t.muted, fontSize: 14, lineHeight: 20 }}>
                Nothing has been changed. Use this to check the order, fix any account that's the wrong kind, and try the
                Change password links. Kinds you pick here are kept.
              </Text>
              <PlanList plan={preview} onKind={setPicking} onOpen={open} />
            </View>
          )}
        </>
      ) : (
        <>
          <View style={[card, styles.row]}>
            <Icon name="panic" size={22} color={t.danger} />
            <Text style={{ flex: 1, color: t.text, fontSize: 14, lineHeight: 20 }}>
              Plan started {plan.started ? new Date(plan.started).toLocaleString() : ''} for {exposedWords}. Lock Keylo on any
              device you're worried about{synced ? ', and press the panic button on your computer if it may be affected' : ''}.
            </Text>
            <TextButton title="Lock now" icon="lock" onPress={session.lock} testID="panic-lock" />
          </View>
          <View style={[card, { gap: 10 }]} testID="panic-plan">
            <View style={styles.h2}>
              <Icon name="key" size={18} color={t.text} />
              <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>Change these passwords</Text>
              <Text style={{ color: t.muted, fontSize: 15 }}>({plan.done} of {plan.total} done)</Text>
            </View>
            <Text style={{ color: t.muted, fontSize: 14, lineHeight: 20 }}>
              Most important first. Change each one on the site itself, then save the new password in Keylo and check it off.
            </Text>
            <PlanList plan={plan} onMark={mark} onKind={setPicking} onOpen={open} />
          </View>
          <View style={[card, { gap: 12 }]}>
            <Text style={{ color: t.text, fontSize: 14, lineHeight: 20 }}>
              <Text style={{ fontWeight: '700' }}>What this can't undo:</Text> anything already copied stays readable to whoever
              has it. A copy of your vault opens with its old key, an old backup with its password, and a password someone saw is
              theirs. That's why changing the passwords above is the step that protects you. Make a new backup when you're done.
            </Text>
            <View style={{ flexDirection: 'row' }}>
              <TextButton title="I'm done" icon="check" onPress={finish} testID="panic-finish" />
            </View>
          </View>
        </>
      )}

      <Modal visible={!!picking} transparent animationType="fade" onRequestClose={() => setPicking(undefined)}>
        <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={() => setPicking(undefined)} />
        <View style={[styles.sheet, { backgroundColor: t.surface, borderColor: t.border }]}>
          <Text style={{ color: t.text, fontSize: 16, fontWeight: '600', marginBottom: 6 }}>What kind of account is {picking}?</Text>
          <ScrollView style={{ maxHeight: 420 }}>
            {[{ id: '', label: 'Let Keylo work it out' }, ...kinds].map((k) => (
              <Pressable key={k.id} accessibilityRole="button" onPress={() => picking && setKind(picking, k.id || undefined)}
                style={({ pressed }) => [styles.kind, { backgroundColor: pressed ? t.border : 'transparent' }]}>
                <Text style={{ color: t.text, fontSize: 15 }}>{k.label}</Text>
              </Pressable>
            ))}
          </ScrollView>
        </View>
      </Modal>
    </FormScroll>
  );
}

/** The ranked rows. Without `onMark` (a preview) there are no checkboxes. */
function PlanList({ plan, onMark, onKind, onOpen }: {
  plan: PanicPlanView;
  onMark?: (name: string, done: boolean) => void;
  onKind: (name: string) => void;
  onOpen: (name: string) => void;
}) {
  const t = useTheme();
  const box = (name: string, done: boolean) => onMark && (
    <Pressable accessibilityRole="checkbox" accessibilityState={{ checked: done }} accessibilityLabel={`Done: ${name}`} hitSlop={11}
      onPress={() => onMark(name, !done)} testID={`panic-done-${name}`}>
      <Icon name={done ? 'boxChecked' : 'box'} size={22} color={done ? t.accent : t.muted} />
    </Pressable>
  );
  const why = (lines: string[]) => lines.map((w) => (
    <Text key={w} style={{ color: t.muted, fontSize: 13, lineHeight: 18 }}>•  {w}</Text>
  ));
  return (
    <View style={{ gap: 10 }}>
      {plan.accounts.length === 0 && <Text style={{ color: t.muted, fontSize: 14 }}>Nothing in your vault is tied to what was exposed.</Text>}
      {plan.accounts.map((a, i) => (
        <View key={a.name} style={[styles.item, { borderColor: t.border, opacity: a.done ? 0.55 : 1 }]}>
          {box(a.name, a.done)}
          <Text style={{ color: t.muted, fontSize: 13, width: 22 }}>{i + 1}.</Text>
          <View style={{ flex: 1, gap: 4 }}>
            <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <Pressable accessibilityRole="link" onPress={() => onOpen(a.name)}>
                <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600', textDecorationLine: a.done ? 'line-through' : 'none' }}>{a.name}</Text>
              </Pressable>
              <Pressable accessibilityRole="button" accessibilityLabel={`Kind of account: ${a.kindLabel}. Change`} onPress={() => onKind(a.name)}
                style={[styles.chip, { borderColor: t.border, flexDirection: 'row', gap: 4, alignItems: 'center' }]}>
                <Text style={{ color: t.text, fontSize: 12 }}>{a.kindLabel}{a.kindChosen ? '' : ' (guessed)'}</Text>
                <Icon name="chevronDown" size={12} color={t.muted} />
              </Pressable>
            </View>
            {why(a.why)}
          </View>
          {!!a.changeUrl && (
            <TextButton title="Change password" icon="external" onPress={() => void Linking.openURL(a.changeUrl!)} testID={`panic-change-${a.name}`} />
          )}
        </View>
      ))}
      {plan.keys.length > 0 && (
        <>
          <Text style={{ color: t.text, fontSize: 15, fontWeight: '600', marginTop: 8 }}>Replace these keys too</Text>
          <Text style={{ color: t.muted, fontSize: 13 }}>API keys, SSH keys and similar. Make a new one where it was issued, save it, then delete the old one there.</Text>
          {plan.keys.map((k) => (
            <View key={k.name} style={[styles.item, { borderColor: t.border, opacity: k.done ? 0.55 : 1 }]}>
              {box(k.name, k.done)}
              <View style={{ flex: 1, gap: 4 }}>
                <Pressable accessibilityRole="link" onPress={() => onOpen(k.name)}>
                  <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600', textDecorationLine: k.done ? 'line-through' : 'none' }}>{k.name}</Text>
                </Pressable>
                {why(k.why)}
              </View>
            </View>
          ))}
        </>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  content: { padding: 24, gap: 16, maxWidth: 920, width: '100%', alignSelf: 'center' },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 18 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 14 },
  h2: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  choices: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  choice: { flexGrow: 1, flexBasis: '22%', minWidth: 150, minHeight: 150, gap: 6, padding: 14, borderRadius: 12 },
  // Phones: one card per row. The wrapped percentage columns don't resolve there and overlap what follows.
  choicesPhone: { flexDirection: 'column', flexWrap: 'nowrap' },
  choicePhone: { flexGrow: 0, flexBasis: 'auto', minWidth: 0, minHeight: 0 },
  input: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 15 },
  chip: { paddingHorizontal: 12, minHeight: 36, justifyContent: 'center', borderRadius: 999, borderWidth: 1 },
  item: { flexDirection: 'row', alignItems: 'flex-start', gap: 10, padding: 12, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth },
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { position: 'absolute', alignSelf: 'center', top: '18%', width: 420, maxWidth: '90%', padding: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
  kind: { minHeight: 44, justifyContent: 'center', paddingHorizontal: 8, borderRadius: 8 },
});
