/**
 * Keylo's own dialogs, in the app's theme, in place of the phone's system alert. `showAlert` takes
 * what React Native's Alert.alert takes (a title, a message, buttons with a style), so a screen asks
 * the same way; <DialogHost /> at the app's root shows them one at a time, as a card like the ⓘ help.
 *
 * On iPhone a dialog can't show over a screen presented as a sheet (Edit, TypeEdit) from the root:
 * so such a screen mounts its own <DialogHost />, and the newest host that's mounted shows them.
 *
 * Buttons: the plain ones are the main action, a "destructive" one is red, and "cancel" comes last.
 * A tap outside or the back gesture is Cancel (or OK, when it's the only button).
 */
import React, { useEffect, useState } from 'react';
import { Modal, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Button } from './ui';

export interface DialogButton {
  text: string;
  style?: 'default' | 'cancel' | 'destructive';
  onPress?: () => void;
}

interface Dialog {
  title: string;
  message?: string;
  buttons: DialogButton[];
}

const queue: Dialog[] = [];
/** The mounted hosts, oldest first. The newest one (the sheet on top, if any) shows the dialogs. */
const hosts: ((d: Dialog | null) => void)[] = [];
const top = () => hosts[hosts.length - 1];

/** Shows a dialog: a title, an optional message, and buttons (OK when none are given). */
export function showAlert(title: string, message?: string, buttons?: DialogButton[]): void {
  queue.push({ title, message: message || undefined, buttons: buttons?.length ? buttons : [{ text: 'OK' }] });
  if (queue.length === 1) top()?.(queue[0]);
}

export function DialogHost() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [dialog, setDialog] = useState<Dialog | null>(null);

  useEffect(() => {
    // The host underneath hides its card; this one shows it instead.
    top()?.(null);
    hosts.push(setDialog);
    setDialog(queue[0] ?? null);
    return () => {
      const i = hosts.lastIndexOf(setDialog);
      if (i < 0) return;
      hosts.splice(i, 1);
      // It was on top: the host underneath takes over.
      if (i === hosts.length) top()?.(queue[0] ?? null);
    };
  }, []);

  const answer = (b?: DialogButton) => {
    queue.shift();
    top()?.(queue[0] ?? null);
    b?.onPress?.();
  };

  if (!dialog) return null;
  const cancel = dialog.buttons.find((b) => b.style === 'cancel');
  const dismiss = () => answer(cancel ?? (dialog.buttons.length === 1 ? dialog.buttons[0] : undefined));
  // The actions first, Cancel last; the first plain action is the main one.
  const ordered = [...dialog.buttons.filter((b) => b.style !== 'cancel'), ...(cancel ? [cancel] : [])];
  const main = ordered.find((b) => !b.style || b.style === 'default');

  return (
    <Modal visible transparent animationType="fade" statusBarTranslucent onRequestClose={dismiss}>
      {/* A tap outside closes it. For a screen reader the backdrop isn't there (it would read the whole
          dialog as one "Close" button): its escape gesture or Back closes it instead. */}
      <Pressable style={styles.backdrop} onPress={dismiss} accessible={false} importantForAccessibility="no">
        {/* The card takes the touches on it, so a tap on it doesn't close it. */}
        <View onStartShouldSetResponder={() => true} accessibilityViewIsModal onAccessibilityEscape={dismiss}
          style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, marginBottom: insets.bottom + 12 }]}>
          <Text style={[styles.title, { color: t.text }]} accessibilityRole="header">{dialog.title}</Text>
          {dialog.message && (
            <ScrollView style={{ maxHeight: 320 }} bounces={false}>
              <Text style={[styles.text, { color: t.muted }]} selectable>{dialog.message}</Text>
            </ScrollView>
          )}
          <View style={styles.buttons}>
            {ordered.map((b) => (
              <Button key={b.text} title={b.text} onPress={() => answer(b)}
                kind={b.style === 'destructive' ? 'danger' : b === main ? 'primary' : 'secondary'} />
            ))}
          </View>
        </View>
      </Pressable>
    </Modal>
  );
}

const styles = StyleSheet.create({
  // On a tablet the card keeps a dialog's width, centered, instead of stretching across the screen.
  backdrop: { flex: 1, justifyContent: 'flex-end', alignItems: 'center', padding: 12, backgroundColor: 'rgba(0,0,0,0.35)' },
  card: { width: '100%', maxWidth: 480, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, padding: 18, gap: 12 },
  title: { fontSize: 17, fontWeight: '600' },
  text: { fontSize: 15, lineHeight: 21 },
  buttons: { gap: 8, marginTop: 4 },
});
