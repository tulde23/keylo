/**
 * Keylo's own dialogs, in the app's theme, in place of the phone's system alert. `showAlert` takes
 * what React Native's Alert.alert takes (a title, a message, buttons with a style), so a screen asks
 * the same way; <DialogHost /> at the app's root shows them one at a time, as a card like the ⓘ help.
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
let show: ((d: Dialog | null) => void) | null = null;

/** Shows a dialog: a title, an optional message, and buttons (OK when none are given). */
export function showAlert(title: string, message?: string, buttons?: DialogButton[]): void {
  queue.push({ title, message: message || undefined, buttons: buttons?.length ? buttons : [{ text: 'OK' }] });
  if (queue.length === 1) show?.(queue[0]);
}

export function DialogHost() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [dialog, setDialog] = useState<Dialog | null>(queue[0] ?? null);

  useEffect(() => {
    show = setDialog;
    setDialog(queue[0] ?? null);
    return () => {
      if (show === setDialog) show = null;
    };
  }, []);

  const answer = (b?: DialogButton) => {
    queue.shift();
    setDialog(queue[0] ?? null);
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
      <Pressable style={styles.backdrop} onPress={dismiss} accessibilityLabel="Close" accessibilityRole="button">
        {/* The card stops presses so a tap on it doesn't close it. */}
        <Pressable onPress={() => {}} accessibilityViewIsModal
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
        </Pressable>
      </Pressable>
    </Modal>
  );
}

const styles = StyleSheet.create({
  backdrop: { flex: 1, justifyContent: 'flex-end', padding: 12, backgroundColor: 'rgba(0,0,0,0.35)' },
  card: { borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, padding: 18, gap: 12 },
  title: { fontSize: 17, fontWeight: '600' },
  text: { fontSize: 15, lineHeight: 21 },
  buttons: { gap: 8, marginTop: 4 },
});
