/**
 * The ⓘ in a screen's header. A tap opens a short note on what the screen is for, with a link to
 * its guide on keylo.dev. The notes live in `help.ts`. A tap outside, Done, or the back gesture
 * closes it.
 */
import React, { useState } from 'react';
import { Linking, Modal, Pressable, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { docsUrl, HELP, type HelpKey } from './help';
import { useTheme } from './theme';
import { Button, Icon, IconButton } from './ui';

export default function HelpButton({ topic }: { topic: HelpKey }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [open, setOpen] = useState(false);
  const help: { title: string; text: string; doc?: string } = HELP[topic];
  const close = () => setOpen(false);

  return (
    <>
      <IconButton name="info" label={`About ${help.title}`} color={t.accent} onPress={() => setOpen(true)} />
      <Modal visible={open} transparent animationType="fade" statusBarTranslucent onRequestClose={close}>
        <Pressable style={styles.backdrop} onPress={close} accessibilityLabel="Close" accessibilityRole="button">
          {/* The card stops presses so a tap on it doesn't close it. */}
          <Pressable onPress={() => {}} accessibilityViewIsModal
            style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, marginBottom: insets.bottom + 12 }]}>
            <View style={styles.head}>
              <Icon name="info" size={20} color={t.accent} />
              <Text style={[styles.title, { color: t.text }]} accessibilityRole="header">{help.title}</Text>
            </View>
            <Text style={[styles.text, { color: t.muted }]}>{help.text}</Text>
            {help.doc && (
              <Pressable accessibilityRole="link" hitSlop={8} onPress={() => { close(); void Linking.openURL(docsUrl(help.doc!)); }}
                style={({ pressed }) => [styles.link, pressed && { opacity: 0.5 }]}>
                <Icon name="book" size={16} color={t.accent} />
                <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>Read the guide</Text>
              </Pressable>
            )}
            <Button title="Done" kind="secondary" onPress={close} />
          </Pressable>
        </Pressable>
      </Modal>
    </>
  );
}

const styles = StyleSheet.create({
  backdrop: { flex: 1, justifyContent: 'flex-end', alignItems: 'center', padding: 12, backgroundColor: 'rgba(0,0,0,0.35)' },
  card: { width: '100%', maxWidth: 480, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, padding: 18, gap: 12 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  title: { fontSize: 17, fontWeight: '600' },
  text: { fontSize: 15, lineHeight: 21 },
  link: { flexDirection: 'row', alignItems: 'center', gap: 6, alignSelf: 'flex-start' },
});
