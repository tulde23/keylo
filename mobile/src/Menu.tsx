/**
 * A "…" button with a small menu under it, as on the desktop: the actions a panel doesn't show as
 * buttons (move, rename, delete…). Tap outside it, or Back, to close it.
 */
import React, { useRef, useState } from 'react';
import { Modal, Pressable, StyleSheet, Text, useWindowDimensions, View } from 'react-native';

import { useTheme } from './theme';
import { Icon, type IconName } from './ui';

export type MenuItem = { label: string; icon?: IconName; danger?: boolean; onPress: () => void; testID?: string } | 'separator';

const WIDTH = 248;

export function MenuButton({ label, items, icon = 'more', testID }: { label: string; items: MenuItem[]; icon?: IconName; testID?: string }) {
  const t = useTheme();
  const anchor = useRef<View>(null);
  const { width } = useWindowDimensions();
  const [at, setAt] = useState<{ x: number; y: number }>();
  const open = () => anchor.current?.measureInWindow((x, y, w, h) => setAt({ x: Math.max(8, Math.min(x + w - WIDTH, width - WIDTH - 8)), y: y + h + 4 }));
  const pick = (run: () => void) => { setAt(undefined); run(); };
  return (
    <>
      <View ref={anchor} collapsable={false}>
        <Pressable accessibilityRole="button" accessibilityLabel={label} accessibilityState={{ expanded: !!at }} onPress={open} hitSlop={4} testID={testID}
          style={({ pressed }) => [styles.button, { opacity: pressed ? 0.5 : 1 }]}>
          <Icon name={icon} color={t.muted} />
        </Pressable>
      </View>
      <Modal visible={!!at} transparent animationType="fade" onRequestClose={() => setAt(undefined)} statusBarTranslucent>
        <Pressable accessibilityRole="button" accessibilityLabel="Close the menu" style={StyleSheet.absoluteFill} onPress={() => setAt(undefined)} />
        {at && (
          <View accessibilityRole="menu" accessibilityLabel={label}
            style={[styles.menu, { left: at.x, top: at.y, backgroundColor: t.surface, borderColor: t.border }]}>
            {items.map((it, i) => it === 'separator'
              ? <View key={`sep${i}`} style={[styles.sep, { backgroundColor: t.border }]} />
              : (
                <Pressable key={it.label} accessibilityRole="menuitem" onPress={() => pick(it.onPress)} testID={it.testID}
                  style={({ pressed }) => [styles.item, { backgroundColor: pressed ? t.accentSoft : 'transparent' }]}>
                  {it.icon && <Icon name={it.icon} size={18} color={it.danger ? t.danger : t.muted} />}
                  <Text style={{ color: it.danger ? t.danger : t.text, fontSize: 15, flex: 1 }}>{it.label}</Text>
                </Pressable>
              ))}
          </View>
        )}
      </Modal>
    </>
  );
}

const styles = StyleSheet.create({
  button: { minWidth: 44, minHeight: 44, alignItems: 'center', justifyContent: 'center' },
  menu: { position: 'absolute', width: WIDTH, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, paddingVertical: 4,
    elevation: 10, shadowColor: '#000', shadowOpacity: 0.25, shadowRadius: 18, shadowOffset: { width: 0, height: 6 } },
  item: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 14, minHeight: 46 },
  sep: { height: StyleSheet.hairlineWidth, marginVertical: 4, marginHorizontal: 8 },
});
