/**
 * Choose an icon and a colour for a secret, a folder or a type: a panel from the bottom (a page sheet
 * on iOS), with a preview, the icons and colours the desktop offers, and Default for each. A picture
 * uploaded on the desktop stays among the choices while it's the current icon.
 */
import React, { useEffect, useState } from 'react';
import { Modal, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Button, COLOR_CHOICES, ICON_CHOICES, Icon, SecretIcon, isImageIcon } from './ui';

export default function StylePicker({
  visible,
  title,
  icon,
  color,
  fallbackIcon,
  fallbackColor,
  note,
  onSave,
  onClose,
}: {
  visible: boolean;
  /** "Icon and color for GitHub". */
  title: string;
  /** The current own icon and colour (undefined: none of its own). */
  icon?: string;
  color?: string;
  /** What shows with none of its own (its folder's or type's), for the Default preview. */
  fallbackIcon?: string;
  fallbackColor?: string;
  /** A line under the preview: what Default means here. */
  note?: string;
  onSave: (icon: string | undefined, color: string | undefined) => void;
  onClose: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const ios = Platform.OS === 'ios';
  const [pickedIcon, setPickedIcon] = useState(icon);
  const [pickedColor, setPickedColor] = useState(color);
  useEffect(() => {
    if (visible) {
      setPickedIcon(icon);
      setPickedColor(color);
    }
  }, [visible, icon, color]);

  const icons = isImageIcon(icon) ? [icon, ...ICON_CHOICES] : ICON_CHOICES;
  const same = (a?: string, b?: string) => (a ?? '').toLowerCase() === (b ?? '').toLowerCase();

  const tile = (key: string, on: boolean, label: string, onPress: () => void, child: React.ReactNode) => (
    <Pressable key={key} accessibilityRole="radio" accessibilityState={{ checked: on }} accessibilityLabel={label} onPress={onPress}
      style={[styles.tile, { borderColor: on ? t.accent : 'transparent' }]}>
      {child}
    </Pressable>
  );

  const body = (
    <ScrollView contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 24 }]}>
      <View style={styles.preview}>
        <SecretIcon icon={pickedIcon ?? fallbackIcon} color={pickedColor ?? (pickedIcon ? undefined : fallbackColor)} size={64} />
        {!!note && <Text style={{ color: t.muted, fontSize: 13, textAlign: 'center' }}>{note}</Text>}
      </View>

      <Text style={[styles.section, { color: t.muted }]}>ICON</Text>
      <View style={styles.grid}>
        {tile('(default)', !pickedIcon, 'Default icon', () => setPickedIcon(undefined),
          <View style={[styles.none, { borderColor: t.border }]}><Text style={{ color: t.muted, fontSize: 11 }}>Default</Text></View>)}
        {icons.map((name) => tile(name, same(pickedIcon, name), icons.indexOf(name) === 0 && name !== ICON_CHOICES[0] ? 'Your picture' : name.replace(/\d+$/, ''), () => setPickedIcon(name),
          <SecretIcon icon={name} color={pickedColor} size={44} />))}
      </View>

      <Text style={[styles.section, { color: t.muted }]}>COLOR</Text>
      <View style={styles.grid}>
        {tile('(default)', !pickedColor, 'Default color', () => setPickedColor(undefined),
          <View style={[styles.none, { borderColor: t.border }]}><Text style={{ color: t.muted, fontSize: 11 }}>Default</Text></View>)}
        {COLOR_CHOICES.map((c) => tile(c, same(pickedColor, c), c, () => setPickedColor(c),
          <View style={[styles.swatch, { backgroundColor: c }]}>{same(pickedColor, c) && <Icon name="check" size={20} color="#FFFFFF" />}</View>))}
      </View>

      <Button title="Save" onPress={() => onSave(pickedIcon, pickedColor)} style={{ marginTop: 20 }} testID="style-save" />
    </ScrollView>
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Text style={[styles.title, { color: t.text }]} numberOfLines={1}>{title}</Text>
      <Pressable accessibilityRole="button" onPress={onClose} hitSlop={10} style={styles.close}>
        <Text style={{ color: t.accent, fontSize: 17 }}>Cancel</Text>
      </Pressable>
    </View>
  );

  if (ios) {
    return (
      <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={onClose}>
        <View style={{ flex: 1, backgroundColor: t.bg }}>
          {header}
          {body}
        </View>
      </Modal>
    );
  }
  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={onClose} />
      <View style={[styles.sheet, { backgroundColor: t.bg }]}>
        <View style={[styles.grabber, { backgroundColor: t.border }]} />
        {header}
        {body}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  header: { height: 52, alignItems: 'center', justifyContent: 'center', borderBottomWidth: StyleSheet.hairlineWidth, paddingHorizontal: 90 },
  title: { fontSize: 17, fontWeight: '600' },
  close: { position: 'absolute', right: 16 },
  body: { padding: 16 },
  preview: { alignItems: 'center', gap: 10, paddingVertical: 8 },
  section: { fontSize: 13, marginTop: 16, marginBottom: 8, marginLeft: 4 },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  tile: { padding: 3, borderRadius: 14, borderWidth: 2 },
  none: { width: 44, height: 44, borderRadius: 11, borderWidth: 1, borderStyle: 'dashed', alignItems: 'center', justifyContent: 'center' },
  swatch: { width: 44, height: 44, borderRadius: 22, alignItems: 'center', justifyContent: 'center' },
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { height: '80%', marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
});
