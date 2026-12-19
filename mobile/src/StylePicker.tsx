/**
 * Choose an icon and a colour for a secret, a folder or a type: a panel from the bottom (a page sheet
 * on iOS), with a preview, the icons and colours the desktop offers, and Default for each. As on the
 * desktop, the icon can be your own picture: one from your photos, the picture at an image address,
 * or the website's own icon (a secret's or folder's websites). A picture stays among the choices
 * while it's the current icon.
 */
import React, { useEffect, useRef, useState } from 'react';
import { ActivityIndicator, Keyboard, Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { DialogHost, showAlert } from './Dialog';
import { iconFromAddress, iconFromPhotos, iconFromSite } from './iconImages';
import { errorText } from './keylo';
import { useTheme } from './theme';
import { COLOR_CHOICES, ICON_CHOICES, Icon, SecretIcon, isImageIcon, type IconName } from './ui';

export default function StylePicker({
  visible,
  title,
  icon,
  color,
  fallbackIcon,
  fallbackColor,
  note,
  sites = [],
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
  /** Websites whose own icon it can use (a secret's addresses; the sites of a folder's secrets). None for a type. */
  sites?: string[];
  onSave: (icon: string | undefined, color: string | undefined) => void;
  onClose: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const ios = Platform.OS === 'ios';
  const [pickedIcon, setPickedIcon] = useState(icon);
  const [pickedColor, setPickedColor] = useState(color);
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState<'photos' | 'site' | 'address'>();
  const [problem, setProblem] = useState<string>();
  /** Pictures made while it's open, newest first, so trying another doesn't lose the last. */
  const [made, setMade] = useState<string[]>([]);
  // The image address sits low in the panel: keep it above the keyboard (a modal doesn't resize for it).
  const [keyboard, setKeyboard] = useState(0);
  const [typing, setTyping] = useState(false);
  const scroller = useRef<ScrollView>(null);
  useEffect(() => {
    const show = Keyboard.addListener(ios ? 'keyboardWillShow' : 'keyboardDidShow', (e) => {
      setKeyboard(e.endCoordinates.height);
      setTimeout(() => scroller.current?.scrollToEnd({ animated: true }), 50);
    });
    const hide = Keyboard.addListener(ios ? 'keyboardWillHide' : 'keyboardDidHide', () => setKeyboard(0));
    return () => {
      show.remove();
      hide.remove();
    };
  }, [ios]);
  useEffect(() => {
    if (visible) {
      setPickedIcon(icon);
      setPickedColor(color);
      setAddress('');
      setProblem(undefined);
      setMade([]);
    }
  }, [visible, icon, color]);

  // Pictures first: the ones made here, then the current one.
  const pictures = [...new Set([...made, icon].filter((x): x is string => isImageIcon(x)))];
  const icons = [...pictures, ...ICON_CHOICES];

  /** Makes a picture icon, and picks it. */
  const make = async (what: 'photos' | 'site' | 'address', f: () => Promise<string | undefined>) => {
    setBusy(what);
    setProblem(undefined);
    try {
      const name = await f();
      if (name) {
        setMade((m) => [name, ...m.filter((x) => x !== name)]);
        setPickedIcon(name);
      }
      if (name && what === 'address') setAddress('');
    } catch (e) {
      setProblem(errorText(e));
    }
    setBusy(undefined);
  };
  const useSite = () => {
    if (sites.length <= 1) return void make('site', () => iconFromSite(sites[0]));
    showAlert('Which website?', undefined, [
      ...sites.slice(0, 4).map((site) => ({ text: site, onPress: () => void make('site', () => iconFromSite(site)) })),
      { text: 'Cancel', style: 'cancel' as const },
    ]);
  };
  const action = (key: 'photos' | 'site', label: string, glyph: IconName, onPress: () => void) => (
    <Pressable key={key} accessibilityRole="button" disabled={!!busy} onPress={onPress} testID={`style-${key}`}
      style={({ pressed }) => [styles.action, { borderColor: t.border, backgroundColor: pressed ? t.accentSoft : t.surface, opacity: busy && busy !== key ? 0.5 : 1 }]}>
      {busy === key ? <ActivityIndicator size="small" color={t.accent} /> : <Icon name={glyph} size={18} color={t.accent} />}
      <Text style={{ color: t.text, fontSize: 15, fontWeight: '500', flexShrink: 1 }} numberOfLines={1}>
        {busy === key ? (key === 'site' ? 'Getting the icon…' : 'Adding…') : label}
      </Text>
    </Pressable>
  );
  const same = (a?: string, b?: string) => (a ?? '').toLowerCase() === (b ?? '').toLowerCase();

  const tile = (key: string, on: boolean, label: string, onPress: () => void, child: React.ReactNode) => (
    <Pressable key={key} accessibilityRole="radio" accessibilityState={{ checked: on }} accessibilityLabel={label} onPress={onPress}
      style={[styles.tile, { borderColor: on ? t.accent : 'transparent' }]}>
      {child}
    </Pressable>
  );

  const body = (
    <ScrollView ref={scroller} keyboardShouldPersistTaps="handled" contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + 24 + (keyboard || (typing ? 320 : 0)) }]}>
      <View style={styles.preview}>
        <SecretIcon icon={pickedIcon ?? fallbackIcon} color={pickedColor ?? (pickedIcon ? undefined : fallbackColor)} size={64} />
        {!!note && <Text style={{ color: t.muted, fontSize: 13, textAlign: 'center' }}>{note}</Text>}
      </View>

      <Text style={[styles.section, { color: t.muted }]}>ICON</Text>
      <View style={styles.grid}>
        {tile('(default)', !pickedIcon, 'Default icon', () => setPickedIcon(undefined),
          <View style={[styles.none, { borderColor: t.border }]}><Text style={{ color: t.muted, fontSize: 11 }}>Default</Text></View>)}
        {icons.map((name) => tile(name, same(pickedIcon, name), isImageIcon(name) ? 'Your picture' : (name as string).replace(/\d+$/, ''), () => setPickedIcon(name),
          <SecretIcon icon={name} color={pickedColor} size={44} />))}
      </View>

      <Text style={[styles.section, { color: t.muted }]}>YOUR OWN PICTURE</Text>
      <View style={{ gap: 8 }}>
        {action('photos', 'Choose a picture', 'upload', () => void make('photos', iconFromPhotos))}
        {sites.length > 0 && action('site', "Use the website's icon", 'globe', useSite)}
        <View style={[styles.addressRow, { borderColor: t.border, backgroundColor: t.surface }]}>
          <Icon name="link" size={18} color={t.muted} />
          <TextInput
            value={address}
            onChangeText={setAddress}
            placeholder="…or paste an image address"
            placeholderTextColor={t.muted}
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType="url"
            returnKeyType="done"
            accessibilityLabel="Image address"
            onFocus={() => {
              setTyping(true);
              setTimeout(() => scroller.current?.scrollToEnd({ animated: true }), 250);
            }}
            onBlur={() => setTyping(false)}
            onSubmitEditing={() => address.trim() && void make('address', () => iconFromAddress(address))}
            style={[styles.addressInput, { color: t.text }]}
          />
          <Pressable accessibilityRole="button" disabled={!address.trim() || !!busy} hitSlop={8}
            onPress={() => void make('address', () => iconFromAddress(address))}>
            {busy === 'address' ? <ActivityIndicator size="small" color={t.accent} />
              : <Text style={{ color: address.trim() ? t.accent : t.muted, fontSize: 15, fontWeight: '600' }}>Use</Text>}
          </Pressable>
        </View>
        {problem && <Text style={{ color: t.danger, fontSize: 13 }}>{problem}</Text>}
        {sites.length > 0 && <Text style={{ color: t.muted, fontSize: 12 }}>Keylo contacts the website once, only when you ask, to get its icon.</Text>}
      </View>

      <Text style={[styles.section, { color: t.muted }]}>COLOR</Text>
      <View style={styles.grid}>
        {tile('(default)', !pickedColor, 'Default color', () => setPickedColor(undefined),
          <View style={[styles.none, { borderColor: t.border }]}><Text style={{ color: t.muted, fontSize: 11 }}>Default</Text></View>)}
        {COLOR_CHOICES.map((c) => tile(c, same(pickedColor, c), c, () => setPickedColor(c),
          <View style={[styles.swatch, { backgroundColor: c }]}>{same(pickedColor, c) && <Icon name="check" size={20} color="#FFFFFF" />}</View>))}
      </View>
    </ScrollView>
  );

  // Leaving with a new pick unsaved (Cancel, Back, a swipe down) asks first.
  const changed = !same(pickedIcon, icon) || !same(pickedColor, color);
  const cancel = () => {
    if (!changed) return onClose();
    showAlert('Discard changes?', 'The icon and color you picked aren’t saved.', [
      { text: 'Keep editing', style: 'cancel' },
      { text: 'Discard', style: 'destructive', onPress: onClose },
    ]);
  };
  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Pressable accessibilityRole="button" onPress={cancel} style={styles.headButton} testID="style-cancel">
        <Text style={{ color: t.accent, fontSize: 17 }}>Cancel</Text>
      </Pressable>
      <Text style={[styles.title, { color: t.text }]} numberOfLines={1} accessibilityRole="header">{title}</Text>
      <Pressable accessibilityRole="button" disabled={!!busy} onPress={() => onSave(pickedIcon, pickedColor)} style={[styles.headButton, { alignItems: 'flex-end' }]} testID="style-save">
        <Text style={{ color: t.accent, fontSize: 17, fontWeight: '600' }}>Save</Text>
      </Pressable>
    </View>
  );

  if (ios) {
    return (
      <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={cancel}>
        <View style={{ flex: 1, backgroundColor: t.bg }}>
          {header}
          {body}
        </View>
        {/* Over a sheet, dialogs (Discard changes?, Which website?) need a host of their own. */}
        {visible && <DialogHost />}
      </Modal>
    );
  }
  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={cancel}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={cancel} />
      <View style={[styles.sheet, { backgroundColor: t.bg }]}>
        {header}
        {body}
      </View>
      {visible && <DialogHost />}
    </Modal>
  );
}

const styles = StyleSheet.create({
  header: { flexDirection: 'row', alignItems: 'center', minHeight: 56, borderBottomWidth: StyleSheet.hairlineWidth, paddingHorizontal: 16, gap: 8 },
  title: { flex: 1, fontSize: 17, fontWeight: '600', textAlign: 'center' },
  headButton: { minWidth: 72, minHeight: 44, justifyContent: 'center' },
  body: { padding: 16 },
  preview: { alignItems: 'center', gap: 10, paddingVertical: 8 },
  section: { fontSize: 13, marginTop: 16, marginBottom: 8, marginLeft: 4 },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  action: { flexDirection: 'row', alignItems: 'center', gap: 10, height: 46, paddingHorizontal: 14, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth },
  addressRow: { flexDirection: 'row', alignItems: 'center', gap: 10, height: 46, paddingHorizontal: 14, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth },
  addressInput: { flex: 1, fontSize: 15, paddingVertical: 0 },
  tile: { padding: 3, borderRadius: 14, borderWidth: 2 },
  none: { width: 44, height: 44, borderRadius: 11, borderWidth: 1, borderStyle: 'dashed', alignItems: 'center', justifyContent: 'center' },
  swatch: { width: 44, height: 44, borderRadius: 22, alignItems: 'center', justifyContent: 'center' },
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { height: '80%', marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
});
