import { FieldKind, type SecretType } from 'keylo-rn';
import React from 'react';
import { Modal, Platform, Pressable, SectionList, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Icon } from './ui';

/** A plain secret: one value, no type. Its id is empty. */
export const PLAIN: SecretType = {
  id: '',
  name: 'Secret',
  custom: false,
  fields: [{ id: 'value', label: 'Value', kind: FieldKind.Password, secret: true, options: [] }],
};

/** The built-in types offered first; the rest follow by name. */
const FIRST = ['login', 'api_key', 'password', 'note', 'database', 'ssh_key', 'server', 'email_account', 'credit_card'];

/** Orders the catalog into the picker's sections: no type, Keylo's types, the user's own. */
export function typeSections(all: SecretType[]): { title: string; data: SecretType[] }[] {
  const rank = (x: SecretType) => FIRST.indexOf(x.id) + 1 || 99;
  const builtIn = all.filter((x) => !x.custom).sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  const custom = all.filter((x) => x.custom).sort((a, b) => a.name.localeCompare(b.name));
  return [
    { title: '', data: [PLAIN] },
    { title: 'Types', data: builtIn },
    ...(custom.length ? [{ title: 'Your types', data: custom }] : []),
  ];
}

const describe = (x: SecretType) => (x.id === '' ? 'One value, no fields' : x.fields.map((f) => f.label).join(', '));

/** The Type field: shows the chosen type and opens the list to change it. */
export function TypeField({ value, onPress }: { value: SecretType; onPress: () => void }) {
  const t = useTheme();
  return (
    <Pressable
      testID="type"
      accessibilityRole="button"
      accessibilityLabel={`Type: ${value.name}. Change`}
      onPress={onPress}
      style={({ pressed }) => [styles.field, { backgroundColor: pressed ? t.accentSoft : t.surface, borderColor: t.border }]}
    >
      <View style={{ flex: 1 }}>
        <Text style={{ color: t.text, fontSize: 16 }}>{value.name}</Text>
        <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={1}>
          {describe(value)}
        </Text>
      </View>
      <Icon name="chevronDown" color={t.muted} />
    </Pressable>
  );
}

/**
 * The list of types to choose from: a page sheet on iOS, a bottom sheet on Android. Choosing one
 * closes it.
 */
export function TypePicker({
  visible,
  types,
  selected,
  onSelect,
  onClose,
}: {
  visible: boolean;
  types: SecretType[];
  selected: string;
  onSelect: (t: SecretType) => void;
  onClose: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const ios = Platform.OS === 'ios';
  const sections = typeSections(types);

  const list = (
    <SectionList
      sections={sections}
      keyExtractor={(x) => x.id || '(plain)'}
      stickySectionHeadersEnabled={false}
      contentContainerStyle={{ paddingBottom: insets.bottom + 16 }}
      renderSectionHeader={({ section }) =>
        section.title ? <Text style={[styles.section, { color: t.muted }]}>{section.title.toUpperCase()}</Text> : <View style={{ height: 8 }} />
      }
      renderItem={({ item, index }) => {
        const on = item.id === selected;
        return (
          <Pressable
            testID={`type-${item.id || 'plain'}`}
            accessibilityRole="radio"
            accessibilityState={{ checked: on }}
            onPress={() => onSelect(item)}
            style={({ pressed }) => [
              styles.row,
              { backgroundColor: pressed ? t.accentSoft : t.surface, borderColor: t.border },
              index > 0 && { borderTopWidth: StyleSheet.hairlineWidth },
            ]}
          >
            <View style={{ flex: 1 }}>
              <Text style={{ color: on ? t.accent : t.text, fontSize: 16, fontWeight: on ? '600' : '400' }}>{item.name}</Text>
              <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={1}>
                {describe(item)}
              </Text>
            </View>
            {on && <Icon name="check" color={t.accent} />}
          </Pressable>
        );
      }}
    />
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Text style={[styles.title, { color: t.text }]}>Type</Text>
      <Pressable accessibilityRole="button" onPress={onClose} hitSlop={10} style={styles.close}>
        <Text style={{ color: t.accent, fontSize: 17 }}>{ios ? 'Cancel' : 'Close'}</Text>
      </Pressable>
    </View>
  );

  if (ios) {
    return (
      <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={onClose}>
        <View style={{ flex: 1, backgroundColor: t.bg }}>
          {header}
          {list}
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
        {list}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  field: { flexDirection: 'row', alignItems: 'center', borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, gap: 8 },
  header: { height: 52, alignItems: 'center', justifyContent: 'center', borderBottomWidth: StyleSheet.hairlineWidth },
  title: { fontSize: 17, fontWeight: '600' },
  close: { position: 'absolute', right: 16 },
  section: { fontSize: 13, marginTop: 20, marginBottom: 6, marginHorizontal: 32 },
  row: { flexDirection: 'row', alignItems: 'center', marginHorizontal: 16, paddingHorizontal: 16, paddingVertical: 11, minHeight: 56, gap: 8 },
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.4)' },
  sheet: { maxHeight: '80%', marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
});
