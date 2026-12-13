/**
 * A secret's tags on its page: tap one to list the secrets that have it, × to remove it, or type
 * a new one (a comma or Done adds it). Each change saves at once. Tags ignore case ("Work" and
 * "work" are one tag); a secret has up to 16, of up to 40 characters, 256 bytes in all (on a
 * computer, one Windows Credential Manager attribute holds them). Keylo says why when one won't fit.
 */
import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import { useTheme } from './theme';
import { Icon } from './ui';

export const MAX_TAGS = 16;

export default function TagEditor({ tags, onSave, onOpen }: {
  tags: string[];
  /** Saves the new list; resolves false when it didn't (the caller says why). */
  onSave: (tags: string[]) => Promise<boolean> | boolean;
  /** Lists the secrets with a tag. */
  onOpen: (tag: string) => void;
}) {
  const t = useTheme();
  const [draft, setDraft] = useState('');

  const add = async (text: string) => {
    const parts = text.split(',').map((p) => p.split(/\s+/).filter(Boolean).join(' ')).filter(Boolean);
    if (!parts.length) return setDraft('');
    const next = [...tags];
    for (const p of parts) if (!next.some((x) => x.toLowerCase() === p.toLowerCase())) next.push(p);
    if (next.length === tags.length || (await onSave(next))) setDraft('');
  };

  return (
    <View style={{ gap: 8 }}>
      <View style={styles.tags}>
        {tags.map((tag) => (
          <View key={tag} style={[styles.tag, { backgroundColor: t.accentSoft }]}>
            <Pressable accessibilityRole="button" accessibilityLabel={`Show secrets tagged ${tag}`} onPress={() => onOpen(tag)} hitSlop={4}>
              <Text style={[styles.tagText, { color: t.accent }]}>#{tag}</Text>
            </Pressable>
            <Pressable accessibilityRole="button" accessibilityLabel={`Remove the tag ${tag}`} hitSlop={8}
              onPress={() => void onSave(tags.filter((x) => x !== tag))} style={styles.tagX}>
              <Icon name="close" size={13} color={t.muted} />
            </Pressable>
          </View>
        ))}
      </View>
      {tags.length < MAX_TAGS ? (
        <View style={[styles.input, { backgroundColor: t.surface, borderColor: t.border }]}>
          <Icon name="add" size={16} color={t.muted} />
          <TextInput
            value={draft}
            onChangeText={(v) => (v.endsWith(',') ? void add(v) : setDraft(v))}
            onSubmitEditing={() => void add(draft)}
            placeholder={tags.length ? 'Add a tag' : 'Add tags, like work or banking'}
            placeholderTextColor={t.muted}
            autoCapitalize="none"
            autoCorrect={false}
            returnKeyType="done"
            submitBehavior="submit"
            accessibilityLabel="Add a tag"
            testID="detail-add-tag"
            style={[styles.inputText, { color: t.text }]}
          />
        </View>
      ) : (
        <Text style={{ color: t.muted, fontSize: 13, marginLeft: 4 }}>That's the most tags a secret can have ({MAX_TAGS}).</Text>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  tags: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  tag: { flexDirection: 'row', alignItems: 'center', borderRadius: 14, paddingLeft: 10, paddingRight: 4, paddingVertical: 4 },
  tagText: { fontSize: 13, fontWeight: '600' },
  tagX: { marginLeft: 4, width: 20, height: 20, borderRadius: 10, alignItems: 'center', justifyContent: 'center' },
  input: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 12, height: 42, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth },
  inputText: { flex: 1, fontSize: 15, paddingVertical: 0 },
});
