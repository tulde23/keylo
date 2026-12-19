/** Doctor: clean up the vault. Finds duplicates and stale copies; a group opens side by side
 *  (DoctorGroupSheet) to pick what to keep, preview the result, combine, rename or leave them be. The same checks as the desktop's
 *  Doctor, from the shared core, so a cleanup here syncs there. */
import type { DoctorGroup, DoctorReport } from 'keylo-rn';
import React, { useCallback, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import DoctorBatchSheet from '../DoctorBatchSheet';
import DoctorGroupSheet, { type Choices } from '../DoctorGroupSheet';

import { showAlert } from '../Dialog';
import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import { paint } from './BackupScreen';
import { confirmToCheck } from './HealthScreen';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { SecretIcon, TextButton } from '../ui';
import { dateLabel } from '../dates';

const SECTIONS: { id: string; title: string; sub: string }[] = [
  { id: 'safe', title: 'Safe to combine', sub: 'Same login and password, or the same value. Combining keeps the value and deletes the extra names.' },
  { id: 'check', title: 'Worth a look', sub: 'Same login with different passwords, or a copy of a linked secret.' },
  { id: 'apart', title: 'Look alike', sub: 'Similar names, but different accounts. Clearer names help.' },
];

export default function DoctorScreen() {
  const t = useTheme();
  const session = useSession();
  const [report, setReport] = useState<DoctorReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // The group open side by side, by id; after a rename, by a name it now holds.
  const [openId, setOpenId] = useState<string>();
  const [working, setWorking] = useState(false);
  const [reviewing, setReviewing] = useState(false);

  const scan = useCallback(async (ask = true) => {
    setError(undefined);
    if (ask) {
      const auth = await confirmToCheck('Look for duplicates');
      if (!auth.ok) {
        setError(auth.canceled ? 'Confirm it’s you to look for duplicates.' : auth.message);
        return;
      }
    }
    setBusy(true);
    await paint();
    try {
      const r = getVault().doctorScan();
      setReport(r);
      return r;
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }, [session]);

  const after = (message?: string) => {
    session.changed();
    setOpenId(undefined);
    void scan(false);
    if (message) showAlert('Done', message);
  };
  const failed = (e: unknown) => (isLockedError(e) ? session.lock() : showAlert('Keylo', errorText(e)));

  const combine = (g: DoctorGroup, keeper = g.keeper, others = g.members.filter((m) => m.name !== keeper).map((m) => m.name), choices: Choices = {}) => {
    const lose = g.section === 'safe' && !Object.keys(choices).length ? 'The value stays the same.' : 'Different passwords are kept in its earlier passwords.';
    showAlert(`Combine into ${keeper}?`, `${others.join(', ')} ${others.length === 1 ? 'is' : 'are'} merged into it and deleted. Fields only they have are copied in, websites and notes add up, and rules and pins follow. ${lose}`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Combine', onPress: async () => {
        const auth = await authenticate('Combine duplicates');
        if (!auth.ok) return;
        setWorking(true);
        try {
          const done = getVault().doctorMerge(keeper, others, new Map(Object.entries(choices)));
          const notes = [done.copied.length ? `Copied in: ${done.copied.join(', ')}.` : '', done.keptInHistory ? `${done.keptInHistory} earlier password${done.keptInHistory === 1 ? '' : 's'} kept.` : '', ...done.warnings].filter(Boolean);
          after(notes.length ? notes.join('\n') : undefined);
        } catch (e) {
          failed(e);
        } finally {
          setWorking(false);
        }
      } },
    ]);
  };
  /** The groups ticked in the review, each into its suggested secret. */
  const combineSafe = async (groups: DoctorGroup[]) => {
    const auth = await authenticate('Combine duplicates');
    if (!auth.ok) return;
    setWorking(true);
    await paint();
    let done = 0;
    const warnings: string[] = [];
    let problem: unknown;
    try {
      for (const g of groups) {
        const others = g.members.filter((m) => m.name !== g.keeper).map((m) => m.name);
        warnings.push(...getVault().doctorMerge(g.keeper, others, new Map()).warnings);
        done += 1;
      }
    } catch (e) {
      problem = e;
    }
    setWorking(false);
    setReviewing(false);
    if (problem && isLockedError(problem)) {
      session.lock();
      return;
    }
    const count = done < groups.length ? `${done} of ${groups.length} groups` : `${done} group${done === 1 ? '' : 's'}`;
    after([`Combined ${count}. Their rules moved with them.`, ...(problem ? [errorText(problem)] : []), ...warnings].join('\n'));
  };
  const leave = (g: DoctorGroup) => {
    try {
      getVault().doctorDismiss(g.members.map((m) => m.name));
      after();
    } catch (e) {
      failed(e);
    }
  };
  const rename = (g: DoctorGroup) => {
    try {
      getVault().doctorRename(g.renames);
      after();
    } catch (e) {
      failed(e);
    }
  };
  /** The pencil in the side-by-side view: one secret, renamed; the group stays open under its new id. */
  const renameOne = async (from: string, to: string): Promise<boolean> => {
    try {
      getVault().doctorRename([{ from, to }]);
    } catch (e) {
      failed(e);
      return false;
    }
    session.changed();
    const r = await scan(false);
    setOpenId(r?.groups.find((g) => g.members.some((m) => m.name === to))?.id);
    return true;
  };
  const open = report?.groups.find((g) => g.id === openId);

  return (
    <ScrollView style={{ flex: 1, backgroundColor: 'transparent' }} contentContainerStyle={styles.content} contentInsetAdjustmentBehavior="automatic">
      <View style={[styles.card, styles.intro, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Text style={{ color: t.text, fontSize: 15, flex: 1, lineHeight: 21 }}>
          {report
            ? `Checked ${report.checked} secrets. ${report.groups.length ? `${report.extra} could go by combining duplicates.` : 'No duplicates.'}${report.dismissed ? ` ${report.dismissed} you said to leave are hidden.` : ''}`
            : 'Find duplicates and old copies, and clean them up.'}
        </Text>
        {/* The main button only until there's a report: then each group's own action leads. */}
        <TextButton title={report ? 'Check again' : 'Look for duplicates'} primary={!report} onPress={() => void scan()} testID="doctor-scan" />
      </View>
      {busy && <ActivityIndicator color={t.accent} />}
      {error && <Text style={{ color: t.danger, fontSize: 14 }}>{error}</Text>}
      {report && report.groups.length === 0 && !busy && (
        <Text style={{ color: t.muted, fontSize: 15, textAlign: 'center', paddingTop: 24 }}>Your vault is tidy.</Text>
      )}
      {report && SECTIONS.map((s) => {
        const groups = report.groups.filter((g) => g.section === s.id);
        if (!groups.length) return null;
        return (
          <View key={s.id} style={{ gap: 10 }}>
            <View>
              <Text accessibilityRole="header" style={{ color: t.text, fontSize: 17, fontWeight: '700' }}>{s.title} ({groups.length})</Text>
              <Text style={{ color: t.muted, fontSize: 13 }}>{s.sub}</Text>
            </View>
            {s.id === 'safe' && (
              <View style={{ flexDirection: 'row' }}>
                <TextButton title={`Review the ${groups.length} safe one${groups.length === 1 ? '' : 's'}`} primary onPress={() => setReviewing(true)} testID="doctor-review" />
              </View>
            )}
            {groups.map((g) => (
              <View key={g.id} style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]} testID={`doctor-group-${g.id}`}>
                <Pressable accessibilityRole="button" accessibilityLabel={`Compare ${g.members.map((m) => m.name).join(', ')}`} onPress={() => setOpenId(g.id)} style={{ padding: 14, gap: 4 }}>
                  <Text style={{ color: t.text, fontSize: 15, fontWeight: '600' }}>{g.why}</Text>
                  {!!g.detail && <Text style={{ color: t.muted, fontSize: 13, lineHeight: 18 }}>{g.detail}</Text>}
                </Pressable>
                {g.members.map((m) => (
                  <View key={m.name} style={[styles.member, { borderTopColor: t.border }]}>
                    <SecretIcon icon={m.icon} color={m.color} size={30} />
                    <View style={{ flex: 1 }}>
                      <Text style={{ color: t.text, fontSize: 15, fontWeight: '600' }} numberOfLines={2}>{m.name}</Text>
                      <Text style={{ color: t.muted, fontSize: 13, lineHeight: 18 }}>
                        {[m.typeName, m.username, `changed ${dateLabel(Number(m.changedMs)).toLowerCase()}`, m.lastUsedMs !== undefined ? `used ${dateLabel(Number(m.lastUsedMs)).toLowerCase()}` : 'never used'].filter(Boolean).join('  ·  ')}
                      </Text>
                    </View>
                    {g.section !== 'apart' && m.name === g.keeper && (
                      <Text style={[styles.keep, { color: t.accent, backgroundColor: t.accentSoft }]}>Keep</Text>
                    )}
                  </View>
                ))}
                {g.rows.some((r) => r.differs) && (
                  <View style={[styles.rows, { borderTopColor: t.border }]}>
                    {g.rows.filter((r) => r.differs).map((r) => {
                      const folders = r.label === 'Folder';
                      const values = folders ? r.values.map((v) => v.replace(/\/+$/, '') || 'No folder') : r.values;
                      return (
                        <Text key={r.label} style={{ color: t.muted, fontSize: 13, lineHeight: 18 }}>
                          <Text style={{ color: t.text, fontWeight: '600' }}>{folders ? 'Folders' : r.label}: </Text>{values.join(folders ? ', ' : '  ·  ')}
                        </Text>
                      );
                    })}
                  </View>
                )}
                <View style={[styles.actions, { borderTopColor: t.border }]}>
                  <TextButton title="Compare" icon="eye" onPress={() => setOpenId(g.id)} testID={`doctor-open-${g.id}`} />
                  {g.section === 'apart' ? (
                    <>
                      {g.renames.length > 0 && <TextButton title={g.renames.length === 2 ? 'Rename both' : 'Rename them'} primary onPress={() => rename(g)} />}
                      <TextButton title="Leave as is" onPress={() => leave(g)} />
                    </>
                  ) : (
                    <>
                      <TextButton title={`Combine into ${g.members.find((m) => m.name === g.keeper)?.title ?? 'one'}`} primary onPress={() => combine(g)} />
                      <TextButton title="Not duplicates" onPress={() => leave(g)} />
                    </>
                  )}
                </View>
                {g.section === 'apart' && g.renames.length > 0 && (
                  <Text style={{ color: t.muted, fontSize: 12, paddingHorizontal: 14, paddingBottom: 12 }}>
                    {g.renames.map((r) => `${r.from} → ${r.to}`).join('\n')}
                  </Text>
                )}
              </View>
            ))}
          </View>
        );
      })}
      {reviewing && report && (
        <DoctorBatchSheet groups={report.groups.filter((g) => g.section === 'safe')} busy={working}
          onClose={() => setReviewing(false)} onCombine={(groups) => void combineSafe(groups)} />
      )}
      <DoctorGroupSheet group={open} busy={working} onClose={() => setOpenId(undefined)}
        onCombine={(keeper, others, choices) => open && combine(open, keeper, others, choices)}
        onDismiss={() => open && leave(open)} onRename={() => open && rename(open)} onRenameOne={renameOne} />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 20, gap: 18, paddingBottom: 48, maxWidth: 820, width: '100%', alignSelf: 'center' },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  intro: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, flexWrap: 'wrap' },
  member: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 14, minHeight: 54, borderTopWidth: StyleSheet.hairlineWidth },
  keep: { fontSize: 12, fontWeight: '700', paddingHorizontal: 8, paddingVertical: 3, borderRadius: 6, overflow: 'hidden' },
  rows: { padding: 14, gap: 4, borderTopWidth: StyleSheet.hairlineWidth },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, padding: 12, borderTopWidth: StyleSheet.hairlineWidth },
});
