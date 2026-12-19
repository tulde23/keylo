/**
 * Whether the vault is unlocked, and locking it again: by hand, or after the app has been away from
 * the screen for the chosen time.
 */
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState } from 'react-native';
import { onSynced } from './sync/engine';
import type { MobileSettings } from 'keylo-rn';

import { cancelBackgroundLock, clearClipboardIfDue, getVault, lastUnlockAt, lockVault, markUsed, onBackgroundLockDue, scheduleBackgroundLock } from './keylo';

interface Session {
  unlocked: boolean;
  /** Bumped whenever secrets change, so lists reload. */
  revision: number;
  settings: MobileSettings;
  /** True right after this device's vault was created, until setup is finished or skipped. */
  justCreated: boolean;
  /** `created`: the vault was just made (so the first-run setup shows). `open`: a screen to open
   *  once unlocked (the recovery choices: Sync to bring secrets back, Backup to restore a file). */
  markUnlocked(created?: boolean, open?: 'Sync' | 'Backup'): void;
  /** The screen markUnlocked asked to open, until it's opened. */
  opening?: 'Sync' | 'Backup';
  opened(): void;
  setupDone(): void;
  lock(): void;
  changed(): void;
  saveSettings(s: MobileSettings): void;
}

const SessionContext = createContext<Session | undefined>(undefined);

/**
 * `autoLock`: lock after the app has been away for the chosen time. Off for the autofill fill screen,
 * which shares this JS runtime and this vault with the app: it locks (or not) on its own way out, and
 * its AppState events are the whole app's.
 */
/** Locked with Lock now (not by time running out): the lock screen then waits for a tap on Unlock
 *  instead of asking at once. Read once by the lock screen. */
let lockedByHand = false;
export function takeLockedByHand(): boolean {
  const was = lockedByHand;
  lockedByHand = false;
  return was;
}

export function SessionProvider({ children, autoLock = true }: { children: React.ReactNode; autoLock?: boolean }) {
  const [unlocked, setUnlocked] = useState(() => getVault().status().unlocked);
  const [revision, setRevision] = useState(0);
  const [justCreated, setJustCreated] = useState(false);
  const [opening, setOpening] = useState<'Sync' | 'Backup'>();
  const [settings, setSettings] = useState<MobileSettings>(() => getVault().settings());
  const leftAt = useRef<number | undefined>(undefined);

  // The color theme is shared by your devices: re-read settings after each sync, in case another
  // device chose a new one.
  useEffect(() => onSynced(() => {
    const next = getVault().settings();
    setSettings((cur) => (cur.theme === next.theme ? cur : { ...cur, theme: next.theme }));
  }), []);

  const autoLock_ = useCallback(() => {
    lockVault();
    setUnlocked(false);
  }, []);
  // What screens call (Lock now, or a lock found while using it): on screen, so it was done by hand.
  const lock = useCallback(() => {
    lockedByHand = AppState.currentState === 'active';
    autoLock_();
  }, [autoLock_]);

  // The lock time ran out while Keylo was away: drop the key now, not when it's next opened. (The
  // native side fires this from a timer or alarm, or on iPhone just before iOS suspends the app.)
  useEffect(() => {
    if (!autoLock) return;
    return onBackgroundLockDue(() => {
      if (AppState.currentState === 'active') return;
      if (getVault().status().unlocked) autoLock_();
    });
  }, [autoLock, autoLock_]);

  useEffect(() => {
    if (!autoLock) return;
    const sub = AppState.addEventListener('change', (state) => {
      // Only "background" is leaving: "inactive" is a system prompt (Face ID) or a glance at the
      // app switcher.
      if (state === 'background') {
        leftAt.current ??= Date.now();
        markUsed();
        if (settings.lockAfterSeconds === 0) autoLock_();
        else scheduleBackgroundLock(settings.lockAfterSeconds);
      } else if (state === 'active') {
        cancelBackgroundLock();
        clearClipboardIfDue();
        const away = leftAt.current === undefined ? -1 : Date.now() - leftAt.current;
        leftAt.current = undefined;
        // Unlocked while away (the autofill fill screen asked the person): that unlock counts here
        // too, for the usual lock time, so coming back right after a fill doesn't ask again.
        const fresh = settings.lockAfterSeconds > 0 && Date.now() - lastUnlockAt() < settings.lockAfterSeconds * 1000;
        if (fresh && getVault().status().unlocked) {
          setUnlocked(true);
          return;
        }
        if (away >= 0 && getVault().status().unlocked && away >= settings.lockAfterSeconds * 1000) autoLock_();
        // The vault is shared with the autofill fill screen, which may have locked it, or left it
        // unlocked while this showed the lock screen. Agree with it, never by unlocking.
        setUnlocked((shown) => {
          const actual = getVault().status().unlocked;
          if (shown && !actual) return false;
          if (!shown && actual) lockVault();
          return shown;
        });
      }
    });
    return () => sub.remove();
  }, [autoLock, autoLock_, settings.lockAfterSeconds]);

  const value = useMemo<Session>(
    () => ({
      unlocked,
      revision,
      settings,
      justCreated,
      markUnlocked: (created?: boolean, open?: 'Sync' | 'Backup') => { if (created) setJustCreated(true); setOpening(open); setUnlocked(true); },
      opening,
      opened: () => setOpening(undefined),
      setupDone: () => setJustCreated(false),
      lock,
      changed: () => setRevision((r) => r + 1),
      saveSettings: (s) => {
        getVault().setSettings(s);
        setSettings(s);
      },
    }),
    [unlocked, revision, settings, lock, justCreated, opening],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error('useSession outside SessionProvider');
  return s;
}
