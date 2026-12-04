/**
 * Whether the vault is unlocked, and locking it again: by hand, or after the app has been away from
 * the screen for the chosen time.
 */
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState } from 'react-native';
import type { MobileSettings } from 'keylo-rn';

import { clearClipboardIfDue, getVault, lockVault } from './keylo';

interface Session {
  unlocked: boolean;
  /** Bumped whenever secrets change, so lists reload. */
  revision: number;
  settings: MobileSettings;
  markUnlocked(): void;
  lock(): void;
  changed(): void;
  saveSettings(s: MobileSettings): void;
}

const SessionContext = createContext<Session | undefined>(undefined);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [unlocked, setUnlocked] = useState(() => getVault().status().unlocked);
  const [revision, setRevision] = useState(0);
  const [settings, setSettings] = useState<MobileSettings>(() => getVault().settings());
  const leftAt = useRef<number | undefined>(undefined);

  const lock = useCallback(() => {
    lockVault();
    setUnlocked(false);
  }, []);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      // Only "background" is leaving: "inactive" is a system prompt (Face ID) or a glance at the
      // app switcher.
      if (state === 'background') {
        leftAt.current ??= Date.now();
        if (settings.lockAfterSeconds === 0) lock();
      } else if (state === 'active') {
        clearClipboardIfDue();
        const away = leftAt.current === undefined ? -1 : Date.now() - leftAt.current;
        leftAt.current = undefined;
        if (away >= 0 && getVault().status().unlocked && away >= settings.lockAfterSeconds * 1000) lock();
      }
    });
    return () => sub.remove();
  }, [lock, settings.lockAfterSeconds]);

  const value = useMemo<Session>(
    () => ({
      unlocked,
      revision,
      settings,
      markUnlocked: () => setUnlocked(true),
      lock,
      changed: () => setRevision((r) => r + 1),
      saveSettings: (s) => {
        getVault().setSettings(s);
        setSettings(s);
      },
    }),
    [unlocked, revision, settings, lock],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error('useSession outside SessionProvider');
  return s;
}
