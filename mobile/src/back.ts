/**
 * Android's Back button and gesture, for a screen with steps or levels of its own (setup's steps, a
 * folder inside a folder): Back goes one step back instead of leaving the screen. `onBack` returns
 * true when it handled Back; false lets Back do what it always does. Only while the screen is in front.
 */
import { useFocusEffect } from '@react-navigation/native';
import { useCallback, useEffect, useRef } from 'react';
import { BackHandler } from 'react-native';

export function useBack(onBack: () => boolean, enabled = true): void {
  const latest = useRef(onBack);
  useEffect(() => {
    latest.current = onBack;
  });
  useFocusEffect(
    useCallback(() => {
      if (!enabled) return undefined;
      const sub = BackHandler.addEventListener('hardwareBackPress', () => latest.current());
      return () => sub.remove();
    }, [enabled]),
  );
}

/** The same, for a panel or sheet that isn't a screen of its own (no navigation focus to follow). */
export function useBackWhile(open: boolean, onBack: () => boolean): void {
  const latest = useRef(onBack);
  useEffect(() => {
    latest.current = onBack;
  });
  useEffect(() => {
    if (!open) return undefined;
    const sub = BackHandler.addEventListener('hardwareBackPress', () => latest.current());
    return () => sub.remove();
  }, [open]);
}
