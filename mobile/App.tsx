import { createNavigationContainerRef, DarkTheme, DefaultTheme, NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import * as SplashScreen from 'expo-splash-screen';
import { StatusBar } from 'expo-status-bar';
import { syncCodeFromText } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { Linking } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { IntroProvider } from './src/brand/Intro';
import type { Routes } from './src/navigation';
import BackupScreen from './src/screens/BackupScreen';
import ConflictsScreen from './src/screens/ConflictsScreen';
import DetailScreen from './src/screens/DetailScreen';
import EditScreen from './src/screens/EditScreen';
import HealthScreen from './src/screens/HealthScreen';
import ImportScreen from './src/screens/ImportScreen';
import ListScreen from './src/screens/ListScreen';
import LockScreen from './src/screens/LockScreen';
import SettingsScreen from './src/screens/SettingsScreen';
import SyncScreen from './src/screens/SyncScreen';
import { SessionProvider, useSession } from './src/session';
import { onSynced, useBackgroundSync } from './src/sync/engine';
import { useTheme } from './src/theme';

// The native splash stays up until the intro's first frame, which matches it, is on screen. Then it
// goes at once: a fade (Android's default) would ghost the still mark over the moving key.
void SplashScreen.preventAutoHideAsync().catch(() => {});
SplashScreen.setOptions({ fade: false, duration: 0 });

const Stack = createNativeStackNavigator<Routes>();
const nav = createNavigationContainerRef<Routes>();

/** A join code from a keylo://sync/join link (the desktop's QR code, opened by the phone's camera). */
function useJoinLink(): [string | undefined, () => void] {
  const [code, setCode] = useState<string>();
  useEffect(() => {
    const handle = (url: string | null) => {
      if (!url || !/^keylo:\/\/sync\/join/i.test(url)) return;
      try {
        setCode(syncCodeFromText(url));
      } catch {
        // Not a usable code: the Sync screen's scanner says why when it's scanned there.
      }
    };
    void Linking.getInitialURL().then(handle);
    const sub = Linking.addEventListener('url', (e) => handle(e.url));
    return () => sub.remove();
  }, []);
  const clear = useCallback(() => setCode(undefined), []);
  return [code, clear];
}

function Main() {
  const t = useTheme();
  const { unlocked, revision, changed } = useSession();
  const [navReady, setNavReady] = useState(false);
  const [joinCode, clearJoinCode] = useJoinLink();

  // Sync in the background while unlocked and on screen; lists reload when something arrived.
  useBackgroundSync(unlocked, revision);
  useEffect(() => onSynced((r) => r && (r.received > 0 || r.conflicts.length > 0) && changed()), [changed]);

  // A join link opens Settings → Sync with its code, once Keylo is unlocked.
  useEffect(() => {
    if (unlocked && navReady && joinCode && nav.isReady()) {
      nav.navigate('Sync', { code: joinCode });
      clearJoinCode();
    }
  }, [unlocked, navReady, joinCode, clearJoinCode]);
  useEffect(() => {
    if (!unlocked) setNavReady(false);
  }, [unlocked]);
  const base = t.dark ? DarkTheme : DefaultTheme;
  const navTheme = { ...base, colors: { ...base.colors, primary: t.accent, background: t.bg, card: t.bg, text: t.text, border: t.border } };

  return (
    <>
      <StatusBar style={t.dark ? 'light' : 'dark'} />
      {unlocked ? (
        <NavigationContainer ref={nav} theme={navTheme} onReady={() => setNavReady(true)}>
          <Stack.Navigator screenOptions={{ headerTintColor: t.accent, headerTitleStyle: { color: t.text }, headerShadowVisible: false }}>
            <Stack.Screen name="List" component={ListScreen} options={{ title: 'Keylo', headerLargeTitle: true }} />
            <Stack.Screen name="Detail" component={DetailScreen} options={{ title: '' }} />
            <Stack.Screen name="Edit" component={EditScreen} options={{ presentation: 'modal' }} />
            <Stack.Screen name="Settings" component={SettingsScreen} options={{ title: 'Settings' }} />
            <Stack.Screen name="Sync" component={SyncScreen} options={{ title: 'Sync' }} />
            <Stack.Screen name="Backup" component={BackupScreen} options={{ title: 'Backup' }} />
            <Stack.Screen name="Health" component={HealthScreen} options={{ title: 'Check passwords' }} />
            <Stack.Screen name="Import" component={ImportScreen} options={{ title: 'Import' }} />
            <Stack.Screen name="Conflicts" component={ConflictsScreen} options={{ title: 'Sync conflicts' }} />
          </Stack.Navigator>
        </NavigationContainer>
      ) : (
        <LockScreen />
      )}
    </>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <SessionProvider>
        <IntroProvider>
          <Main />
        </IntroProvider>
      </SessionProvider>
    </SafeAreaProvider>
  );
}
