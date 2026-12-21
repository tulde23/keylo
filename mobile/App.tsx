import { createNavigationContainerRef, DarkTheme, DefaultTheme, NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import * as SplashScreen from 'expo-splash-screen';
import { StatusBar } from 'expo-status-bar';
import React, { useCallback, useEffect, useState } from 'react';
import { AppState, Linking, Platform, Text, View } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { IntroProvider } from './src/brand/Intro';
import HelpButton from './src/HelpButton';
import { linkTarget, type LinkTarget } from './src/links';
import type { Routes } from './src/navigation';
import BackupScreen from './src/screens/BackupScreen';
import PaperScreen from './src/screens/PaperScreen';
import ConflictsScreen from './src/screens/ConflictsScreen';
import HeldChangesScreen from './src/screens/HeldChangesScreen';
import ActivityScreen from './src/screens/ActivityScreen';
import TypesScreen from './src/screens/TypesScreen';
import TypeEditScreen from './src/screens/TypeEditScreen';
import DetailScreen from './src/screens/DetailScreen';
import EditScreen from './src/screens/EditScreen';
import HealthScreen from './src/screens/HealthScreen';
import ImportScreen from './src/screens/ImportScreen';
import ListScreen from './src/screens/ListScreen';
import LockScreen from './src/screens/LockScreen';
import SettingsScreen from './src/screens/SettingsScreen';
import SetupScreen, { setupInProgress } from './src/screens/SetupScreen';
import SyncScreen from './src/screens/SyncScreen';
import FoldersScreen from './src/screens/FoldersScreen';
import SecurityScreen from './src/screens/SecurityScreen';
import { Ambient } from './src/Ambient';
import DoctorScreen from './src/screens/DoctorScreen';
import { PanicPage } from './src/PanicPage';
import { Tools } from './src/screens/SecurityScreen';
import { DialogHost } from './src/Dialog';
import { SessionProvider, useSession } from './src/session';
import { onSynced, useBackgroundSync } from './src/sync/engine';
import { useTheme } from './src/theme';
import { refreshAutofillIndex } from './src/autofill/autofillIndex';
import KeyloAutofill from './modules/keylo-autofill';
import { iosExchange, registerExport } from './src/exchange';
import { getVault, onVaultChangedElsewhere } from './src/keylo';

// The native splash stays up until the intro's first frame, which matches it, is on screen. Then it
// goes at once: a fade (Android's default) would ghost the still mark over the moving key.
void SplashScreen.preventAutoHideAsync().catch(() => {});
SplashScreen.setOptions({ fade: false, duration: 0 });

/** On an iPad, screens keep a readable width, centered. The screen behind still spans the full
 *  width and keeps the theme background; only the content is narrowed. Headers span the screen. */
const CONTENT = { flex: 1, width: '100%', maxWidth: 760, alignSelf: 'center' } as const;
// The list stays full width so its rows line up with its large title, which the header places; on a
// tablet it's the desktop's layout, edge to edge. Settings, on a tablet, has its sections on the left.
const FULL_WIDTH = new Set(['List', 'Settings', 'Folders', 'Security']);
// Screens whose header has a large title that collapses as the list scrolls (iOS).
const LARGE_TITLE = new Set(['List']);
// Every screen sits on the theme's background with the desktop's glow behind it.
function ScreenFrame({ route, children }: { route: { name: string }; children: React.ReactElement }) {
  const t = useTheme();
  const content = FULL_WIDTH.has(route.name) ? children : <View style={CONTENT}>{children}</View>;
  // iOS collapses a large title only when the scroll view is first in the screen's chain of first
  // subviews, so there the glow comes after the content (it's faint and takes no touches).
  const glowLast = Platform.OS === 'ios' && LARGE_TITLE.has(route.name);
  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      {!glowLast && <Ambient />}
      {content}
      {glowLast && <Ambient />}
    </View>
  );
}
const readableWidth = (props: { route: { name: string }; children: React.ReactElement }) => <ScreenFrame {...props} />;

/** Android's native header title keeps one size whatever the font size setting: a Text title
 *  grows with it, as the rest of the screen does. iOS's own titles already follow Dynamic Type. */
function HeaderTitle({ children, tintColor }: { children: string; tintColor?: string }) {
  const t = useTheme();
  return <Text accessibilityRole="header" numberOfLines={1} style={{ color: tintColor === t.accent ? t.text : (tintColor ?? t.text), fontSize: 20, fontWeight: '500' }}>{children}</Text>;
}
const androidTitle = Platform.OS === 'android' ? (props: { children: string; tintColor?: string }) => <HeaderTitle {...props} /> : undefined;

const Stack = createNativeStackNavigator<Routes>();
const nav = createNavigationContainerRef<Routes>();

/** Where a keylo:// link wants to go: a join code from the desktop's QR code, an app shortcut, an assistant. */
function useLink(): [LinkTarget | undefined, () => void] {
  const [target, setTarget] = useState<LinkTarget>();
  useEffect(() => {
    const handle = (url: string | null) => {
      const t = linkTarget(url);
      if (t) setTarget(t);
    };
    void Linking.getInitialURL().then(handle);
    const sub = Linking.addEventListener('url', (e) => handle(e.url));
    return () => sub.remove();
  }, []);
  const clear = useCallback(() => setTarget(undefined), []);
  return [target, clear];
}

function Main() {
  const t = useTheme();
  const { unlocked, revision, changed, justCreated, opening, opened } = useSession();
  const [navReady, setNavReady] = useState(false);
  const [link, clearLink] = useLink();

  // Sync in the background while unlocked and on screen; lists reload when something arrived.
  useBackgroundSync(unlocked, revision);
  // Autofill suggestions name logins from an index kept while unlocked (Android's sealed index; iOS's
  // credential identity store). Rewritten on unlock, on a change, and on coming back to Keylo: iOS
  // only takes the logins while Keylo is turned on in AutoFill & Passwords, which is often done in
  // the Settings app after unlocking.
  useEffect(() => {
    if (!unlocked) return;
    refreshAutofillIndex();
    const sub = AppState.addEventListener('change', (state) => state === 'active' && refreshAutofillIndex());
    return () => sub.remove();
  }, [unlocked, revision]);
  // Lists reload when Keylo comes back to the screen (the fill screen may have saved a login while it
  // was away), and when the fill screen saves one while Keylo's screens are open.
  useEffect(() => {
    if (!unlocked) return;
    const sub = AppState.addEventListener('change', (state) => state === 'active' && getVault().status().unlocked && changed());
    const off = onVaultChangedElsewhere(changed);
    return () => {
      sub.remove();
      off();
    };
  }, [unlocked, changed]);
  // Moving between password managers. Android: list Keylo as an app others can bring logins in from.
  useEffect(() => {
    if (unlocked) registerExport();
  }, [unlocked]);
  // iOS 26: another app's export sheet opened Keylo to hand over its logins: show them on Import.
  const [importWaiting, setImportWaiting] = useState(() => iosExchange && !!KeyloAutofill?.hasPendingImport?.());
  useEffect(() => {
    if (!iosExchange || !KeyloAutofill?.addListener) return;
    const sub = KeyloAutofill.addListener('onImportRequest', () => setImportWaiting(true));
    const active = AppState.addEventListener('change', (state) => state === 'active' && KeyloAutofill?.hasPendingImport?.() && setImportWaiting(true));
    return () => {
      sub.remove();
      active.remove();
    };
  }, []);
  useEffect(() => {
    if (unlocked && navReady && importWaiting && nav.isReady()) {
      setImportWaiting(false);
      nav.navigate('Import', { fromApp: Date.now() });
    }
  }, [unlocked, navReady, importWaiting]);
  useEffect(() => onSynced((r) => r && (r.received > 0 || r.conflicts.length > 0) && changed()), [changed]);

  // A link opens its screen once Keylo is unlocked (a join link: Settings → Sync with its code).
  useEffect(() => {
    if (unlocked && navReady && link && nav.isReady()) {
      if (link.screen === 'List') nav.navigate('List', link.params);
      else (nav.navigate as (screen: string, params?: object) => void)(link.screen, link.params ?? undefined);
      clearLink();
    }
  }, [unlocked, navReady, link, clearLink]);
  // A new vault in place of a lost one: open where the secrets come back from (Sync or Backup).
  useEffect(() => {
    if (unlocked && navReady && opening && nav.isReady()) {
      nav.navigate(opening);
      opened();
    }
  }, [unlocked, navReady, opening, opened]);
  useEffect(() => {
    if (!unlocked) setNavReady(false);
  }, [unlocked]);
  const base = t.dark ? DarkTheme : DefaultTheme;
  const navTheme = { ...base, colors: { ...base.colors, primary: t.accent, background: 'transparent', card: t.bg, text: t.text, border: t.border } };

  return (
    <>
      <StatusBar style={t.dark ? 'light' : 'dark'} />
      {unlocked ? (
        <NavigationContainer ref={nav} theme={navTheme} onReady={() => setNavReady(true)}>
          <Stack.Navigator initialRouteName={justCreated || setupInProgress() ? 'Setup' : 'List'} screenOptions={{ headerTintColor: t.accent, headerTitleStyle: { color: t.text }, headerShadowVisible: false, headerTitle: androidTitle }} screenLayout={readableWidth}>
            <Stack.Screen name="List" component={ListScreen} options={{ title: 'Keylo', headerLargeTitle: true }} />
            <Stack.Screen name="Detail" component={DetailScreen} options={{ title: '' }} />
            <Stack.Screen name="Edit" component={EditScreen} options={{ presentation: 'modal' }} />
            <Stack.Screen name="Settings" component={SettingsScreen} options={{ title: 'Settings', headerRight: () => <HelpButton topic="Settings" /> }} />
            <Stack.Screen name="Sync" component={SyncScreen} options={{ title: 'Sync', headerRight: () => <HelpButton topic="Sync" /> }} />
            <Stack.Screen name="Backup" component={BackupScreen} options={{ title: 'Backup', headerRight: () => <HelpButton topic="Backup" /> }} />
            <Stack.Screen name="Paper" component={PaperScreen} options={{ title: 'Paper copy' }} />
            <Stack.Screen name="Health" component={HealthScreen} options={{ title: 'Passwords', headerRight: () => <HelpButton topic="Health" /> }} />
            <Stack.Screen name="Import" component={ImportScreen} options={{ title: 'Import', headerRight: () => <HelpButton topic="Import" /> }} />
            <Stack.Screen name="Setup" component={SetupScreen} options={{ headerShown: false, gestureEnabled: false }} />
            <Stack.Screen name="Conflicts" component={ConflictsScreen} options={{ title: 'Sync conflicts', headerRight: () => <HelpButton topic="Conflicts" /> }} />
            <Stack.Screen name="Activity" component={ActivityScreen} options={{ title: 'Activity', headerRight: () => <HelpButton topic="Activity" /> }} />
            <Stack.Screen name="HeldChanges" component={HeldChangesScreen} options={{ title: 'Rule changes', headerRight: () => <HelpButton topic="HeldChanges" /> }} />
            <Stack.Screen name="Folders" component={FoldersScreen} options={{ title: 'Folders', headerRight: () => <HelpButton topic="Folders" /> }} />
            <Stack.Screen name="Security" component={SecurityScreen} options={{ title: 'Security' }} />
            <Stack.Screen name="Doctor" component={DoctorScreen} options={{ title: 'Doctor', headerRight: () => <HelpButton topic="Doctor" /> }} />
            <Stack.Screen name="Panic" component={PanicPage} options={{ title: 'Panic button', headerRight: () => <HelpButton topic="Panic" /> }} />
            <Stack.Screen name="PasswordGenerator" component={Tools} options={{ title: 'Password generator' }} />
            <Stack.Screen name="Types" component={TypesScreen} options={{ title: 'Secret types', headerRight: () => <HelpButton topic="Types" /> }} />
            <Stack.Screen name="TypeEdit" component={TypeEditScreen} options={{ presentation: 'modal' }} />
          </Stack.Navigator>
        </NavigationContainer>
      ) : (
        <LockScreen />
      )}
      <DialogHost />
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
