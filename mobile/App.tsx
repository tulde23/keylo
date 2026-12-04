import { DarkTheme, DefaultTheme, NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import * as SplashScreen from 'expo-splash-screen';
import { StatusBar } from 'expo-status-bar';
import React from 'react';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { IntroProvider } from './src/brand/Intro';
import type { Routes } from './src/navigation';
import DetailScreen from './src/screens/DetailScreen';
import EditScreen from './src/screens/EditScreen';
import ListScreen from './src/screens/ListScreen';
import LockScreen from './src/screens/LockScreen';
import SettingsScreen from './src/screens/SettingsScreen';
import { SessionProvider, useSession } from './src/session';
import { useTheme } from './src/theme';

// The native splash stays up until the intro's first frame, which matches it, is on screen. Then it
// goes at once: a fade (Android's default) would ghost the still mark over the moving key.
void SplashScreen.preventAutoHideAsync().catch(() => {});
SplashScreen.setOptions({ fade: false, duration: 0 });

const Stack = createNativeStackNavigator<Routes>();

function Main() {
  const t = useTheme();
  const { unlocked } = useSession();
  const base = t.dark ? DarkTheme : DefaultTheme;
  const navTheme = { ...base, colors: { ...base.colors, primary: t.accent, background: t.bg, card: t.bg, text: t.text, border: t.border } };

  return (
    <>
      <StatusBar style={t.dark ? 'light' : 'dark'} />
      {unlocked ? (
        <NavigationContainer theme={navTheme}>
          <Stack.Navigator screenOptions={{ headerTintColor: t.accent, headerTitleStyle: { color: t.text }, headerShadowVisible: false }}>
            <Stack.Screen name="List" component={ListScreen} options={{ title: 'Keylo', headerLargeTitle: true }} />
            <Stack.Screen name="Detail" component={DetailScreen} options={{ title: '' }} />
            <Stack.Screen name="Edit" component={EditScreen} options={{ presentation: 'modal' }} />
            <Stack.Screen name="Settings" component={SettingsScreen} options={{ title: 'Settings' }} />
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
