/**
 * Android app shortcuts: long-press Keylo's icon for Search, Add a secret and Check passwords. Each
 * opens a keylo:// link (handled in App.tsx), behind the unlock as always. Assistants and launchers
 * can offer them too. They never carry or return a secret.
 */
const { withAndroidManifest, withDangerousMod, AndroidConfig } = require('expo/config-plugins');
const fs = require('fs');
const path = require('path');

const SHORTCUTS = [
  { id: 'search', label: 'Search', long: 'Search Keylo', url: 'keylo://search', icon: 'search' },
  { id: 'new', label: 'Add a secret', long: 'Add a secret', url: 'keylo://new', icon: 'add' },
  { id: 'check', label: 'Check passwords', long: 'Check your passwords', url: 'keylo://check', icon: 'check' },
];

function xml(pkg) {
  const items = SHORTCUTS.map(
    (s) => `  <shortcut
    android:shortcutId="${s.id}"
    android:enabled="true"
    android:icon="@mipmap/ic_launcher"
    android:shortcutShortLabel="@string/keylo_shortcut_${s.id}"
    android:shortcutLongLabel="@string/keylo_shortcut_${s.id}_long">
    <intent android:action="android.intent.action.VIEW" android:targetPackage="${pkg}" android:targetClass="${pkg}.MainActivity" android:data="${s.url}" />
  </shortcut>`,
  );
  return `<?xml version="1.0" encoding="utf-8"?>\n<shortcuts xmlns:android="http://schemas.android.com/apk/res/android">\n${items.join('\n')}\n</shortcuts>\n`;
}

function strings() {
  const rows = SHORTCUTS.flatMap((s) => [
    `  <string name="keylo_shortcut_${s.id}">${s.label}</string>`,
    `  <string name="keylo_shortcut_${s.id}_long">${s.long}</string>`,
  ]);
  return `<?xml version="1.0" encoding="utf-8"?>\n<resources>\n${rows.join('\n')}\n</resources>\n`;
}

module.exports = function withAppShortcuts(config) {
  config = withAndroidManifest(config, (c) => {
    const main = AndroidConfig.Manifest.getMainActivityOrThrow(c.modResults);
    main['meta-data'] = (main['meta-data'] ?? []).filter((m) => m.$['android:name'] !== 'android.app.shortcuts');
    main['meta-data'].push({ $: { 'android:name': 'android.app.shortcuts', 'android:resource': '@xml/keylo_shortcuts' } });
    return c;
  });
  return withDangerousMod(config, [
    'android',
    (c) => {
      const res = path.join(c.modRequest.platformProjectRoot, 'app', 'src', 'main', 'res');
      fs.mkdirSync(path.join(res, 'xml'), { recursive: true });
      fs.mkdirSync(path.join(res, 'values'), { recursive: true });
      fs.writeFileSync(path.join(res, 'xml', 'keylo_shortcuts.xml'), xml(c.android?.package ?? 'dev.keylo.app'));
      fs.writeFileSync(path.join(res, 'values', 'keylo_shortcuts.xml'), strings());
      return c;
    },
  ]);
};
