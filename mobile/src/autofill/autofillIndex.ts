/**
 * Keeps Android's autofill index current: the logins the suggestions under a form name while Keylo
 * is locked (names, usernames, addresses; no passwords, no app-only secrets), and the passkeys the
 * system offers (names and sites, never keys). Rewritten whenever Keylo is unlocked and something changed.
 */
import { Platform } from 'react-native';

import KeyloAutofill from '../../modules/keylo-autofill';
import { getVault } from '../keylo';

export function refreshAutofillIndex(): void {
  if (!KeyloAutofill) return;
  try {
    if (!getVault().status().unlocked) return;
    // Passkeys (Android 14+'s passkey screen) need theirs whatever "Show matching logins" says.
    if (Platform.OS === 'android') KeyloAutofill.setPasskeys(JSON.stringify(getVault().passkeyEntries()));
    if (!KeyloAutofill.isSupported() || !KeyloAutofill.showsMatches()) return;
    KeyloAutofill.setIndex(JSON.stringify(getVault().autofillIndex()));
  } catch {
    // Not worth failing anything over: the suggestions just say "Fill with Keylo".
  }
}
