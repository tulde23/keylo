/**
 * Keeps Android's autofill index current: the logins the suggestions under a form name while Keylo
 * is locked (names, usernames, addresses; no passwords, no app-only secrets). Rewritten whenever
 * Keylo is unlocked and something changed.
 */
import KeyloAutofill from '../../modules/keylo-autofill';
import { getVault } from '../keylo';

export function refreshAutofillIndex(): void {
  if (!KeyloAutofill?.isSupported() || !KeyloAutofill.showsMatches()) return;
  try {
    if (!getVault().status().unlocked) return;
    KeyloAutofill.setIndex(JSON.stringify(getVault().autofillIndex()));
  } catch {
    // Not worth failing anything over: the suggestions just say "Fill with Keylo".
  }
}
