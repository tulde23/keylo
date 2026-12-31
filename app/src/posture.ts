// How the app names the security score and its checks, in plain words (Security → Score, Setup, the footer).

/**
 * The score in words. Not "Hardened" or "Balanced": those read like the security profile's levels
 * (Relaxed, Balanced, Careful, Paranoid), and the score measures something else: how this install is
 * set up. Passwords aren't in it; Security → Passwords checks those.
 */
export function scoreWords(score: number): string {
  return score >= 80 ? "Strong setup" : score >= 55 ? "Fair setup" : "Weak setup";
}

/** A check's name, in plain words. */
export const PLAIN_CHECK: Record<string, string> = {
  "presence-gate": "Identity check before use",
  "session-window": "Short unlock window",
  "program-reads": "Programs ask each time",
  "at-rest": "Sealed on disk",
  "master-passphrase": "Master passphrase",
  "emergency-code": "Emergency code",
  "access-keys": "Scoped agent keys",
  "agent-exposure": "Secrets with limits",
  "ambient-unlock": "No standing unlock",
  clipboard: "Clipboard clears itself",
  "audit-log": "Activity history kept",
  environment: "Clean environment",
  "prod-guard": "Production asks first",
  headless: "Headless access",
  sync: "Approved devices only",
  "screen-lock": "Screen lock",
  quantum: "Ready for quantum computers",
  "settings-protection": "Rules signed",
};
