// The security profile and "How will you use Keylo?": how the app names, colors and describes them.
// The levels' settings come from the core (keylo-core/src/profile.rs) through api.securityProfile.
import type { ProfileSettings } from "./api";

export type Level = "relaxed" | "balanced" | "careful" | "paranoid";
export type Usage = "passwords" | "developer" | "all";

export const LEVELS: { id: Level; label: string; short: string; blurb: string; notches: number }[] = [
  { id: "relaxed", label: "Relaxed", short: "Asks least", blurb: "Asks the least. For a home computer only you use.", notches: 1 },
  { id: "balanced", label: "Balanced", short: "Keylo's defaults", blurb: "Keylo's defaults. Good for most people.", notches: 2 },
  { id: "careful", label: "Careful", short: "Asks more", blurb: "Shorter unlocks, and agents need more approvals.", notches: 3 },
  { id: "paranoid", label: "Paranoid", short: "Asks every time", blurb: "Asks every time. For shared or work computers.", notches: 4 },
];

export const levelInfo = (id: string | null | undefined) => LEVELS.find((l) => l.id === id);

export const USAGES: { id: Usage; title: string; sub: string }[] = [
  { id: "passwords", title: "Passwords and logins", sub: "Websites, cards, notes and codes. The keylo command, agents and apps can't use your secrets." },
  { id: "developer", title: "Passwords plus developer keys", sub: "Adds API keys, the keylo command and links to other vaults. Agents and apps still can't." },
  { id: "all", title: "All of it, including AI agents", sub: "Adds agents, apps, sandboxes and access keys." },
];

export const usageInfo = (id: string) => USAGES.find((u) => u.id === id) ?? USAGES[2];

/** Whether a screen or section for agents / the command line shows at this usage. */
export const showsAgents = (u: string) => u === "all";
export const showsDeveloper = (u: string) => u !== "passwords";

const minutes = (m: number) => (m >= 60 && m % 60 === 0 ? (m === 60 ? "1 hour" : `${m / 60} hours`) : m === 1 ? "1 minute" : `${m} minutes`);
const seconds = (s: number) => (s >= 60 && s % 60 === 0 ? (s === 60 ? "1 minute" : `${s / 60} minutes`) : `${s} seconds`);

/** What a level sets, row by row, in words. `verifier`: "Windows Hello", "Touch ID"… */
export function describe(s: ProfileSettings, verifier: string): { key: keyof ProfileSettings; label: string; value: string }[] {
  return [
    { key: "hello", label: `Ask for ${verifier}`, value: s.hello === "always" ? "Every time" : s.hello === "never" ? "Never" : "Once per session" },
    { key: "sessionMinutes", label: "One unlock lasts", value: s.hello === "always" ? "Each use" : minutes(s.sessionMinutes) },
    { key: "changeWindowMinutes", label: "Changes without asking", value: s.changeWindowMinutes === 0 ? "Always ask" : minutes(s.changeWindowMinutes) },
    { key: "clipboardSeconds", label: "Clear the clipboard", value: `After ${seconds(s.clipboardSeconds)}` },
    { key: "auditRetentionDays", label: "Activity kept", value: s.auditRetentionDays === 0 ? "Forever" : s.auditRetentionDays === 365 ? "1 year" : `${s.auditRetentionDays} days` },
    { key: "shortcutsStartWithoutAsking", label: "Shortcuts start apps", value: s.shortcutsStartWithoutAsking ? "Without asking" : "After asking" },
    { key: "programReadMinutes", label: "Programs not started from Keylo", value: s.programReadMinutes ? `Remembered for ${minutes(s.programReadMinutes)}` : "Ask every time" },
    { key: "newKeyChanges", label: "New access keys: agent changes", value: s.newKeyChanges === "ask" ? "Ask each time" : s.newKeyChanges === "block" ? "Refused" : "Allowed" },
    { key: "newKeyExpiryDays", label: "New access keys expire", value: s.newKeyExpiryDays ? `After ${s.newKeyExpiryDays} days` : "Never" },
    { key: "hideAlwaysAllow", label: "\"Always allow\" in approvals", value: s.hideAlwaysAllow ? "Hidden" : "Shown" },
    { key: "keepCodesSeparate", label: "2FA codes in logins with passwords", value: s.keepCodesSeparate ? "Not allowed" : "Allowed" },
  ];
}

/** What the looser settings open you up to, for the ones chosen. Docs: fewer-prompts.md says the same. */
export function risksOf(s: Pick<ProfileSettings, "hello" | "sessionMinutes" | "shortcutsStartWithoutAsking" | "programReadMinutes">, verifier: string): { id: string; title: string; text: string }[] {
  const out: { id: string; title: string; text: string }[] = [];
  if (s.hello === "never") {
    // The rest don't add to this: nothing asks.
    return [{ id: "never", title: "Never asking", text: `Any program running as you, AI agents included, can use or read your secrets without ${verifier}. Only your computer sign-in protects them.` }];
  }
  if (s.hello === "session" && s.sessionMinutes > 60) {
    out.push({ id: "session", title: `Staying unlocked for ${minutes(s.sessionMinutes)}`, text: "Someone at your computer, or a program running as you, has longer to use your secrets after one unlock." });
  }
  if (s.shortcutsStartWithoutAsking) {
    out.push({ id: "shortcuts", title: "Shortcuts that don't ask", text: "While Keylo is unlocked, any program running as you can start your apps. Each app still gets only its own secrets." });
  }
  if (s.hello === "session" && s.programReadMinutes > 0) {
    out.push({ id: "programs", title: `Remembering programs for ${minutes(s.programReadMinutes)}`, text: "Another program running as you could pose as the one you approved, and use those same secrets without asking until the time is up. Starting the app from Keylo is safer." });
  }
  return out;
}

const SETUP_KEY = "keylo.setupDone";
/** The setup wizard or card was finished or put off on this device. */
export const setupDismissed = () => localStorage.getItem(SETUP_KEY) === "1";
export const dismissSetup = () => localStorage.setItem(SETUP_KEY, "1");
