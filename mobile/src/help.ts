/**
 * The phone app's in-app help: a short note for each screen, shown by the ⓘ in its header (see
 * `HelpButton`). Each says what the screen is for in a sentence or two and links to the part of the
 * keylo.dev guide that covers it. Keep them short and plain; the guide has the detail. The desktop
 * app keeps its own notes in app/src/help.ts.
 */
import type { Routes } from './navigation';

export type HelpTopic = {
  title: string;
  text: string;
  /** A keylo.dev docs path, with an optional #section, e.g. "mobile-app#back-up-and-restore". */
  doc?: string;
};

export const HELP = {
  Settings: {
    title: 'Settings',
    text: 'How Keylo locks, how long copied values stay on the clipboard, its look, AutoFill, and syncing with your other devices.',
    doc: 'mobile-app#settings',
  },
  Sync: {
    title: 'Sync',
    text: 'Keep the same secrets on your phones, tablets and computers, through a cloud drive you choose. Start syncing here, or join devices that already sync. Your secrets stay encrypted on the way and in the drive.',
    doc: 'sync',
  },
  Backup: {
    title: 'Backup',
    text: 'Save all your secrets to one file locked with a password you choose, or bring them back from one. Keep the file somewhere other than this device.',
    doc: 'mobile-app#back-up-and-restore',
  },
  Health: {
    title: 'Passwords',
    text: 'Finds passwords that are easy to guess, used in more than one place, or not changed in a year, logins without a one-time code, and logins with no website, which AutoFill never offers. The check runs on this device.',
    doc: 'mobile-app#check-your-passwords',
  },
  Import: {
    title: 'Import',
    text: 'Bring in passwords from another password manager: straight from another app on this device, or from a file it exported. You see what was found before anything is added.',
    doc: 'mobile-app#import-from-another-password-manager',
  },
  Conflicts: {
    title: 'Sync conflicts',
    text: 'A secret was changed here and on another device before they synced. Pick the version to keep, or keep both.',
    doc: 'mobile-app#when-a-secret-changed-in-two-places',
  },
  Activity: {
    title: 'Activity',
    text: 'Every change to your secrets on this phone. With sync, All devices adds what your other devices shared, including which secrets they used. Names only, never values.',
    doc: 'mobile-app#activity',
  },
  HeldChanges: {
    title: 'Rule changes',
    text: 'Another device made the rules for a secret or folder looser. Keylo keeps the stricter rules here until you review the change.',
    doc: 'mobile-app#review-rule-changes-from-your-other-devices',
  },
  Doctor: {
    title: 'Doctor',
    text: 'Finds secrets saved twice, old copies and look-alikes, and helps you keep one of each. Nothing changes until you choose.',
    doc: 'mobile-app#clean-up-duplicates',
  },
  Folders: {
    title: 'Folders',
    text: 'Make, rename, move and delete folders. Tap a folder to open it; the pencil changes its name, icon, color and pin.',
    doc: 'mobile-app#folders',
  },
  Panic: {
    title: 'Panic button',
    text: 'Think an account, a device or your vault was exposed? Say what, and Keylo lists the passwords to change, most important first. Check each one off as you go.',
    doc: 'panic-button',
  },
  Types: {
    title: 'Secret types',
    text: 'A type gives a secret its fields. Make your own types, change their fields, or change the icon and color of any type. Changes reach your other devices when they sync.',
    doc: 'mobile-app#secret-types',
  },
} satisfies Partial<Record<keyof Routes, HelpTopic>>;

export type HelpKey = keyof typeof HELP;

export const docsUrl = (doc: string) => {
  const [page, section] = doc.split('#');
  return `https://keylo.dev/docs/${page}/${section ? `#${section}` : ''}`;
};
