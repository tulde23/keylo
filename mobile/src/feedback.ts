/**
 * Send feedback: a GitHub issue for a problem, a discussion for an idea or a question, or an email.
 * The same links as keylo-core's feedback.rs (the desktop app and `keylo feedback`): keep them in
 * step. Each says which Keylo and which system, never anything from the vault.
 *
 * And, now and then, the store's own "rate this app" prompt, after something went well.
 */
import { File, Paths } from 'expo-file-system';
import * as StoreReview from 'expo-store-review';
import { Linking, Platform } from 'react-native';

import { versionText } from './layout';

const REPO = 'https://github.com/tulde23/keylo';
export const SUPPORT_EMAIL = 'support@keylo.dev';

/** Keylo's page in Google Play. The App Store's needs the app's id, which it gets once it's listed. */
export const STORE_PAGE = Platform.OS === 'android' ? 'https://play.google.com/store/apps/details?id=dev.keylo.app' : undefined;

function app(): string {
  if (Platform.OS === 'ios') return Platform.isPad ? 'iPad app' : 'iPhone app';
  return 'Android app';
}

function system(): string {
  return Platform.OS === 'ios' ? `${Platform.isPad ? 'iPadOS' : 'iOS'} ${Platform.Version}` : `Android (API ${Platform.Version})`;
}

const enc = encodeURIComponent;

export type FeedbackKind = 'bug' | 'idea' | 'question' | 'email';

export function feedbackUrl(kind: FeedbackKind): string {
  switch (kind) {
    case 'bug':
      return `${REPO}/issues/new?template=bug.yml&version=${enc(`${versionText()} (${app()})`)}&platform=${enc(system())}`;
    case 'idea':
      return `${REPO}/discussions/new?category=ideas`;
    case 'question':
      return `${REPO}/discussions/new?category=q-a`;
    case 'email':
      return `mailto:${SUPPORT_EMAIL}?subject=${enc('Keylo feedback')}&body=${enc(`\n\n\n---\nKeylo ${versionText()} (${app()})\n${system()}\n`)}`;
  }
}

export function sendFeedback(kind: FeedbackKind): Promise<void> {
  return Linking.openURL(feedbackUrl(kind)).then(() => undefined);
}

// ---- The store's rating prompt ----

/** When Keylo first counted, how many good moments since, and when it last asked. Not secret. */
interface ReviewState {
  first: number;
  good: number;
  asked?: number;
}

const DAY = 24 * 60 * 60 * 1000;
/** Ask only after a week of use and five good moments, and at most every four months. The store
 * decides whether the prompt shows at all (iOS shows it at most three times a year). */
const MIN_AGE = 7 * DAY;
const MIN_GOOD = 5;
const AGAIN_AFTER = 120 * DAY;

function stateFile(): File {
  return new File(Paths.document, 'review-prompt.json');
}

function readState(now: number): ReviewState {
  try {
    const f = stateFile();
    if (f.exists) {
      const s = JSON.parse(f.textSync()) as ReviewState;
      if (typeof s.first === 'number' && typeof s.good === 'number') return s;
    }
  } catch {
    // Start over.
  }
  return { first: now, good: 0 };
}

function writeState(s: ReviewState): void {
  try {
    const f = stateFile();
    if (!f.exists) f.create();
    f.write(JSON.stringify(s));
  } catch {
    // Not worth bothering anyone about.
  }
}

/** Whether it's time to ask, by the rules above. */
export function dueForReview(s: ReviewState, now: number): boolean {
  if (now - s.first < MIN_AGE || s.good < MIN_GOOD) return false;
  return s.asked === undefined || now - s.asked >= AGAIN_AFTER;
}

/** Something went well (a secret saved, an import done): count it, and maybe show the store's
 * rating prompt. Never in a debug build. */
export async function goodMoment(): Promise<void> {
  const now = Date.now();
  const s = readState(now);
  s.good += 1;
  if (!__DEV__ && dueForReview(s, now)) {
    try {
      if (await StoreReview.isAvailableAsync()) {
        s.asked = now;
        writeState(s);
        // After the screen has settled, not over the save or the import's message.
        await new Promise((r) => setTimeout(r, 1500));
        await StoreReview.requestReview();
      }
    } catch {
      // The store said no: try again another time.
    }
  }
  writeState(s);
}
