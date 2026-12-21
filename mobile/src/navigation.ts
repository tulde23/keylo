/** The app's screens and what each is opened with. */
export type Routes = {
  /** `query`: a search to start with (from a keylo://search link). `tag`: show the secrets with this tag.
   *  `open`: a secret to show in the details pane (a tablet; just saved). */
  List: { query?: string; tag?: string; open?: string } | undefined;
  Detail: { name: string };
  /** `name`: the secret to edit; none to add one (in `folder`, if given). */
  Edit: { name?: string; folder?: string } | undefined;
  /** On a tablet, which section to show first ('about', 'profile'…). */
  Settings: { section?: string } | undefined;
  /** `code`: a join code from a scanned or opened keylo://sync/join link. */
  Sync: { code?: string } | undefined;
  /** Make an encrypted backup file, or restore one. */
  Backup: undefined;
  /** Print chosen passwords on paper, for a safe. */
  Paper: undefined;
  /** Weak, reused and old passwords, and logins without a one-time code. */
  Health: undefined;
  /** Bring in an export from another password manager. `fromApp`: when another app handed Keylo its logins (iOS 26). */
  Import: { fromApp?: number } | undefined;
  /** Make, rename, move, restyle and delete folders. */
  Folders: { open?: string } | undefined;
  /** A tablet's Security tab: your profile, password checks, activity and the generator. */
  Security: undefined;
  /** Something was exposed: what to change first (a tablet has it under Security). */
  Panic: undefined;
  /** Make a password or passphrase to copy (a tablet has it under Security). */
  PasswordGenerator: undefined;
  /** Clean up: duplicates, stale copies and look-alikes. */
  Doctor: undefined;
  /** Secrets changed on two devices before they synced: choose a version. */
  Conflicts: undefined;
  /** What happened on this phone, and with sync on your other devices too. */
  Activity: undefined;
  /** Looser rules another device sent, held until you apply or reject them. */
  HeldChanges: undefined;
  /** Your own secret types and the built-in ones: make, change, delete, restyle. */
  Types: undefined;
  /** One type: `id` to change it; none to make a new one. */
  TypeEdit: { id?: string } | undefined;
  /** The short first-run setup (unlock, AutoFill, where your passwords are). `again`: from Settings. */
  Setup: { again?: boolean } | undefined;
};
