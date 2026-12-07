/** The app's screens and what each is opened with. */
export type Routes = {
  /** `query`: a search to start with (from a keylo://search link). */
  List: { query?: string } | undefined;
  Detail: { name: string };
  /** `name`: the secret to edit; none to add one (in `folder`, if given). */
  Edit: { name?: string; folder?: string } | undefined;
  Settings: undefined;
  /** `code`: a join code from a scanned or opened keylo://sync/join link. */
  Sync: { code?: string } | undefined;
  /** Make an encrypted backup file, or restore one. */
  Backup: undefined;
  /** Weak, reused and old passwords, and logins without a one-time code. */
  Health: undefined;
  /** Bring in a CSV export from another password manager. */
  Import: undefined;
  /** Secrets changed on two devices before they synced: choose a version. */
  Conflicts: undefined;
  /** The short first-run setup (unlock, AutoFill, where your passwords are). `again`: from Settings. */
  Setup: { again?: boolean } | undefined;
};
