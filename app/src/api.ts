// Typed wrappers over the Rust commands (src-tauri/src/commands.rs).
import { invoke } from "@tauri-apps/api/core";

export type HelloMode = "session" | "always" | "never";
export type FieldKind = "Text" | "Username" | "Url" | "Number" | "Password" | "SecretText" | "Totp" | "Image";

export interface AppInfo {
  platform: string;
  verifierName: string;
  storeName: string;
  fileProtection: string;
  version: string;
  dataDir: string;
  keyloPath: string;
  rustVersion: string;
  tauriVersion: string;
  webviewVersion: string;
  target: string;
  profile: string;
}

export type PostureLevel = "strong" | "reasonable" | "consider";

export interface PostureCheck {
  id: string;
  title: string;
  level: PostureLevel;
  finding: string;
  tradeoff: string;
  suggestion: string | null;
  helpTopic: string;
  /** The points the score gains if this becomes a strength (0 when it is one). */
  points: number;
}

export interface PostureReport {
  score: number;
  band: string;
  checks: PostureCheck[];
}

export interface Status {
  unlocked: boolean;
  mode: HelloMode;
  sessionExpires: string | null;
  /** The vault has a master passphrase and isn't open yet, so nothing can be read. */
  vaultLocked: boolean;
  /** The vault is missing, damaged, changed outside Keylo, or its key is gone: the recovery screen. */
  vaultProblem?: VaultProblem | null;
}

/** What's wrong with the vault (keylo-core/src/vault_marker.rs). */
export interface VaultProblem {
  kind: "missing" | "damaged" | "untrusted" | "keyMissing";
  /** Keylo's own words for it. */
  message: string;
  /** The vault file. */
  file?: string | null;
  /** Sync is set up here and can bring the secrets back. */
  canRestoreFromSync: boolean;
}

/** What starting over did. */
export interface StartedOver {
  keptAs: string | null;
  restored: number;
  summary: string | null;
}

/** Every setting a security profile level sets (keylo-core/src/profile.rs). */
export interface ProfileSettings {
  hello: "session" | "always" | "never";
  sessionMinutes: number;
  changeWindowMinutes: number;
  clipboardSeconds: number;
  auditRetentionDays: number;
  shortcutsStartWithoutAsking: boolean;
  /** Minutes an approval is remembered for a program not started from Keylo; 0: every use asks. */
  programReadMinutes: number;
  newKeyChanges: "allow" | "ask" | "block";
  newKeyExpiryDays: number | null;
  hideAlwaysAllow: boolean;
  /** One-time codes (2FA) can't be saved in a login that has a password. */
  keepCodesSeparate: boolean;
}

export interface SecurityProfile {
  /** How you use Keylo: what the keylo command and agents may do. */
  usage: "passwords" | "developer" | "all";
  /** The level the settings match; null: Custom. */
  level: "relaxed" | "balanced" | "careful" | "paranoid" | null;
  /** The closest level. */
  nearest: "relaxed" | "balanced" | "careful" | "paranoid";
  current: ProfileSettings;
  levels: { id: "relaxed" | "balanced" | "careful" | "paranoid"; settings: ProfileSettings }[];
  /** The setup wizard was finished (on any device that saved it). */
  setUp: boolean;
  /** A profile chosen on another device that differs from this one's, not yet applied or set aside. */
  offer: ProfileOffer | null;
}

export interface ProfileOffer {
  level: "relaxed" | "balanced" | "careful" | "paranoid";
  /** How you use Keylo, when a computer chose it (a phone doesn't). */
  usage?: "passwords" | "developer" | "all";
  device: string;
  at: string;
  /** It asks less, or lets more programs use your secrets. */
  looser: boolean;
}

export interface Secret {
  name: string;
  category: string | null;
  username: string | null;
  notes: string | null;
  /** When anything about it last changed. */
  updatedAt: string;
  /** When it was added; null if before Keylo kept this. */
  createdAt: string | null;
  /** When its value (a password, a key) last changed; null if not since Keylo kept this. */
  secretChangedAt: string | null;
  /** When it was last used (shown, copied, filled, run, read by an agent), here or on a synced device. */
  lastUsedAt: string | null;
  size: number;
  icon: string | null;
  color: string | null;
  type: string | null;
  fields: Record<string, string>;
  pinned: boolean;
  linked: boolean;
  /** For a linked secret: where it points and its fields (no values). */
  link: Link | null;
  fileBacked: boolean;
  /** Egress allowlist: destinations call_with_secrets may send this secret to. Empty = unrestricted. */
  egress: string[];
  /** Command allowlist: programs run_with_secrets may hand this secret to. Empty = unrestricted. */
  commands: string[];
  /** Its rules were changed outside Keylo: denied (egress/commands read as POLICY_DENY_ALL) until reviewed. */
  policyTampered?: boolean;
  /** The value is a file's bytes, not text: its kind ("PKCS#12", "Java keystore", "Binary"). Never shown as text. */
  binary?: string | null;
  /** Its own choice of who may use it: "app" (Keylo app only), "agents", or null (follow its type). */
  visibility?: string | null;
  /** Set when only the Keylo app may show it: agents, the command line and headless vaults can't. */
  appOnly?: AppOnly | null;
  /** Its tags ("1password" on what came from 1Password). Search finds them ("tag:1password"). */
  tags?: string[];
  /** Its custom fields' names, in order (values are only in the encrypted value). */
  customFields?: CustomFieldName[];
}

/** A custom field's name, and whether it's hidden (masked like a password). */
export interface CustomFieldName {
  name: string;
  hidden: boolean;
}

/** A custom field with its value: null for a hidden one that wasn't revealed. */
export interface CustomFieldValue extends CustomFieldName {
  value: string | null;
}

/** A custom field to save. */
export interface CustomFieldInput extends CustomFieldName {
  value: string;
}

/** What a change to many secrets' tags did. */
export interface TagOutcome {
  changed: string[];
  skipped: { name: string; reason: string }[];
}

export interface AppOnly {
  kind: "folder" | "secret" | "type" | "untrusted";
  /** For "folder": the app-only folder. */
  folder: string | null;
  reason: string;
}

/** A file chosen for a secret's value, held by the app (only its description crosses into the window). */
export interface StagedFile {
  token: string;
  fileName: string;
  /** The file name without its extension, for the secret's name. */
  suggestedName: string;
  size: number;
  /** Its kind when binary; null for text. */
  binary: string | null;
  /** A small text file's contents, edited as text like a typed value. */
  text: string | null;
}

/** "1.4 KB". */
export function formatBytes(n: number): string {
  if (n < 1024) return `${n} byte${n === 1 ? "" : "s"}`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** The rule a secret whose rules were changed outside Keylo reads as: denies everything. Never shown. */
export const POLICY_DENY_ALL = "policy-untrusted.invalid";

export interface LinkedField {
  id: string;
  label: string;
  secret: boolean;
}

export interface VaultEnvironment {
  name: string;
  profile: string | null;
  region: string | null;
  alwaysAsk: boolean;
}

export interface Link {
  provider: string;
  providerName: string;
  title: string;
  where: string | null;
  perEnvironment: boolean;
  fields: LinkedField[];
  mainField: string | null;
  environments: VaultEnvironment[];
  defaultEnvironment: string | null;
}

export interface ProviderSetting {
  key: string;
  description: string;
  value: string | null;
  options: string[] | null;
}

export interface VaultProvider {
  id: string;
  name: string;
  hasEnvironments: boolean;
  /** What an environment's two settings are: AWS a profile and region, Doppler a config and project. */
  environmentColumns: { label: string; placeholder: string }[];
  pushConfigured: boolean;
  settings: ProviderSetting[];
  environments: VaultEnvironment[];
  defaultEnvironment: string | null;
  /** Why it can't be searched yet (its program isn't installed, or a setting it needs is blank). */
  unavailable: string | null;
}

export interface ProviderInput {
  settings: Record<string, string>;
  environments: VaultEnvironment[];
  defaultEnvironment: string | null;
}

export interface ProviderStatus {
  ready: boolean;
  message: string;
}

export interface LinkedItem {
  itemId: string;
  title: string;
  vaultId: string | null;
  vaultName: string | null;
  location: string | null;
  category: string | null;
}

/** Where to search: an AWS environment, or a profile and region (ignored for 1Password). */
export interface LinkScope {
  environment: string | null;
  profile: string | null;
  region: string | null;
}

export interface AwsChoice {
  label: string;
  profile: string | null;
  region: string | null;
  environment: string | null;
}

export interface AwsChoices {
  choices: AwsChoice[];
  regions: string[];
  initial: number;
  initialRegion: string | null;
  cliInstalled: boolean;
  installHint: string;
}

export interface LinkProposal {
  fields: LinkedField[];
  name: string;
  category: string;
}

export interface LinkInput {
  providerId: string;
  scope: LinkScope;
  items: LinkedItem[];
  name: string | null;
  onlyField: string | null;
  category: string | null;
  severalLocations: boolean;
}

export interface PushPreview {
  target: string;
  exists: boolean | null;
}

export interface PushResult {
  name: string;
  succeeded: boolean;
  message: string;
}

export interface Field {
  id: string;
  label: string;
  kind: FieldKind;
  secret: boolean;
  main: boolean;
  options: string[] | null;
}

export interface SecretType {
  id: string;
  name: string;
  icon: string | null;
  color: string | null;
  builtIn: boolean;
  fields: Field[];
}

/** A known service from the bundled catalog, used to suggest egress rules. */
export interface Service {
  id: string;
  name: string;
  keywords: string[];
  egress: string[];
  /** CLIs this service is used through, for a command allowlist (e.g. `aws`, `gh`). */
  commands?: string[];
  auth?: string | null;
  docs?: string | null;
}

/** What to move: secrets to new full paths, secrets into a folder ("" = top level), folders. */
export interface MoveInput {
  secrets?: [string, string][];
  names?: string[];
  intoFolder?: string | null;
  folders?: [string, string][];
  overwrite?: boolean;
}

export interface MoveReferences {
  grants: number;
  folderGrants: number;
  headless: number;
  pins: number;
  sandboxEntries: number;
  folderEntries: number;
  folderRules: number;
  secretRules: number;
  floorChanges: number;
}

export interface MovePlan {
  renames: { from: string; to: string; replaces: boolean }[];
  folders: [string, string][];
  references: MoveReferences;
  needsApproval: boolean;
  overwrite: boolean;
}

export interface MoveResult {
  moved: [string, string][];
  references: MoveReferences;
  warnings: string[];
}

/** A folder deleted with its contents kept: what moved up a level. */
export interface DissolveResult {
  categories: CategorySummary[];
  moved: [string, string][];
  /** The subfolders that moved up, `[old, new]`. */
  folders: [string, string][];
  references: MoveReferences;
  warnings: string[];
}

/** The longest folder description, in characters (matches the core). */
export const MAX_FOLDER_DESCRIPTION = 280;

export interface CategorySummary {
  name: string;
  count: number;
  /** Effective icon/color for display (inherits the nearest styled ancestor's). */
  icon: string | null;
  color: string | null;
  /** This category's own explicit style (null where it only inherits), for editing. */
  ownIcon: string | null;
  ownColor: string | null;
  /** Pinned to the top of the folder list. */
  pinned: boolean;
  /** A short note about the folder (visible to agents). */
  description: string | null;
  /** Egress allowlist set on this folder itself, for editing. */
  ownEgress: string[];
  /** What actually applies to secrets here: this folder's rules plus every ancestor's (the floor). */
  inheritedEgress: string[];
  /** Command allowlist set on this folder itself, for editing. */
  ownCommands: string[];
  /** The effective command floor: this folder's rules plus every ancestor's. */
  inheritedCommands: string[];
  /** This folder itself is set to Keylo app only. */
  ownAppOnly: boolean;
  /** This folder or one above it is app only: every secret in it is. */
  appOnly: boolean;
}

export interface RecentUse {
  name: string;
  time: string;
  who: string;
  action: string;
}

export interface Settings {
  hello: HelloMode;
  sessionMinutes: number;
  /** Minutes that changes to secrets from the keylo command skip the prompt after one is approved; 0 asks every time. */
  changeWindowMinutes?: number | null;
  clipboardSeconds: number;
  auditRetentionDays: number;
  /** Types whose secrets are Keylo app only unless a secret says otherwise. */
  appOnlyTypes?: string[] | null;
  /** Shortcuts start apps without asking while Keylo is unlocked. Off by default. */
  shortcutsStartWithoutAsking?: boolean | null;
  /** Minutes an approval is remembered for a program not started from Keylo; 0 (the default): every use asks. */
  programReadMinutes?: number | null;
  /** Keep this device's activity off the sync folder (the other devices don't see it). */
  activityLocalOnly?: boolean | null;
}

export type KeyScope = "selected" | "all";

export interface AccessKey {
  id: string;
  name: string;
  scope: KeyScope;
  categories: string[];
  secrets: string[];
  created: string;
  expires: string | null;
  expired: boolean;
  /** A sandbox's temporary key: use-only, revoked when the sandbox ends. */
  sandboxed: boolean;
  /** API calls that change something (any method but GET or HEAD). */
  changes: ChangePolicy;
  /** One run of an app Keylo launched (the app's id): revoked when the app exits. */
  app: string | null;
  /** Logins whose one-time code you allowed for this key by name. Each use still asks you. */
  codes: string[];
}

/** An app Keylo launches with access to chosen secrets (`keylo launch`). */
export interface ConnectedApp {
  id: string;
  name: string;
  program: string;
  scope: KeyScope;
  categories: string[];
  secrets: string[];
  changes: ChangePolicy;
  created: string;
  /** Shortcuts Keylo changed to start it. */
  shortcuts: string[];
  /** Those that start it directly again (an update made them anew) and couldn't be repaired. */
  shortcutsReset: string[];
  /** Runs going on now. */
  running: number;
  /** The program isn't where it was. */
  missing: boolean;
  /** The program changed since it was approved (an update?): the next launch asks. */
  changed: boolean;
}

/** A program's own icon, from Keylo's icon cache. */
export interface ProgramIcon {
  /** A data: URL (PNG; SVG for some Linux apps). */
  dataUrl: string;
  /** The file it came from ("doughjo.exe"). */
  source: string;
  /** The program is gone: this is the icon saved earlier. */
  saved: boolean;
}

/** An app from the system's list of installed apps. */
export interface InstalledApp { name: string; program: string; publisher?: string }

/** A program on this computer, offered as a command rule. */
export interface LocalProgram {
  /** The rule that allows it ("fastlane"): rules match a program by its name. */
  rule: string;
  path: string;
  /** An app's own name ("Fluxon"), for apps in Keylo and installed apps. */
  label?: string | null;
  source: "app" | "installed" | "path";
  /** A shell or interpreter: allowing it allows every script it runs. */
  runsAny: boolean;
}

export interface AppInput {
  id: string | null;
  name: string;
  program: string;
  scope: KeyScope;
  categories: string[];
  secrets: string[];
  changes: ChangePolicy;
  /** Add the program to the command rules that leave it out. */
  allowCommands: boolean;
  /** Change its shortcuts to start it through Keylo (false puts changed ones back). */
  shortcuts: boolean;
}

export interface FoundShortcut { path: string; place: string; throughKeylo: boolean }

/** What saving an app would do: its shortcuts, and the secrets whose command rules leave it out. */
export interface AppPlan { shortcuts: FoundShortcut[]; shortcutsSupported: boolean; blockedByCommands: string[]; commandRule: string }

export interface AppSaveReport { id: string; rulesAdded: string[]; shortcutsChanged: string[]; problems: string[] }

/** allow: like reads. ask: you allow each one, seeing the whole request. block: read-only. */
export type ChangePolicy = "allow" | "ask" | "block";

export interface KeyInput {
  name: string;
  scope: KeyScope;
  categories: string[];
  secrets: string[];
  expiresDays: number | null;
  changes: ChangePolicy;
  /** One-time codes it may ask for (left out: unchanged). */
  codes?: string[];
}

/** One program in an activity entry's chain. */
export interface AuditProcess {
  name: string;
  pid: number;
  /** Its executable's full path (absent for older entries, other devices' entries, or a process Keylo couldn't inspect). */
  path?: string;
  /** For node, python and the like: the script it ran (never its arguments). */
  script?: string;
}

export interface AuditRow {
  time: string;
  operation: string;
  secrets: string[];
  key: string | null;
  keyId: string | null;
  via: string;
  /** "name(pid)", nearest first (at most six): what older versions record. */
  chain: string[];
  /** Every program that asked, nearest first, with its path where recorded. */
  processes: AuditProcess[];
  /** The AI agent among them ("Claude Code"), when it's a known one. A strong hint, not proof. */
  agent: string | null;
  /** "change": a change to the vault (an edit, a deletion, a sync…); "use": a use of a secret. */
  kind: "change" | "use";
  /** A change's details: field names (never values), folders, another thing changed, moves. */
  fields: string[];
  folders: string[];
  target: string | null;
  moves: [string, string][];
  /** A bulk change: how many, per operation, under which top-level folders, and paths left out. */
  count: number | null;
  counts: Record<string, number>;
  topFolders: string[];
  truncated: number | null;
  /** The synced device it came from (absent: this device). */
  device?: { id: string; name: string; removed: boolean };
}

/** Something unusual in another synced device's activity this week. */
export interface ActivityAlert {
  deviceId: string;
  deviceName: string;
  /** "burst": many reads within minutes; "hours": reads at hours it doesn't usually read at. */
  kind: "burst" | "hours";
  at: string;
  count: number;
  message: string;
}

/** One device's reads of a secret (or of any secret) over a period. */
export interface DeviceReads {
  deviceId: string;
  deviceName: string;
  thisDevice: boolean;
  removed: boolean;
  reads: number;
  secrets: number;
  last: string | null;
}

export interface Approval {
  operation: string;
  secrets: string[];
  keyName: string | null;
  reason: string | null;
  command: string | null;
  canAlwaysAllow: boolean;
  grantOnly: boolean;
  /** One API call that changes something; command holds the whole request. */
  change: boolean;
  /** Keylo asks because the agent's session read untrusted input: why. */
  untrusted: string | null;
  /** Asked by a `keylo` command an agent started (not MCP): allowing covers that one command. */
  cli: boolean;
  /** For cli: why Keylo thinks an agent started it, in Keylo's words. A hint, not an identity. */
  requester: string | null;
  /** keylo set: whether it adds a secret or overwrites one. */
  write: "add" | "overwrite" | null;
  verifierName: string;
}

export interface FieldInput {
  /** "" for a new field; fixed once saved. */
  id: string;
  label: string;
  kind: FieldKind;
  options: string[] | null;
}

export interface TypeInput {
  name: string;
  icon: string | null;
  color: string | null;
  fields: FieldInput[];
}

export interface PemCheck {
  state: "unchanged" | "repaired" | "unrepairable";
  value: string | null;
}

export interface SaveInput {
  originalName: string | null;
  name: string;
  typeId: string | null;
  fields: Record<string, string>;
  category: string | null;
  notes: string | null;
  icon: string | null;
  color: string | null;
  /** Egress allowlist to store: omitted/null keeps the current policy, an array replaces it (empty clears). */
  egress?: string[] | null;
  /** A staged file's token: its exact bytes become the main value. */
  valueFile?: string | null;
  /** Custom fields, in order: omitted/null keeps the stored ones, an array replaces them (empty clears). */
  customFields?: CustomFieldInput[] | null;
}

export interface ImportItem {
  name: string;
  sourcePath: string;
  category: string | null;
  /** Guessed (in a plan) or used (after importing); null for plain. */
  type: string | null;
  exists: boolean;
}

export interface SkippedFile {
  sourcePath: string;
  reason: string;
}

export interface ImportResult {
  imported: ImportItem[];
  skipped: SkippedFile[];
}

export interface ImportInput {
  paths: string[];
  category: string | null;
  subfolderCategories: boolean;
  overwrite: boolean;
  names: Record<string, string>;
  types: Record<string, string>;
  deleteOriginals: boolean;
}

export interface BackupSummary {
  path: string;
  secrets: number;
  categories: number;
  icons: number;
  bytes: number;
}

export interface BackupPreview {
  path: string;
  createdAt: string;
  secrets: number;
  existing: number;
  categories: number;
  icons: number;
  types: number;
}

export interface RestoreResult {
  added: number;
  replaced: number;
  skipped: number;
  categoriesAdded: number;
  errors: string[];
}

/** An AI app Keylo can connect by writing its MCP settings (Claude Desktop, ChatGPT & Codex, VS Code…). */
export interface McpClient {
  id: string;
  name: string;
  group: "chat" | "editor" | "cli";
  /** What to do after connecting it, for it to load Keylo's tools. */
  reload: string;
  installed: boolean;
  configPath: string | null;
  registered: boolean;
  command: string | null;
  keyName: string | null;
  keyId: string | null;
  keyCovers: string | null;
  hasToken: boolean;
  pointsAt: boolean;
}

export interface ClaudeStatus {
  registered: boolean;
  command: string | null;
  keyName: string | null;
  keyId: string | null;
  keyCovers: string | null;
  hasToken: boolean;
  pointsAt: boolean;
  summary: string;
  cliInstalled: boolean;
  installHint: string;
}

/** How an import row compares with the vault (Doctor's matching: site + username, or the value). */
export type ImportStatus = "new" | "same" | "newer" | "other" | "dup";
/** What to do with an import row. */
export type ImportChoice = "add" | "skip" | "update" | "keep" | "both" | "merge";

/** One row of another password manager's export, as it will be imported (never its password). */
export interface ImportedLogin {
  /** The row's id for choices: the same in the plan and the import of the same file. */
  id: number;
  name: string;
  type: string;
  url: string | null;
  username: string | null;
  category: string | null;
  hasOneTimeCode: boolean;
  /** Something like it is in the vault already (status same or newer). */
  exists: boolean;
  status: ImportStatus;
  /** The secret it matches: yours (same, newer, other) or the export's first row (dup). */
  matches: string | null;
  /** One plain sentence about the match. */
  note: string;
  /** The choices that make sense, the default first. */
  choices: ImportChoice[];
  /** The default in a plan; what was done in an import. */
  choice: ImportChoice;
  warnings: string[];
  /** The tags it gets: where it came from ("1password"), then the export's own. */
  tags: string[];
}

export interface PasswordImport {
  format: string;
  items: ImportedLogin[];
  skipped: { row: number; title: string; reason: string }[];
  /** Written: added or updated. */
  imported: number;
  /** Of those, your logins updated with a newer password. */
  updated: number;
  /** Some rows carry a folder of their own. */
  hasFolders: boolean;
  /** With `organize`: the folders proposed for logins with none, by kind of site. */
  folders: ProposedFolder[];
}

/** A folder an import proposes for one kind of site ("Banking"). */
export interface ProposedFolder {
  /** The kind's id ("bank"): the key for a new name or for leaving it out. */
  kind: string;
  suggested: string;
  /** Where they go: the suggestion or your name for it, spelled as an existing folder is. */
  folder: string;
  count: number;
  exists: boolean;
  included: boolean;
}

/** How to sort logins with no folder into folders by kind of site. */
/** What opens a KeePass database for an import: its master password, its key file, or both. */
export interface KeePassUnlock {
  password: string | null;
  keyFile: string | null;
}

export interface ImportOrganize {
  organize: boolean;
  /** Kind id → your name for its folder. */
  folderNames: Record<string, string>;
  /** Kinds whose logins stay at the top level. */
  skipKinds: string[];
}

// ---------------------------------------------------------------------------- Doctor

export type DoctorKind = "same" | "newer" | "linkCopy" | "apart";

export interface DoctorMember {
  name: string;
  leaf: string;
  folder: string | null;
  type: string | null;
  /** "Login", "Link", "Secret"… */
  typeName: string;
  /** The site as saved (host only), for logins. */
  site: string | null;
  username: string | null;
  linked: boolean;
  changed: string;
  lastUsed: string | null;
  uses: number;
  /** Rules that name it (access keys, apps, headless, sandbox) plus its own allowlists. */
  rules: number;
  icon: string | null;
  color: string | null;
}

export interface DoctorRow {
  label: string;
  /** One per member, in member order: never a value, only "Same", "Different", "Changed <date>"… */
  values: string[];
  differs: boolean;
  /** A field the person can pick per secret when combining ("username", "password"). */
  field?: string;
}

export interface DoctorUser {
  /** "key" (an agent or tool's access key), "app", "headless" or "sandbox". */
  kind: string;
  id: string;
  name: string;
  /** Members it names directly: these follow the keeper. */
  direct: string[];
  /** Members it reaches through a folder grant (or every secret). */
  throughFolder: string[];
}

export interface DoctorGroup {
  /** The members' lowercase names, sorted, one per line. */
  id: string;
  kind: DoctorKind;
  section: "safe" | "check" | "apart";
  members: DoctorMember[];
  /** The suggested one to keep. */
  keeper: string;
  why: string;
  detail: string;
  rows: DoctorRow[];
  users: DoctorUser[];
  /** Keep-apart groups: clearer names. */
  renames: { from: string; to: string }[];
}

export interface DoctorReport {
  groups: DoctorGroup[];
  safe: number;
  check: number;
  apart: number;
  /** Secrets that would go if every safe and worth-a-look group were combined. */
  extra: number;
  checked: number;
  dismissed: number;
  checkedAt: string;
  /** Logins and Passwords with no website: autofill never offers them. Suggestions first. */
  noWebsite: NoWebsite[];
  /** Important logins that keep their 2FA code next to their password. */
  codesBeside: CodeBeside[];
}

/** An important login (email, money, cloud admin…) with its 2FA code next to its password. */
export interface CodeBeside {
  name: string;
  leaf: string;
  folder: string | null;
  site: string | null;
  why: "email" | "finance" | "passwordManager" | "cloud" | "domains" | "codeHosting" | "sync";
  /** "Email", "Money", "Cloud admin"… */
  whyLabel: string;
}

/** A login with no website, and the one Keylo suggests from its name or folder. */
export interface NoWebsite {
  name: string;
  leaf: string;
  folder: string | null;
  username: string | null;
  /** "https://chase.com". */
  suggestedUrl: string | null;
  /** The known site its name names ("Chase"). */
  suggestedSite: string | null;
}

/** What a search found: names best first, and a close query when nothing matched. */
export interface SearchResult {
  names: string[];
  didYouMean: string | null;
}

/** What combining would leave (nothing changed). Secret fields carry no value. */
export interface MergePreview {
  keeper: string;
  removed: string[];
  fields: { label: string; value?: string | null; secret: boolean; changed: boolean }[];
  notes?: string | null;
  copied: string[];
  /** Where each earlier password comes from. */
  earlierFrom: string[];
  siteRules: string[];
  commandRules: string[];
  appOnly: boolean;
  warnings: string[];
}

export interface MergeOutcome {
  keeper: string;
  removed: string[];
  /** Field labels copied into the keeper. */
  copied: string[];
  keptInHistory: number;
  references: number;
  warnings: string[];
}

/** An earlier value of a secret (no value): kept when duplicates were combined or an import updated it. */
export interface EarlierValue {
  field: string;
  saved: string;
  from: string | null;
}

export type ExportFormat = "bitwarden" | "browser" | "keepass";
export interface PasswordExport {
  path: string;
  format: string;
  exported: number;
  skipped: { name: string; reason: string }[];
}

/** The vault's emergency code (never the code itself). `replaceNow`: it was just used to unlock, so it's gone: offer a new one. */
export interface EmergencyCodeState {
  supported: boolean;
  has: boolean;
  /** When it was made (RFC 3339). */
  made: string | null;
  replaceNow: boolean;
}

/** A secret that could go on a paper copy (no values). */
export interface PaperCandidate {
  name: string;
  typeLabel: string;
  website: string | null;
  pinned: boolean;
  important: boolean;
  /** Ticked when the paper export opens. */
  suggested: boolean;
}

export interface PaperSheet {
  entries: { name: string; typeLabel: string; fields: { label: string; value: string; secret: boolean }[] }[];
  skipped: { name: string; reason: string }[];
}

/** Where a device stands with the vault: approved, asking to join, or removed. */
export type SyncStanding = "trusted" | "waiting" | "removed";

/** A browser, and whether its Keylo extension can start `keylo` (native messaging). */
export interface BrowserStatus {
  id: string;
  name: string;
  detected: boolean;
  connected: boolean;
  elsewhere: string | null;
}

/** Settings → SSH agent: one SSH key secret and whether the agent offers it. */
export type SshOffer = "always" | "hosts" | "never";

/** Git commit signing with an SSH key (global Git settings). */
export interface GitSigning {
  /** Git signs commits with this key. */
  on: boolean;
  /** Git signs with another SSH key (its public key line). */
  otherKey?: string;
  /** Keylo changed the settings and can put them back. */
  canRestore: boolean;
  /** Git isn't installed. */
  noGit: boolean;
}

export interface SshKeyStatus {
  name: string;
  offer: SshOffer;
  /** The servers it may sign in to (its Host field, its own and its folders' rules); empty: any. */
  hosts: string[];
  /** "ready", or "no public key" (Keylo can fill it in from the private key). */
  state: string;
  /** "ED25519 SHA256:…", when the public key is known. */
  fingerprint?: string;
}

/** A WSL distribution, for the SSH agent's relay. */
export interface SshWslDistro {
  name: string;
  setUp: boolean;
  hasSocat: boolean;
}

/** Keylo's SSH agent: whether it's on and listening, its keys, and what's set up around it. */
export interface SshAgentStatus {
  enabled: boolean;
  /** Approvals last until Keylo locks, instead of for the session. */
  rememberUntilLock: boolean;
  listening: boolean;
  address: string;
  problem: string | null;
  keys: SshKeyStatus[];
  /** Windows: the OpenSSH Authentication Agent service. */
  service: "missing" | "disabled" | "stopped" | "running" | null;
  /** Windows: Git's core.sshCommand ("" = Git's own ssh). */
  gitSsh: string | null;
  /** macOS and Linux: whether ~/.ssh/config points at Keylo's agent. */
  sshConfig: "set" | "missing" | "other" | null;
  sshConfigLines: string | null;
  wsl: SshWslDistro[];
  /** Windows: how Windows' agent service was before Keylo turned it off ("Automatic, running"), when Restore can put it back. */
  serviceBefore: string | null;
  /** Windows: Git's core.sshCommand before Keylo set it ("" = not set), when Restore can put it back. */
  gitSshBefore: string | null;
}

/** A browser profile linked to Keylo. */
export interface BrowserLink {
  id: string;
  browser: string;
  created: string;
  lastUsed: string | null;
}

/** A sign-in frame from another site that Keylo fills without asking: `frame`'s site inside `top`'s. */
export interface BrowserFrameTrust {
  frame: string;
  top: string;
  added: string;
}

/** An email alias service Keylo can use (Settings → Browser). */
export interface AliasService {
  id: string;
  name: string;
  /** Where its API key is sent: a new key secret's site rule. */
  host: string;
  /** Addy.io: the domain new aliases are made on. */
  needsDomain: boolean;
  /** Whether Keylo can check the key without making an alias. */
  canCheck: boolean;
  keyHelp: string;
  keyUrl: string;
}

/** The connected alias service: its id, and the secret that holds its API key (never the key). */
export interface AliasSettings {
  service: string;
  secret: string;
  domain?: string | null;
}

/** A browser asking to be linked: the code its extension shows. */
export interface BrowserLinkRequest {
  id: string;
  browser: string;
  code: string;
  /** This browser's links already in Keylo (left by an extension that was removed). */
  earlier: { created: string; lastUsed: string | null }[];
}

/** A browser asking to act on a page Keylo flagged (a lookalike, a hidden address, http on your network). */
export interface BrowserConsentRequest {
  id: string;
  browser: string;
  /** The login, or "" for a new password Keylo suggested. */
  name: string;
  url: string;
  action: "fill" | "copy" | "new-password" | "new-alias";
  kind: string;
  pageSite: string;
  looksLike: string | null;
  message: string;
}

/** One device in the sync folder. */
export interface SyncDevice {
  id: string;
  name: string;
  platform: string;
  syncedAt: string;
  thisDevice: boolean;
  standing: SyncStanding;
  /** Waiting: this device can check its request and approve it. */
  canApprove: boolean;
  /** Waiting: how it asked ("code": with a join code; "key": it already had the vault key). */
  joinedWith?: "code" | "key";
  /** Its file in the folder is older than one this device already read. */
  rolledBack: boolean;
  /** It hasn't synced for two weeks or more. */
  stale: boolean;
}

/** Whether and how this device syncs (null from syncStatus when it doesn't). */
export interface SyncStatus {
  folder: string;
  deviceId: string;
  deviceName: string;
  /** `pendingDeletions`: the last sync was held back because this many secrets deleted here would be deleted everywhere. */
  last: { at: string; ok: boolean; summary: string; pendingDeletions?: number | null; waiting?: boolean; requests?: number } | null;
  devices: SyncDevice[];
  /** Why the folder couldn't be read, if it couldn't. */
  problem: string | null;
  /** This device's standing. */
  standing: SyncStanding;
  /** Approved, but the vault's newest key (after a device was removed) hasn't arrived yet. */
  waitingForKey: boolean;
}

/** This device syncs (null from syncLast when it doesn't); `last` is its most recent sync. */
export interface SyncLast {
  last: SyncStatus["last"];
  /** Rule changes from other devices waiting for your review here. */
  held: number;
}

export interface SyncReport {
  received: number;
  sent: number;
  conflicts: string[];
  errors: string[];
  devices: number;
  /** Deletions confirmed and published past the mass-deletion guard. */
  deletedEverywhere: number;
  /** The backup made of those secrets first, if any. */
  backup: string | null;
  /** This device isn't approved yet: it synced nothing and waits for another device to approve it. */
  waiting: boolean;
  /** Devices asking to join that this device can approve. */
  requests: number;
  /** Rule changes from another device that loosen the rules here, held for review (names). */
  held: string[];
  /** Devices whose file in the folder was older than one already read (nothing from them applied). */
  rolledBack: string[];
}

/** Secrets deleted on this device whose deletion isn't synced yet (syncPendingDeletions). */
export interface PendingDeletions {
  count: number;
  synced: number;
  blocked: boolean;
  folders: { folder: string; count: number; names: string[] }[];
  /** How many still have a synced copy: backed up before deleting, and restorable. */
  recoverable: number;
}

/** latest.json from the newest release, compared with this build. */
export interface UpdateInfo {
  current: string;
  latest: string;
  notes: string | null;
  available: boolean;
  /** Install can update this copy in place; otherwise `reason` says why and the release page is offered. */
  canInstall: boolean;
  reason: string | null;
}

/** Whether `keylo` is on your PATH (macOS: Settings → Command line). */
export interface CliStatus {
  /** macOS only; elsewhere the installer puts keylo on your PATH. */
  supported: boolean;
  /** "this": keylo on your PATH is this app's; "other": a different keylo; "none": not found. */
  state: "this" | "other" | "none";
  found: string | null;
  target: string | null;
  /** Homebrew installed it (and keeps it current). */
  homebrew: boolean;
  bundled: string | null;
  canInstall: boolean;
  /** /usr/local/bin/keylo is a link into a Keylo.app. */
  removable: boolean;
  /** Why Install can't run, or a warning about it. */
  note: string | null;
}

/** The error the backend returns when the session has ended. */
export interface SandboxProfile {
  name: string;
  secrets: string[];
  categories: string[];
  all: boolean;
  isolateFs: boolean;
  isolateNet: boolean;
  allowHosts: string[];
  shares: string[];
  folder?: string | null;
  command: string[];
  expiresDays?: number | null;
}

export interface SandboxDefaults {
  shell: string;
  home: string;
  filesSupported: boolean;
  filesNote: string | null;
  network: "kernel" | "proxy";
  agentsInstalled: string[];
  terminalName: string;
}

export interface SandboxInput {
  secrets: string[];
  categories: string[];
  isolateFs: boolean;
  isolateNet: boolean;
  allowHosts: string[];
  shares: string[];
  folder: string;
  command: string[];
  title?: string | null;
  saveAs?: string | null;
  expiresDays?: number | null;
  inTerminal?: boolean;
  cols: number;
  rows: number;
}

/** A line of `keylo shell --events`: "start" (the boundary), "blocked" (a refused connection), "end". */
export interface SandboxEvent {
  event: "start" | "blocked" | "end";
  time: string;
  host?: string;
  code?: number | null;
  keyId?: string;
  command?: string[];
  secrets?: string[];
  categories?: string[];
  isolateFs?: boolean;
  net?: "off" | "unbounded" | "kernel" | "proxy";
  hosts?: string[];
  scrubbed?: string[];
  shield?: boolean;
  hidden?: string[];
  readOnly?: string[];
}

export interface SandboxSummary {
  id: number;
  title: string;
  folder: string;
  command: string[];
  started: string;
  running: boolean;
  exitCode: number | null;
  keyId: string;
  events: SandboxEvent[];
  mode: "app" | "terminal";
}

export const LOCKED = "locked";

export type HeadlessState = "pending" | "inSync" | "drifted" | "missing" | "unknown";

export interface HeadlessEntry {
  name: string;
  keepInSync: boolean;
  state: HeadlessState;
  /** The chosen folder it's published through, when it wasn't chosen by name. */
  folder: string | null;
}

/** A chosen folder ("work/dev/"): every secret in it is published, including ones added later. */
export interface HeadlessFolder {
  name: string;
  keepInSync: boolean;
  count: number;
}

export interface HeadlessStatus {
  /** A publish can run now: always on macOS/Linux; on Windows once a folder is chosen. */
  supported: boolean;
  /** The folder publishing writes to, when it isn't this machine (WSL, a container's mount). */
  target: string | null;
  /** The server publishing sends to over SSH, instead of a folder. */
  ssh: HeadlessSsh | null;
  /** This machine can be its own target (macOS/Linux). */
  localTarget: boolean;
  /** The headless vault file already exists, so a publish unlocks it rather than creating it. */
  exists: boolean;
  /** Drift was computed live (the vault is open and readable); when false, states are plan-recorded. */
  live: boolean;
  /** Auto-sync is armed: a manual publish this session is holding the passphrase, so keep-in-sync
   *  secrets re-publish on their own until lock/quit. */
  armed: boolean;
  entries: HeadlessEntry[];
  folders: HeadlessFolder[];
}

/** A server to publish to over SSH: host is host, user@host or an SSH config alias. */
export interface HeadlessSsh {
  host: string;
  port?: number | null;
  dir: string;
}

export interface HeadlessPublishResult {
  written: number;
  removed: number;
  skippedMissing: string[];
  /** Why the existing file's passphrase is weak, if it is. */
  weak: string | null;
}

export type MfaFieldKind = "text" | "choice";

export interface MfaField {
  id: string;
  label: string;
  kind: MfaFieldKind;
  required: boolean;
  default: string | null;
  options: string[] | null;
  help: string | null;
}

export interface MfaProvider {
  id: string;
  displayName: string;
  inputs: MfaField[];
}

export interface MfaReady {
  ready: boolean;
  summary: string | null;
  reason: string | null;
  /** When not ready, the command to sign in with (e.g. `aws sso login --profile X`). */
  command: string | null;
}

/** A signed policy document's state (see ARCHITECTURE.md, "Signed policy"). */
export type PolicyDocStatus = "verified" | "unprotected" | "restored" | "untrusted";

export interface PolicyStatus {
  /** How Keylo's settings are protected, in words. */
  protection: string;
  strength: "basic" | "presence";
  /** `fromSync`: the device a held (looser) change came from, when it came by sync. */
  documents: { name: string; status: PolicyDocStatus; fromSync?: string }[];
  /** Documents changed outside Keylo (status restored or untrusted). */
  tampered: string[];
  /** Secrets whose rules were changed outside Keylo (empty while locked). */
  tamperedSecrets: string[];
}

/** A secret's rules as stored on disk, changed outside Keylo. */
export interface SecretPolicyReview {
  name: string;
  egress: string[];
  commands: string[];
}

export interface PolicyReview {
  name: string;
  /** What's on disk now: the outside change. */
  onDisk: string | null;
  /** The last approved copy, as it applies; null when none is left. */
  good: string | null;
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  checkUpdate: () => invoke<UpdateInfo>("check_update"),
  installUpdate: () => invoke<void>("install_update"),
  openReleases: () => invoke<void>("open_releases"),
  cliStatus: () => invoke<CliStatus>("cli_status"),
  /** Links /usr/local/bin/keylo to this app's keylo (macOS asks for an administrator). */
  cliInstall: () => invoke<CliStatus>("cli_install"),
  cliRemove: () => invoke<CliStatus>("cli_remove"),
  /** Opens keylo.dev's Terms of use, Privacy or License page. */
  openLegal: (page: "terms" | "privacy" | "license") => invoke<void>("open_legal", { page }),
  /** Send feedback: a GitHub issue (bug), a discussion (idea, question) or an email to support. */
  openFeedback: (kind: "bug" | "idea" | "question" | "email") => invoke<void>("open_feedback", { kind }),
  /** Opens keylo.dev/docs, or one page of it (e.g. "launch-apps"). */
  openDocs: (page?: string) => invoke<void>("open_docs", { page: page ?? null }),
  otpCode: (name: string, field: string) => invoke<{ code: string; secondsLeft: number; period: number }>("otp_code", { name, field }),
  pickPasswordExport: () => invoke<string | null>("pick_password_export"),
  passwordExportFormat: (path: string) => invoke<string | null>("password_export_format", { path }),
  passwordImportPlan: (path: string, category: string | null, organize?: ImportOrganize, keepass?: KeePassUnlock) =>
    invoke<PasswordImport>("password_import_plan", { path, category, choices: organize ? { ...organize } : null, keepass: keepass ?? null }),
  /** Imports with a choice per row id (rows not listed take their default; a newer password keeps yours). */
  passwordImport: (path: string, category: string | null, choices: Record<number, ImportChoice>, deleteFile: boolean, organize?: ImportOrganize, keepass?: KeePassUnlock) =>
    invoke<PasswordImport>("password_import", { path, category, choices: { rows: choices, updateNewer: false, ...(organize ?? {}) }, deleteFile, keepass: keepass ?? null }),
  /** A KeePass database's key file; null when canceled. */
  pickKeePassKeyFile: () => invoke<string | null>("pick_keepass_key_file"),
  pickPasswordExportSave: (format: ExportFormat) => invoke<string | null>("pick_password_export_save", { format }),
  exportPasswords: (path: string, format: ExportFormat, category: string | null) =>
    invoke<PasswordExport>("export_passwords", { path, format, category }),
  /** A KeePass database (.kdbx) locked with `password`; asks for the identity check. */
  exportKeePass: (path: string, password: string, category: string | null) =>
    invoke<PasswordExport>("export_keepass", { path, password, category }),
  emergencyCodeState: () => invoke<EmergencyCodeState>("emergency_code_state"),
  /** Asks for the identity check (unless the old code was just used), then returns the new code, to show once. */
  newEmergencyCode: () => invoke<string>("new_emergency_code"),
  cancelEmergencyCode: () => invoke<boolean>("cancel_emergency_code"),
  /** Unlocks with the emergency code, which is cancelled as it's used. */
  vaultUnlockEmergency: (code: string) => invoke<void>("vault_unlock_emergency", { code }),
  /** Right after an emergency-code unlock: a new master passphrase. True when Windows Hello / Touch ID unlock was turned off. */
  emergencyNewPassphrase: (passphrase: string) => invoke<boolean>("emergency_new_passphrase", { passphrase }),
  skipEmergencyCode: () => invoke<void>("skip_emergency_code"),
  paperCandidates: () => invoke<PaperCandidate[]>("paper_candidates"),
  /** Asks for Windows Hello / Touch ID, then returns the chosen secrets' values to print. */
  paperSheet: (names: string[]) => invoke<PaperSheet>("paper_sheet", { names }),
  /** The system print dialog for this window (it has Save as PDF). */
  printPage: () => invoke<void>("print_page"),
  /** The agent's status, without WSL (its `wsl` is empty): see sshAgentWsl. */
  sshAgentStatus: () => invoke<SshAgentStatus>("ssh_agent_status"),
  /** The WSL distributions and whether each is set up. Slow on a cold start: each one is started. */
  sshAgentWsl: () => invoke<SshWslDistro[]>("ssh_agent_wsl"),
  /** Asks for Windows Hello / Touch ID. */
  sshAgentSetEnabled: (enabled: boolean) => invoke<SshAgentStatus>("ssh_agent_set_enabled", { enabled }),
  sshAgentSetOffer: (name: string, offer: SshOffer) => invoke<SshAgentStatus>("ssh_agent_set_offer", { name, offer }),
  sshAgentSetRememberUntilLock: (on: boolean) => invoke<SshAgentStatus>("ssh_agent_set_remember_until_lock", { on }),
  /** Fills in missing public keys from the private keys; returns the keys it couldn't read, with why. */
  /** Makes a new SSH key in the vault: Ed25519, or RSA (4096 bits). Returns its public key line. */
  sshAgentNewKey: (input: { name: string; kind: "ed25519" | "rsa"; host: string | null; username: string | null; offer: boolean }) =>
    invoke<{ publicKey: string; status: SshAgentStatus }>("ssh_agent_new_key", { input }),
  /** Opens where you add an SSH key on GitHub or GitLab. */
  sshAgentOpenKeyPage: (site: "github" | "gitlab") => invoke<void>("ssh_agent_open_key_page", { site }),
  /** Whether Git signs commits with this SSH key. */
  sshAgentGitSigning: (name: string) => invoke<GitSigning>("ssh_agent_git_signing", { name }),
  sshAgentSetupGitSigning: (name: string) => invoke<GitSigning>("ssh_agent_setup_git_signing", { name }),
  sshAgentRestoreGitSigning: (name: string) => invoke<GitSigning>("ssh_agent_restore_git_signing", { name }),
  sshAgentFillPublicKeys: () => invoke<[SshAgentStatus, [string, string][]]>("ssh_agent_fill_public_keys"),
  sshAgentSetupSshConfig: () => invoke<SshAgentStatus>("ssh_agent_setup_ssh_config"),
  /** Windows asks for an administrator's approval. */
  sshAgentFixService: () => invoke<SshAgentStatus>("ssh_agent_fix_service"),
  sshAgentSetupGit: () => invoke<SshAgentStatus>("ssh_agent_setup_git"),
  /** Turns Keylo's agent off and puts Windows' service back as it was; Windows asks for an administrator. */
  sshAgentRestoreService: () => invoke<SshAgentStatus>("ssh_agent_restore_service"),
  sshAgentRestoreGit: () => invoke<SshAgentStatus>("ssh_agent_restore_git"),
  /** Takes Keylo's lines back out of a WSL distribution's shell profile and stops the relay. */
  sshAgentRestoreWsl: (distro: string) => invoke<SshAgentStatus>("ssh_agent_restore_wsl", { distro }),
  /** Installs socat in a WSL distribution, as root through wsl.exe. Can take a minute. */
  sshAgentWslInstallSocat: (distro: string) => invoke<SshAgentStatus>("ssh_agent_wsl_install_socat", { distro }),
  /** Opens a new terminal in a WSL distribution. */
  sshAgentOpenWsl: (distro: string) => invoke<void>("ssh_agent_open_wsl", { distro }),
  sshAgentSetupWsl: (distro: string) => invoke<SshAgentStatus>("ssh_agent_setup_wsl", { distro }),
  browserStatus: () => invoke<BrowserStatus[]>("browser_status"),
  /** Why Safari's Keylo extension can't reach the app (null: it can, or not a Mac). */
  safariProblem: () => invoke<string | null>("safari_problem"),
  /** Asks macOS again for Keylo's Safari folder, then reopens Safari's connection; what's still wrong. */
  safariRetry: () => invoke<string | null>("safari_retry"),
  browserConnect: (id: string) => invoke<BrowserStatus[]>("browser_connect", { id }),
  browserDisconnect: (id: string) => invoke<BrowserStatus[]>("browser_disconnect", { id }),
  browserLinks: () => invoke<BrowserLink[]>("browser_links"),
  browserUnlink: (id: string) => invoke<BrowserLink[]>("browser_unlink", { id }),
  browserFrameTrust: () => invoke<BrowserFrameTrust[]>("browser_frame_trust"),
  browserFrameUntrust: (frame: string, top: string) => invoke<BrowserFrameTrust[]>("browser_frame_untrust", { frame, top }),
  emailAliasServices: () => invoke<AliasService[]>("email_alias_services"),
  emailAliasSettings: () => invoke<AliasSettings | null>("email_alias_settings"),
  emailAliasSave: (settings: AliasSettings | null) => invoke<AliasSettings | null>("email_alias_save", { settings }),
  emailAliasCheck: () => invoke<string>("email_alias_check"),
  browserLinkRequests: () => invoke<BrowserLinkRequest[]>("browser_link_requests"),
  browserLinkAnswer: (id: string, approve: boolean, replace = false) => invoke<void>("browser_link_answer", { id, approve, replace }),
  browserConsentRequests: () => invoke<BrowserConsentRequest[]>("browser_consent_requests"),
  browserConsentAnswer: (id: string, approve: boolean) => invoke<void>("browser_consent_answer", { id, approve }),
  syncStatus: () => invoke<SyncStatus | null>("sync_status"),
  /** The last sync's result alone, cheap enough to ask after every sync (the footer does). */
  syncLast: () => invoke<SyncLast | null>("sync_last"),
  syncDeviceName: () => invoke<string>("sync_device_name"),
  pickSyncFolder: () => invoke<string | null>("pick_sync_folder"),
  syncCreate: (folder: string, name: string) => invoke<SyncReport>("sync_create", { folder, name }),
  syncJoin: (folder: string, name: string, code: string) => invoke<SyncReport>("sync_join", { folder, name, code }),
  syncCode: () => invoke<string>("sync_code"),
  /** The password of the backups sync makes before deleting secrets; asks who you are first. */
  syncBackupPassword: () => invoke<string>("sync_backup_password"),
  /** Approves a device waiting to join; asks who you are first. */
  syncApprove: (id: string) => invoke<SyncReport>("sync_approve", { id }),
  syncNow: () => invoke<SyncReport>("sync_now"),
  syncPendingDeletions: () => invoke<PendingDeletions>("sync_pending_deletions"),
  syncDeleteMissing: (count: number) => invoke<SyncReport>("sync_delete_missing", { count }),
  syncRestoreMissing: () => invoke<number>("sync_restore_missing"),
  syncRename: (name: string) => invoke<void>("sync_rename", { name }),
  /** Removes a device, or turns down one waiting (a new vault key); asks who you are first. */
  syncForget: (id: string) => invoke<SyncReport>("sync_forget", { id }),
  syncLeave: () => invoke<void>("sync_leave"),
  status: () => invoke<Status>("status"),
  vaultProblem: (message?: string) => invoke<VaultProblem | null>("vault_problem", { message: message ?? null }),
  startNewVault: () => invoke<StartedOver>("start_new_vault"),
  recoverFromSync: () => invoke<StartedOver>("recover_from_sync"),
  recoverFromBackup: (path: string, password: string) => invoke<RestoreResult>("recover_from_backup", { path, password }),
  showVaultFolder: () => invoke<void>("show_vault_folder"),
  unlock: () => invoke<void>("unlock"),
  vaultHasPassphrase: () => invoke<boolean>("vault_has_passphrase"),
  vaultUnlock: (passphrase: string) => invoke<void>("vault_unlock", { passphrase }),
  setVaultPassphrase: (current: string | null, next: string | null) => invoke<void>("set_vault_passphrase", { current, new: next }),
  helloAvailable: () => invoke<boolean>("hello_available"),
  vaultHasHello: () => invoke<boolean>("vault_has_hello"),
  setVaultHello: (enable: boolean, passphrase: string | null) => invoke<void>("set_vault_hello", { enable, passphrase }),
  vaultUnlockHello: () => invoke<void>("vault_unlock_hello"),
  lock: () => invoke<void>("lock"),
  copySensitive: (text: string) => invoke<number>("copy_sensitive", { text }),
  panicStatus: () => invoke<PanicState>("panic_status"),
  panicCutoff: (exposure: Exposure) => invoke<CutoffReport>("panic_cutoff", { exposure }),
  panicRemoveDevices: (ids: string[]) => invoke<string[]>("panic_remove_devices", { ids }),
  panicRekey: (passphrase: string) => invoke<{ helloRemoved: boolean; emergencyCodeRemoved: boolean }>("panic_rekey", { passphrase }),
  panicFinish: () => invoke<void>("panic_finish"),
  panicPlan: (exposure?: Exposure) => invoke<PanicPlan | null>("panic_plan", { exposure: exposure ?? null }),
  panicPreview: (exposure: Exposure) => invoke<PanicPlan>("panic_preview", { exposure }),
  panicMark: (name: string, done: boolean) => invoke<void>("panic_mark", { name, done }),
  panicSetKind: (name: string, kind: string | null) => invoke<void>("panic_set_kind", { name, kind }),
  accountKind: (name: string) => invoke<AccountKindInfo>("account_kind", { name }),
  accountSetChangeUrl: (name: string, changeUrl: string | null) => invoke<void>("account_set_change_url", { name, changeUrl }),
  panicKinds: () => invoke<{ id: string; label: string }[]>("panic_kinds"),
  panicOpenChange: (name: string) => invoke<void>("panic_open_change", { name }),
  touch: () => invoke<void>("touch"),
  secrets: () => invoke<Secret[]>("secrets"),
  /** Keylo's one forgiving search (nicknames, typos, best first). Never reads a value. */
  searchSecrets: (query: string) => invoke<SearchResult>("search_secrets", { query }),
  types: () => invoke<SecretType[]>("secret_types"),
  saveType: (id: string | null, input: TypeInput) => invoke<SecretType[]>("save_type", { id, input }),
  deleteType: (id: string) => invoke<SecretType[]>("delete_type", { id }),
  reveal: (name: string, forEdit = false, environment: string | null = null) =>
    invoke<Record<string, string>>("reveal", { name, forEdit, environment }),
  copy: (name: string, field?: string, environment: string | null = null) =>
    invoke<number>("copy_field", { name, field: field ?? null, environment }),
  save: (input: SaveInput) => invoke<Secret>("save_secret", { input }),
  /** A secret's custom fields, in order. `reveal` (identity check) brings hidden values too. */
  customFields: (name: string, reveal = false) => invoke<CustomFieldValue[]>("custom_fields", { name, reveal }),
  /** A PEM block that lost its line breaks (pasted into a one-line box): re-wrapped, or flagged. */
  checkPem: (text: string) => invoke<PemCheck>("check_pem", { text }),
  pickSecretFile: () => invoke<StagedFile | null>("pick_secret_file"),
  /** A dropped file: its bytes go as the raw request body, not JSON. */
  stageSecretBytes: async (file: File) =>
    invoke<StagedFile>("stage_secret_bytes", new Uint8Array(await file.arrayBuffer()), { headers: { "x-file-name": encodeURIComponent(file.name) } }),
  discardStagedFile: (token: string) => invoke<void>("discard_staged_file", { token }),
  /** Save to file…: the path written, or null when canceled. Asks for the identity check; audited. */
  exportSecretToFile: (name: string) => invoke<string | null>("export_secret_to_file", { name }),
  /** A photo or PDF secret's bytes, to show in the window (asks for the identity check). */
  previewSecret: (name: string) => invoke<{ mime: string; data: string }>("preview_secret", { name }),
  replaceSecretFromFile: (name: string) => invoke<Secret | null>("replace_secret_from_file", { name }),
  setEgress: (name: string, rules: string[]) => invoke<Secret>("set_egress", { name, rules }),
  securityProfile: () => invoke<SecurityProfile>("security_profile"),
  /** Sets the level and/or the usage (each optional); a looser choice asks for the identity check. */
  setSecurityProfile: (level: string | null, usage: string | null, fromOffer = false) => invoke<SecurityProfile>("set_security_profile", { level, usage, fromOffer }),
  /** "Keep 2FA codes separate". Turning it off always asks for the identity check. */
  setKeepCodesSeparate: (on: boolean) => invoke<SecurityProfile>("set_keep_codes_separate", { on }),
  /** Sets aside the profile another device chose (a newer choice is offered again). */
  dismissProfileOffer: () => invoke<SecurityProfile>("dismiss_profile_offer"),
  setSecretStyle: (name: string, icon: string | null, color: string | null) =>
    invoke<Secret>("set_secret_style", { name, icon, color }),
  setCommands: (name: string, rules: string[]) => invoke<Secret>("set_commands", { name, rules }),
  /** Replaces a secret's tags ([]: none). Too long or too many is an error that says why. */
  setTags: (name: string, tags: string[]) => invoke<Secret>("set_tags", { name, tags }),
  /** Adds and removes tags on several secrets; one that can't take a tag is skipped, with the reason. */
  editTags: (names: string[], add: string[], remove: string[]) => invoke<TagOutcome>("edit_tags", { names, add, remove }),
  /** Renames a tag on every secret that has it. */
  renameTag: (from: string, to: string) => invoke<TagOutcome>("rename_tag", { from, to }),
  /** Removes a tag from every secret that has it. */
  deleteTag: (tag: string) => invoke<TagOutcome>("delete_tag", { tag }),
  /** "app", "agents", or "" (follow its type). Opening up an app-only secret asks for approval. */
  setVisibility: (name: string, visibility: string) => invoke<Secret>("set_visibility", { name, visibility }),
  remove: (name: string) => invoke<void>("delete_secret", { name }),
  setPinned: (name: string, pinned: boolean) => invoke<void>("set_pinned", { name, pinned }),
  recent: () => invoke<RecentUse[]>("recent"),
  categories: () => invoke<CategorySummary[]>("categories"),
  createCategory: (name: string, icon: string | null, color: string | null) =>
    invoke<CategorySummary[]>("create_category", { name, icon, color }),
  setCategoryStyle: (name: string, icon: string | null, color: string | null) =>
    invoke<CategorySummary[]>("set_category_style", { name, icon, color }),
  setCategoryPinned: (name: string, pinned: boolean) =>
    invoke<CategorySummary[]>("set_category_pinned", { name, pinned }),
  setCategoryEgress: (name: string, rules: string[]) =>
    invoke<CategorySummary[]>("set_category_egress", { name, rules }),
  setCategoryCommands: (name: string, rules: string[]) =>
    invoke<CategorySummary[]>("set_category_commands", { name, rules }),
  setCategoryAppOnly: (name: string, appOnly: boolean) =>
    invoke<CategorySummary[]>("set_category_app_only", { name, appOnly }),
  knownServices: () => invoke<Service[]>("known_services"),
  suggestServices: (hints: string[]) => invoke<Service[]>("suggest_services", { hints }),
  renameCategory: (from: string, to: string) => invoke<CategorySummary[]>("rename_category", { from, to }),
  setCategoryDescription: (name: string, description: string | null) =>
    invoke<CategorySummary[]>("set_category_description", { name, description }),
  planMove: (input: MoveInput) => invoke<MovePlan>("plan_move", { input }),
  moveSecrets: (input: MoveInput) => invoke<MoveResult>("move_secrets", { input }),
  deleteCategory: (name: string, moveTo: string | null, deleteSecrets: boolean) =>
    invoke<CategorySummary[]>("delete_category", { name, moveTo, deleteSecrets }),
  /** What deleting a folder but keeping what's inside would move (up to its parent). */
  planDissolveCategory: (name: string) => invoke<MovePlan>("plan_dissolve_category", { name }),
  /** Deletes a folder, moving its secrets and subfolders up to its parent. */
  dissolveCategory: (name: string) => invoke<DissolveResult>("dissolve_category", { name }),
  settings: () => invoke<Settings>("settings"),
  saveSettings: (settings: Settings) => invoke<Settings>("save_settings", { settings }),
  keys: () => invoke<AccessKey[]>("access_keys"),
  createKey: (input: KeyInput) => invoke<string>("create_key", { input }),
  updateKey: (id: string, input: KeyInput) => invoke<void>("update_key", { id, input }),
  revokeKey: (id: string) => invoke<void>("revoke_key", { id }),
  connectedApps: () => invoke<ConnectedApp[]>("connected_apps"),
  installedApps: () => invoke<InstalledApp[]>("installed_apps"),
  pickProgram: () => invoke<string | null>("pick_program"),
  appPlan: (input: AppInput) => invoke<AppPlan>("app_plan", { input }),
  saveApp: (input: AppInput) => invoke<AppSaveReport>("save_app", { input }),
  removeApp: (id: string) => invoke<string[]>("remove_app", { id }),
  launchApp: (id: string) => invoke<void>("launch_app", { id }),
  appIcon: (id: string) => invoke<ProgramIcon | null>("app_icon", { id }),
  programIcon: (path: string) => invoke<ProgramIcon | null>("program_icon", { path }),
  localPrograms: () => invoke<LocalProgram[]>("local_programs"),
  browserIcon: (id: string) => invoke<ProgramIcon | null>("browser_icon", { id }),
  /** A connected AI app's program (a client id, or "claude-code"; none: a plain key, found by name). */
  agentProgram: (id: string | null, name: string) => invoke<string | null>("agent_program", { id, name }),
  audit: (limit: number) => invoke<AuditRow[]>("audit_log", { limit }),
  sharedActivity: (limit: number) => invoke<AuditRow[]>("shared_activity", { limit }),
  activityAlerts: () => invoke<ActivityAlert[]>("activity_alerts"),
  secretReaders: (secret: string | null, days: number) => invoke<DeviceReads[]>("secret_readers", { secret, days }),
  generatePassword: (length: number, symbols: boolean) => invoke<string>("generate_password", { length, symbols }),
  generatePassphrase: (words: number) => invoke<string>("generate_passphrase", { words }),
  takeStartupImport: () => invoke<string[]>("take_startup_import"),
  pickImport: (folder: boolean) => invoke<string[]>("pick_import", { folder }),
  importPlan: (paths: string[], category: string | null, subfolderCategories: boolean) =>
    invoke<ImportResult>("import_plan", { paths, category, subfolderCategories }),
  importFiles: (input: ImportInput) => invoke<ImportResult & { deleted: number }>("import_files", { input }),
  pickBackup: (save: boolean) => invoke<string | null>("pick_backup", { save }),
  checkBackupPassword: (password: string) => invoke<string | null>("check_backup_password", { password }),
  createBackup: (path: string, password: string) => invoke<BackupSummary>("create_backup", { path, password }),
  openBackup: (path: string, password: string) => invoke<BackupPreview>("open_backup", { path, password }),
  restoreBackup: (overwrite: boolean) => invoke<RestoreResult>("restore_backup", { overwrite }),
  cancelRestore: () => invoke<void>("cancel_restore"),
  claudeStatus: () => invoke<ClaudeStatus>("claude_status"),
  addToClaude: (token: string) => invoke<void>("add_to_claude", { token }),
  mcpClients: () => invoke<McpClient[]>("mcp_clients"),
  connectMcpClient: (id: string, token: string) => invoke<void>("connect_mcp_client", { id, token }),
  disconnectMcpClient: (id: string) => invoke<void>("disconnect_mcp_client", { id }),
  vaultProviders: () => invoke<VaultProvider[]>("vault_providers"),
  saveVaultProvider: (id: string, input: ProviderInput) => invoke<VaultProvider[]>("save_vault_provider", { id, input }),
  vaultStatus: (id: string) => invoke<ProviderStatus>("vault_status", { id }),
  awsChoices: () => invoke<AwsChoices>("aws_choices"),
  linkSearch: (providerId: string, query: string, scope: LinkScope) => invoke<LinkedItem[]>("link_search", { providerId, query, scope }),
  linkDescribe: (providerId: string, item: LinkedItem, scope: LinkScope, severalLocations: boolean) =>
    invoke<LinkProposal>("link_describe", { providerId, item, scope, severalLocations }),
  createLinks: (input: LinkInput) => invoke<{ created: string[]; failed: string[] }>("create_links", { input }),
  /** Copies the items' values into Keylo (one approval); "keylo://vault-import-progress" reports { done, total, current }. */
  importFromVault: (input: { providerId: string; scope: LinkScope; items: LinkedItem[]; category: string | null }) =>
    invoke<PasswordImport>("import_from_vault", { input }),
  stopVaultImport: () => invoke<void>("stop_vault_import"),
  pushPreview: (providerId: string, name: string) => invoke<PushPreview>("push_preview", { providerId, name }),
  pushSecret: (providerId: string, name: string) => invoke<PushResult>("push_secret", { providerId, name }),
  mfaProviders: () => invoke<MfaProvider[]>("mfa_providers"),
  mfaPreflight: (providerId: string, input: Record<string, string>) => invoke<MfaReady>("mfa_preflight", { providerId, input }),
  mfaSetup: (providerId: string, secretName: string, input: Record<string, string>) =>
    invoke<string>("mfa_setup", { providerId, secretName, input }),
  headlessStatus: () => invoke<HeadlessStatus>("headless_status"),
  headlessAdd: (names: string[], keepInSync: boolean) => invoke<void>("headless_add", { names, keepInSync }),
  headlessRemove: (name: string) => invoke<void>("headless_remove", { name }),
  headlessSetSync: (name: string, keep: boolean) => invoke<void>("headless_set_sync", { name, keep }),
  headlessPublish: (passphrase: string, newPassphrase: boolean) => invoke<HeadlessPublishResult>("headless_publish", { passphrase, newPassphrase }),
  headlessSetTarget: (target: string | null) => invoke<void>("headless_set_target", { target }),
  headlessPickFolder: () => invoke<string | null>("headless_pick_folder"),
  headlessSetSsh: (host: string, port: number | null, dir: string) => invoke<void>("headless_set_ssh", { host, port, dir }),
  headlessTestSsh: (host: string, port: number | null, dir: string) => invoke<void>("headless_test_ssh", { host, port, dir }),
  approval: () => invoke<Approval | null>("approval_request"),
  answerApproval: (choice: "deny" | "once" | "always" | "trust") => invoke<void>("answer_approval", { choice }),
  securityPosture: () => invoke<PostureReport>("security_posture"),
  /** Checks every stored password and agent exposure. Asks for the identity check (it reads values). */
  passwordHealth: (leaks: boolean) => invoke<HealthReport>("password_health", { leaks }),
  /** Change password: saves the new one, keeping the old one in its earlier values. Returns the field id. */
  passwordChangeSave: (name: string, password: string) => invoke<string>("password_change_save", { name, password }),
  /** Change password, "keep the old one": puts the old password back. */
  passwordChangeUndo: (name: string) => invoke<void>("password_change_undo", { name }),
  /** "Not important" in the password check. */
  setNotImportant: (name: string, notImportant: boolean) => invoke<void>("account_set_not_important", { name, notImportant }),
  /** Doctor: duplicates and stale copies. Reads every value to compare (one identity check). */
  doctorScan: () => invoke<DoctorReport>("doctor_scan"),
  /** Combines `others` into `keeper`: fields copied, old passwords kept in history, rules repointed, others deleted. */
  doctorMerge: (keeper: string, others: string[], choices?: Record<string, string>) => invoke<MergeOutcome>("doctor_merge", { keeper, others, choices: choices ?? null }),
  /** What combining would leave, without changing anything. */
  doctorGroupOf: (names: string[]) => invoke<DoctorGroup>("doctor_group_of", { names }),
  doctorMergePreview: (keeper: string, others: string[], choices?: Record<string, string>) => invoke<MergePreview>("doctor_merge_preview", { keeper, others, choices: choices ?? null }),
  /** "Not duplicates" / "Leave as is": remembered for this set of secrets. */
  doctorDismiss: (names: string[]) => invoke<void>("doctor_dismiss", { names }),
  /** Removes a login's one-time code (after it's set up in an authenticator app). */
  doctorRemoveCode: (name: string) => invoke<void>("doctor_remove_code", { name }),
  /** Renames to clearer names (a move: rules follow). Returns the [from, to] pairs done. */
  doctorRename: (renames: [string, string][]) => invoke<[string, string][]>("doctor_rename", { renames }),
  /** Adds each [login, website] in one pass. Returns the names that got one. */
  doctorAddWebsites: (websites: [string, string][]) => invoke<string[]>("doctor_add_websites", { websites }),
  secretHistory: (name: string) => invoke<EarlierValue[]>("secret_history", { name }),
  /** Copies an earlier value; returns the seconds until the clipboard is cleared. */
  copyEarlierValue: (name: string, index: number) => invoke<number>("copy_earlier_value", { name, index }),
  /** The security score now, and with / without a master passphrase. */
  passphraseScore: () => invoke<{ current: number; with: number; without: number }>("passphrase_score"),
  securityHelp: (topic: string) => invoke<string>("security_help", { topic }),
  sandboxDefaults: () => invoke<SandboxDefaults>("sandbox_defaults"),
  sandboxPickFolder: () => invoke<string | null>("sandbox_pick_folder"),
  sandboxProfiles: () => invoke<SandboxProfile[]>("sandbox_profiles"),
  saveSandboxProfile: (profile: SandboxProfile) => invoke<SandboxProfile[]>("save_sandbox_profile", { profile }),
  deleteSandboxProfile: (name: string) => invoke<SandboxProfile[]>("delete_sandbox_profile", { name }),
  sandboxes: () => invoke<SandboxSummary[]>("sandboxes"),
  sandboxOutput: (id: number) => invoke<string>("sandbox_output", { id }),
  sandboxStart: (input: SandboxInput) => invoke<SandboxSummary>("sandbox_start", { input }),
  sandboxWrite: (id: number, data: string) => invoke<void>("sandbox_write", { id, data }),
  sandboxResize: (id: number, cols: number, rows: number) => invoke<void>("sandbox_resize", { id, cols, rows }),
  sandboxStop: (id: number) => invoke<void>("sandbox_stop", { id }),
  sandboxDismiss: (id: number) => invoke<void>("sandbox_dismiss", { id }),
  policyStatus: () => invoke<PolicyStatus>("policy_status"),
  policyReview: (name: string) => invoke<PolicyReview>("policy_review", { name }),
  policyAccept: (name: string) => invoke<PolicyStatus>("policy_accept", { name }),
  policyDiscard: (name: string) => invoke<PolicyStatus>("policy_discard", { name }),
  policyProtect: () => invoke<PolicyStatus>("policy_protect"),
  policySecretReview: (name: string) => invoke<SecretPolicyReview>("policy_secret_review", { name }),
  policySecretAccept: (name: string) => invoke<PolicyStatus>("policy_secret_accept", { name }),
  diagRead: (lines: number, level: DiagLevel) => invoke<DiagEntry[]>("diag_read", { lines, level }),
  diagClear: () => invoke<number>("diag_clear"),
  diagPath: () => invoke<string>("diag_path"),
  diagOpenFolder: () => invoke<void>("diag_open_folder"),
  keyloProcesses: () => invoke<KeyloProcess[]>("keylo_processes"),
  stopKeyloProcesses: (targets: { pid: number; startedMs: number }[]) => invoke<StopReport>("stop_keylo_processes", { targets }),
  lockAndDisconnectAgents: () => invoke<StopReport>("lock_and_disconnect_agents"),
};

/** What a running Keylo process is doing (keylo_platform::processes::Role). */
export type ProcessRole =
  | { kind: "mcp" }
  | { kind: "sandbox" }
  | { kind: "cli"; command: string }
  | { kind: "helper" }
  | { kind: "approval" }
  | { kind: "app" };

/** A Keylo process running on this computer as you (not this window). */
export interface KeyloProcess {
  pid: number;
  role: ProcessRole;
  /** When it started, in ms since 1970. Stopping checks it, so a reused process id is never hit. */
  startedMs: number;
  /** The app that started it ("Claude Code", "cmd.exe"); null when that app has ended. */
  parent: string | null;
  parentPid: number | null;
  /** That app's program file, when it could be read. */
  parentPath: string | null;
  /** Keylo was updated while it runs, so it still runs the version before. */
  outdated: boolean;
  /** What an MCP server says about itself; null for other programs, and for one an older Keylo started. */
  note: McpNote | null;
}

/** For showing only: the agent names itself. */
export interface McpNote {
  /** The folder the agent started it in: usually its project. */
  folder: string | null;
  client: string | null;
  clientVersion: string | null;
  /** Its access key's name. */
  key: string | null;
  keyloVersion: string;
  requests: number;
  lastRequestMs: number | null;
}

export interface StopReport {
  stopped: number;
  /** Why the others weren't stopped. */
  failed: string[];
}

/** The diagnostic log's levels, most severe first. */
export type DiagLevel = "error" | "warn" | "info";

/** One diagnostic log line (never holds secret values). */
export interface DiagEntry {
  /** Local time with offset, e.g. 2026-12-04T11:20:31.123-05:00. */
  time: string;
  level: DiagLevel;
  /** Which process wrote it: "app", "cli" or "mcp". */
  component: string;
  pid: number;
  target: string;
  message: string;
}

export function message(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
}

/** A date to read at a glance: "3 d ago" for the last month, then "Mar 3, 2024". */
export function dateLabel(iso: string): string {
  const days = (Date.now() - new Date(iso).getTime()) / 86400000;
  if (days < 30) return timeAgo(iso);
  return new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

export function timeAgo(iso: string): string {
  const seconds = (Date.now() - new Date(iso).getTime()) / 1000;
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  if (seconds < 86400 * 30) return `${Math.floor(seconds / 86400)} d ago`;
  return new Date(iso).toLocaleDateString();
}

/** Posture band for a 0-100 score: strong (>=80), reasonable (>=55), else consider. Shared by the
 *  Security panel and the footer badge so they colour identically. */
export interface HealthFinding {
  name: string;
  field: string;
  note: string;
}

export interface HealthReport {
  checked: number;
  /** Whether leaked passwords were looked for, and why some couldn't be. */
  leaksChecked: boolean;
  leaksError: string | null;
  leaked: HealthFinding[];
  weak: HealthFinding[];
  /** Each group shares one password. */
  reused: HealthFinding[][];
  old: HealthFinding[];
  /** Not used in over a year: candidates to delete (not counted as a problem). */
  unused: HealthFinding[];
  /** Tokens that have expired or will within two weeks (not counted as a problem). */
  expiring: HealthFinding[];
  noCodes: string[];
  reachableDocuments: string[];
  unlimited: string[];
  /** Every secret named above, by full name: its kind and whether it's important. */
  accounts: Record<string, HealthAccount>;
}

export interface HealthAccount {
  kind: string;
  kindLabel: string;
  /** How much harm a takeover does, 0–100. */
  weight: number;
  /** Put first: a harmful kind, not marked "Not important". */
  important: boolean;
  notImportant: boolean;
}

export function bandClass(score: number): "strong" | "reasonable" | "consider" {
  return score >= 80 ? "strong" : score >= 55 ? "reasonable" : "consider";
}

// ---------------------------------------------------------------------------- panic button

/** What you think was exposed. */
export type Exposure = { kind: "email"; value: string } | { kind: "password"; value: string } | { kind: "device" } | { kind: "vault" };

export interface PanicState {
  started: string | null;
  exposure: Exposure | null;
  cutoffAt: string | null;
  keysRevoked: number;
  /** The vault key is replaced when you lock (or right after the next unlock). */
  rekeyPending: boolean;
  rekeyedAt: string | null;
  devicesRemoved: string[];
}

export interface CutoffReport {
  state: PanicState;
  /** Agents' MCP servers and sandboxes stopped. */
  stopped: number;
  problems: string[];
}

export interface PanicPlanItem {
  name: string;
  kind: string;
  kindLabel: string;
  /** "chosen" when you picked the kind. */
  kindSource: string;
  why: string[];
  score: number;
  changeUrl: string | null;
  done: boolean;
}

export interface PanicKeyItem {
  name: string;
  kind: string;
  kindLabel: string;
  type: string | null;
  folder: string | null;
  why: string[];
  done: boolean;
}

export interface PanicPlan {
  exposure: Exposure;
  email: string | null;
  accounts: PanicPlanItem[];
  keys: PanicKeyItem[];
  started: string | null;
  done: number;
  total: number;
}

/** A secret's account kind, as its page shows it. */
export interface AccountKindInfo {
  kind: string;
  kindLabel: string;
  /** "chosen" (you picked it), "type", "site", "name" or "default". */
  source: string;
  /** What Keylo would pick on its own. */
  autoKind: string;
  autoLabel: string;
  autoSource: string;
  /** Your own change-password link. */
  changeUrl: string | null;
  /** The one Keylo uses without yours (the site's, or a known page). */
  usualChangeUrl: string | null;
}
