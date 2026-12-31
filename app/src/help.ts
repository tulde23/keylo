/**
 * Keylo's in-app help: a short note for each page and section, shown by the ⓘ beside its heading
 * (see `InfoTip`). Each note says what the place is for in a sentence or two and links to the guide
 * on keylo.dev that covers it. Keep them short and plain; the guides have the detail.
 */
export type HelpTopic = {
  title: string;
  text: string;
  /** A keylo.dev docs path, e.g. "launch-apps". */
  doc?: string;
};

export const HELP = {
  agents: {
    title: "Agents",
    text: "AI apps and coding agents that use your secrets through Keylo. Each one gets only the secrets you pick, and never sees their values.",
    doc: "connect-agents",
  },
  "agents.ai": {
    title: "AI apps",
    text: "Apps like Claude Code, Claude Desktop or Cursor. Each has its own access key, so you can see what it used and turn it off any time.",
    doc: "connect-agents",
  },
  "agents.sandboxes": {
    title: "Sandboxes",
    text: "A coding agent started in a terminal with only the secrets you pick, kept away from your other logins and files.",
    doc: "keylo-shell",
  },
  "agents.running": {
    title: "Running now",
    text: "Keylo programs running on this computer, such as an AI app's connection to Keylo. Stop one here if you don't recognize it.",
    doc: "agents",
  },
  apps: {
    title: "Apps",
    text: "Programs on this computer that sign in with your passwords or one-time codes. Keylo starts the app and lets it use only the secrets you picked, for that run only.",
    doc: "launch-apps",
  },
  security: {
    title: "Security",
    text: "How safe your vault is: a score, weak or reused passwords, what has used your secrets, and a password generator.",
    doc: "security",
  },
  "security.score": {
    title: "Score",
    text: "A setup score: one number for how well Keylo is set up on this computer, and the few changes that would raise it most. Passwords aren't in the number. Check them on Passwords; their problems show here too.",
    doc: "security",
  },
  "security.setup": {
    title: "Setup",
    text: "How Keylo itself is protected on this computer: how it unlocks, when it locks, and what it asks before changes.",
    doc: "security/unlocking",
  },
  "security.passwords": {
    title: "Passwords",
    text: "Passwords that are weak, used in more than one place, not changed in a long time, or (if you turn that on) found in a known data breach, with your most important accounts first. Start at the top. Change walks you through a new password without losing the old one.",
    doc: "desktop-app",
  },
  "security.leaks": {
    title: "Leaked passwords",
    text: "Keylo asks Have I Been Pwned, a free service, whether a password is in a known data breach. It never sends your passwords, usernames or sites: only the first 5 of the 40 characters of each password's hash. The service sees those and your IP address.",
    doc: "desktop-app",
  },
  "secret.accountKind": {
    title: "Account",
    text: "What kind of account this is: email, banking, shopping and so on. Keylo works it out from the type, the website or the name, and you can pick another. The panic button uses it to put the passwords that matter most first. The change-password page is where its Change password button goes.",
    doc: "panic-button",
  },
  "security.panic": {
    title: "Panic button",
    text: "For when you think an account, a device or your vault was exposed. Cut off every agent and app now, remove your other devices, replace the vault key when you lock, and change the passwords that matter most, in order. Preview the plan first to see the list without changing anything.",
    doc: "panic-button",
  },
  "security.doctor": {
    title: "Doctor",
    text: "Finds secrets saved more than once, and look-alikes that are different accounts. Keylo matches by site, username and value, never just the name. Combining keeps old passwords in history and moves rules to the one you keep. It also lists logins with no website, which autofill never offers, and adds the websites it suggests in one go.",
    doc: "doctor",
  },
  "security.activity": {
    title: "Activity",
    text: "Every time a secret was used or changed, and by whom: you, the command line, an AI app or an app Keylo started. Each entry names the agent, such as Claude Code, and the programs that asked. That's a strong hint, not proof. If you sync, All devices adds what your other devices shared, each marked with its device.",
    doc: "access-keys",
  },
  "security.tools": {
    title: "Tools",
    text: "Make a strong password or passphrase.",
  },
  "settings.profile": {
    title: "Security profile",
    text: "How careful Keylo is, from Relaxed to Paranoid, in one choice; and how you use Keylo, which decides whether the keylo command and agents can use your secrets at all.",
    doc: "security-profile",
  },
  "settings.general": {
    title: "Passphrase & unlock",
    text: "Your master passphrase, unlocking the vault with it or with your fingerprint or face, and an emergency code for when you can't do either.",
    doc: "security/unlocking",
  },
  "settings.appearance": {
    title: "Appearance",
    text: "Theme, text size and how lists look.",
    doc: "desktop-app",
  },
  "settings.icons": {
    title: "Website icons",
    text: "Get each site's own icon for secrets that don't have one. Runs only when you ask, and you look the icons over before any is kept.",
    doc: "organize",
  },
  "settings.agents": {
    title: "Access keys",
    text: "Every key that lets an app or script use your secrets. Each key covers only what you chose, and you can revoke it any time.",
    doc: "access-keys",
  },
  "settings.types": {
    title: "Secret types",
    text: "The kinds of secrets you can save, like a login or an API key, and their fields. Add your own.",
    doc: "concepts",
  },
  "settings.vaults": {
    title: "Vault providers",
    text: "Link secrets that live in another vault, such as 1Password or AWS Secrets Manager. Keylo reads them when they're used.",
    doc: "linked-vaults",
  },
  "settings.browser": {
    title: "Browser",
    text: "The Keylo extension fills your logins in Chrome, Edge and Brave, only on the site each one is saved for. Link a browser once, and unlink it here.",
    doc: "browser-extension",
  },
  "settings.ssh": {
    title: "SSH agent",
    text: "Keylo holds your SSH keys for ssh and git, and asks you before a program uses one. Choose which keys it offers.",
    doc: "ssh-agent",
  },
  "settings.sync": {
    title: "Sync",
    text: "Keep your vault the same on your computers and phone, through a folder or cloud drive you choose. It stays encrypted.",
    doc: "sync",
  },
  "settings.headless": {
    title: "Headless access",
    text: "A separate vault for servers and containers with no one at the screen. Choose which secrets go there.",
    doc: "servers-and-containers",
  },
  "settings.backup": {
    title: "Backup & import",
    text: "Save an encrypted backup, restore one, or bring in passwords from another password manager.",
    doc: "import-export-backup",
  },
  "settings.diagnostics": {
    title: "Diagnostics",
    text: "Details that help when something isn't working.",
    doc: "reference/troubleshooting",
  },
  "settings.command": {
    title: "Command line",
    text: "Put the keylo command on your PATH, so you can use Keylo from Terminal.",
    doc: "install",
  },
  "settings.help": {
    title: "Help",
    text: "Short guides to how Keylo works, and links to the full docs.",
  },
  "settings.about": {
    title: "About",
    text: "Keylo's version and updates.",
  },
} satisfies Record<string, HelpTopic>;

export type HelpKey = keyof typeof HELP;
