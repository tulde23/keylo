# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
**[Report a vulnerability](https://github.com/tulde23/keylo/security/advisories/new)** (GitHub's
private vulnerability reporting).

Include what you found, how to reproduce it, the Keylo version (`keylo version`) and your operating
system. You'll get a reply within a few days. Fixes ship in a new release, and the advisory is
published once people have had a chance to update.

Only the latest release is supported. The app offers updates as they come out (Settings → About to
check now); on Windows, `keylo update` also installs them.

## Threat model

Keylo keeps API keys, passwords and tokens out of AI agents' context: agents **use** secrets by
having Keylo run commands with them, and never **read** them. This is a summary; [keylo.dev/docs/security](https://keylo.dev/docs/security/) has the details.

### What Keylo protects against

- **Values reaching an agent's context.** No MCP tool returns a value, access keys are use-only (an
  agent can run a command or make an API call *with* a secret, never read it), and values that appear
  in a command's output or an API response are replaced with `[keylo:name]` before the agent sees them.
- **Agents using secrets they shouldn't.** An access key covers chosen categories or secrets; anything
  else needs your approval, confirmed with Windows Hello, Touch ID or your system password. Approvals
  show the exact command and the agent's stated reason. Every use is written to an audit log.
- **Secrets in plain-text files** (`.env`, key folders) being read, committed, synced or shared.
- **Values in shell history or the process list.** Values are never taken as command-line arguments.
  A credential a program reads as a file (a service-account or OAuth JSON, a kubeconfig, a PEM key)
  is written to a short-lived file only you can read, the variable set to its path; the file is
  overwritten and removed when the command exits, so the value is never passed on the command line
  or left on disk.
- **Other users on the computer, and a stolen disk or copied backup.** Secret values live in Keylo's
  vault (`keylo.db`), each encrypted under a key the OS protects — DPAPI on Windows, the macOS
  Keychain on macOS, the desktop keyring on Linux — or, on a headless box with no desktop session
  (a Linux server, or macOS over SSH), in Keylo's passphrase-wrapped vault file, all tied to your
  account. On Windows, macOS and the Linux keyring
  vault, secrets' details (names, categories, usernames, websites, notes) are readable by programs
  running as you, as Credential Manager and Keychain attributes always were. Keylo
  authenticates the whole vault (every value, every detail and the set of entries) under its key and
  checks it before every read and change, so a secret added, removed, altered or rolled back to an
  older copy by anything **without the key** is refused. This detection assumes the attacker never had the key: code running as you
  can read the key and so could also re-sign the vault, and replacing the entire vault file with a
  complete older copy can't be caught without an anchor outside the file — both are the same-user
  case below.
- **The sync folder and the service that syncs it.** Synced secrets are encrypted (AES-256-GCM) with a
  key the service never sees; changed files are rejected.

### What it doesn't protect against

- **A master passphrase closes most of this** (Windows and macOS, opt-in): with one set, the vault key
  is also wrapped by an Argon2id key from the passphrase, so a copied disk or same-user code can't open
  the vault while it's locked, and can't open it at all without the passphrase. During an unlocked
  session the key is cached (OS-sealed) so agents can use it, as on Linux; `keylo lock` ends that.
- **Unlocking with Windows Hello / Touch ID** (opt-in, needs a master passphrase first): the vault key
  is wrapped a second way, under a key a biometric gesture releases from hardware — on Windows a
  TPM-bound credential (`KeyCredentialManager`), on macOS a Secure Enclave key (ECDH) — so you unlock
  with a PIN or fingerprint instead of typing the passphrase. The private key never leaves the
  TPM/Secure Enclave and is useless without the gesture, so this wrap can't be undone at rest. It never
  replaces the passphrase: the passphrase stays your recovery key, so a reset PIN, a cleared TPM/Enclave
  or a new machine loses only the biometric shortcut, never the vault. Removing the passphrase removes
  the biometric wrap too.
- **Recovering the vault.** The vault file is tied to this OS account (DPAPI on Windows), so copying it
  to another machine won't open it — even with the passphrase. The portable recovery artifact is an
  **encrypted backup** (`.keylo`, AES-256-GCM, Argon2id), which opens on any PC or Mac with its
  password; keep one, and its password, somewhere other than Keylo. Synced installs can also recover
  from another device with the join code.
- **An agent, or any program, with unrestricted shell access as you.** Keylo's protection holds for
  agents that use secrets through Keylo (the MCP server or `keylo run`). A program running as you can
  otherwise read the same store Keylo uses:
  - **Windows:** the vault's key is protected with DPAPI, which any program running as your user can
    ask Windows to decrypt, so such a program can decrypt the vault's values (as it could read
    Credential Manager).
  - **Linux:** an unlocked desktop keyring can be read by any program in your session, and the vault
    key is cached in your kernel keyring for 15 minutes after unlocking.
  - **macOS:** the vault's key is a single Keychain item on Keylo's access list; the Keychain asks you
    before any program other than Keylo reads it (a program that reads it can then decrypt the vault's
    values). Deny the prompt unless you started that program yourself.

  To keep an agent from going around Keylo, run it with **`keylo shell`** — it launches the agent as a
  distinct, lesser principal: a scoped, ephemeral access key in a **sealed** context that can't ride
  your unlock, can't reveal or mutate, denies anything outside its scope (on both the Bash `keylo`
  path and the agent's MCP server), can't lift the seal by clearing its environment, and has your
  exported credential variables (`$AWS_SECRET_ACCESS_KEY`, `$GITHUB_TOKEN`, …) stripped from it. On
  Linux and macOS it adds, **by default**, a **kernel** boundary (bubblewrap / `sandbox-exec`) that hides
  your credential directories (`~/.ssh`, `~/.aws`, …) and makes Keylo's policy files, shell startup
  files and git hooks read-only (`.git/config` and `PATH` directories under `$HOME` stay writable; see
  the design doc), and limits its network to the secrets' egress hosts (plus `--allow-host`), failing
  closed for a secret with no allowlist — on Linux and macOS a kernel boundary
  (`bwrap --unshare-net` / `sandbox-exec`), on Windows a cooperative proxy. On **Windows** kernel file
  isolation isn't available yet — the env scrub and credential-store shield still apply, but a program
  running as you can read your *other* on-disk credentials or edit Keylo's config directly, so for
  untrusted code also use WSL2, a container, or a separate user account.
  `keylo get` always asks for your
  identity check, so it can't be used silently, and a **master passphrase** keeps the vault — hence all
  agent access — locked until you unlock it. See [Command isolation](https://keylo.dev/docs/security/command-isolation/).
- **A command you approve.** It receives the real value and can do anything with it, including sending
  it elsewhere or encoding it so the redactor doesn't recognise it. Redaction catches accidental
  leaks, not deliberate ones. Don't approve commands you don't understand.
- **Malware running as you.** The identity check is a presence check, not encryption.
- **Linked vaults** (1Password, Bitwarden, AWS Secrets Manager, Azure Key Vault, Google Cloud Secret
  Manager, HashiCorp Vault, Doppler): Keylo is only as strong as their setup.
- **A synced device you no longer control,** or anyone with the join code and access to the sync
  folder.

### What Keylo connects to

Keylo has no server and no account. It goes online only to check for updates (GitHub releases), to
download an icon from an address you paste, to look for leaked passwords if you turn that on (only the
first 5 characters of each password's hash are sent), through the `op` and `aws` command lines for linked
secrets, and, in the Android app, to Google Drive for sync. See [Privacy](https://keylo.dev/privacy/).
Releases are signed: Windows and macOS updates carry a minisign signature that the updater
checks, and the macOS app is signed with a Developer ID and notarized by Apple.
