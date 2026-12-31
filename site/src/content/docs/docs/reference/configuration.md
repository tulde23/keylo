---
title: Configuration
description: Keylo's settings, environment variables and data folder.
---

## Settings

Change these in **Settings → Security profile** (under Fine-tune) or with `keylo config`. `keylo config` on its own shows them.

| Setting | Command | Default | Range |
|---|---|---|---|
| When to check it's you | `keylo config hello session\|always\|never` | `session` | |
| Session length (minutes) | `keylo config session-minutes 30` | 15 | 1–1440 |
| [Changes without asking](/docs/security/unlocking/#changes-in-a-row) (minutes) | `keylo config change-window-minutes 5` | 1 | 0–60 (0 always asks) |
| [App reads without asking](/docs/launch-apps/#when-you-quit-or-restart-keylo) (minutes, `keylo config` only) | `keylo config app-read-minutes 10` | 5 | 0–60 (0 always asks) |
| Clear the clipboard after (seconds) | `keylo config clipboard-seconds 45` | 30 | 5–600 |
| Keep the activity log (days) | `keylo config audit-days 365` | 90 | 7–3650, or `forever` |
| [Remember an approval for a program](/docs/fewer-prompts/#remember-an-approval-for-a-program) (minutes) | `keylo config program-read-minutes 10` | 0 (always asks) | 0–15 |
| [Shortcuts start apps without asking](/docs/launch-apps/#shortcuts) | `keylo config shortcut-start no-ask` | `ask` | `ask`, `no-ask` |

Some of these make Keylo ask less. [Fewer prompts](/docs/fewer-prompts/) says what each one opens you up to.

Changing a setting asks for your identity check. Changing when to check it's you always asks, even
when it's set to `never`.

Which types are [app only](/docs/app-only/) by default is set in **Settings → Secret types**.

## Master passphrase

On Windows and macOS you can add a master passphrase on top of your computer account. Then the vault
can't be opened, even by a program running as you, until you type it. You can then unlock with
**Windows Hello** or **Touch ID** instead of typing it. The passphrase still works if that shortcut
stops working (a reset PIN, a cleared TPM). It can't help if your computer account's own key is lost:
see [Things that lose your vault's key](/docs/reference/troubleshooting/#things-that-lose-your-vaults-key).

- **App:** **Settings → Passphrase & unlock**.
- **Terminal:** `keylo passphrase set`, `change` or `remove`. `keylo unlock` and `keylo lock` open
  and close the vault.

:::danger
If you forget the passphrase, the vault can't be opened. When you set or change it, Keylo offers to
[print it](/docs/import-export-backup/#print-your-master-passphrase): keep the page somewhere safe.
Keep a [backup](/docs/import-export-backup/#backups) or use [sync](/docs/sync/) too. The unlock
screen's **Forgot your passphrase?** link shows the ways back.
:::

### Emergency code

An emergency code is a printed way back in, for when you forget your passphrase and Windows Hello or
Touch ID stops working too. It's optional.

- **Make one:** **Settings → Passphrase & unlock → Emergency code → Make a code**. Keylo shows it
  once and keeps no copy. Choose **Print it** and keep the page with your
  [paper copy](/docs/import-export-backup/#print-a-paper-copy), somewhere safe and away from the
  computer.
- **Use it:** on the unlock screen, choose **Forgot your passphrase?**, then **Use your emergency
  code**. In a terminal, run `keylo unlock --emergency-code`. Capital letters, spaces and dashes don't
  matter, and a typo is caught before Keylo tries it.
- **It works once.** After you unlock with it, Keylo asks you to make a new code and print it. If you
  forgot your passphrase, choose a new one first. If you skip it, you have no code until you make one.
- **One at a time.** Making a new code cancels the old one. Setting, changing or removing your
  passphrase cancels it too, and so does the [panic button](/docs/panic-button/). Keylo tells you when
  that happens, and the [Security screen](/docs/desktop-app/#security) says when you have none.

The code opens the vault on this computer only, for your account. It doesn't help on a new computer,
or if your account's own key is lost (see
[Things that lose your vault's key](/docs/reference/troubleshooting/#things-that-lose-your-vaults-key)).
For those, keep [sync](/docs/sync/) or a [backup](/docs/import-export-backup/#backups). Emergency codes
are for Windows and macOS. On Linux, the vault opens with your desktop keyring and has no master
passphrase, so there's nothing for a code to replace.

:::caution
Anyone with the page who can sign in to your computer as you can open the vault. Keep it locked
away, and shred it when it stops working.
:::

## Environment variables

| Variable | What it's for |
|---|---|
| `KEYLO_ACCESS_KEY` | The access key for `keylo mcp` and `keylo run` (your AI app's settings set it). `keylo launch` sets it for an app's run |
| `KEYLO_APP`, `KEYLO_EXE` | Set by `keylo launch` for the app: its name in Keylo, and the full path of `keylo` to call |
| `KEYLO_HOME` | A different data folder, for tests and experiments |
| `KEYLO_PREFIX` | Keeps a test vault's entries apart from your real ones |
| `KEYLO_STORE` | Linux: `keyring` or `file`. macOS: `keychain` or `file`. Overrides the remembered choice |
| `KEYLO_PASSPHRASE`, `KEYLO_PASSPHRASE_FILE` | The passphrase for the vault file (Linux, or macOS over SSH), for unattended use |
| `KEYLO_VAULT_CACHE_MINUTES` | How long an unlocked vault file stays unlocked (15 by default; 0 turns it off) |
| `KEYLO_KEYCHAIN` | macOS: use this keychain file instead of the login keychain |

`KEYLO_HOME` together with `KEYLO_PREFIX` gives you a separate, throwaway Keylo for experiments.

## Data folder

| System | Where |
|---|---|
| Windows | `%LOCALAPPDATA%\Keylo` |
| macOS | `~/Library/Application Support/Keylo` |
| Linux | `~/.local/share/Keylo` |

The main files:

| File | Holds |
|---|---|
| `keylo.db` | The vault: values and details, all encrypted |
| `keylo.db.marker`, `vault.db.marker` | A note that a vault exists here (no secrets), so a lost vault is reported instead of replaced. See [When the vault can't open](/docs/reference/troubleshooting/#when-the-vault-cant-open) |
| `keylo.db.damaged-*` | An old vault kept aside when you started a new one |
| `vault.db`, `store.txt` | Linux without a keyring, or macOS over SSH: the passphrase-protected vault file, and which store is in use |
| `config.json` | Settings, access keys (as hashes), apps Keylo starts and vault provider settings |
| `categories.json` | Folders: icons, colors, descriptions and rules |
| `secret-policy.json`, `sandboxes.json` | Each secret's rules, and saved sandbox setups |
| `*.sig`, `*.good` | Signatures on the files above, and the last approved copies |
| `types.json` | Your custom types |
| `audit.log` | The activity log, one JSON line per entry |
| `pins.json`, `recent.json`, `ui.json` | Pins, recent secrets, theme and window layout |
| `blobs/`, `icons/` | Large values (encrypted) and uploaded icons |
| `sync.json`, `sync-trust.bin`, `sync-state.bin`, `sync-backups/` | Sync: the folder, this device's keys with the vault key and device list (protected), what the last sync saw, and backups made before mass deletions |
| `headless.json`, `headless-vault.db` | Secrets published for servers and SSH sessions |
| `desktop-runs.bin`, `app-reads.bin`, `program-reads.bin` | Apps started from Keylo that are still running (token hashes only, protected), and reads you approved for them or for [other programs](/docs/fewer-prompts/#remember-an-approval-for-a-program) in the last few minutes (signed, protected). See [When you quit or restart Keylo](/docs/launch-apps/#when-you-quit-or-restart-keylo) |

None of these hold a secret's value in readable form. Copy secrets to another computer with a
[backup](/docs/import-export-backup/#backups) or [sync](/docs/sync/), not by copying this folder.

## Servers and SSH sessions

On Linux without a desktop keyring (servers, containers, WSL), and on macOS over SSH, Keylo keeps
its own vault file protected by a passphrase. Keylo asks for it in the terminal, or reads
`KEYLO_PASSPHRASE` or `KEYLO_PASSPHRASE_FILE`.

`keylo headless` publishes a chosen set of secrets into a separate vault file,
`headless-vault.db`, so a server, WSL, a container or an SSH session holds only what it needs.
When a folder has no `vault.db` of its own, Keylo opens `headless-vault.db` there. Older
`.json` versions of either file are converted the first time they're unlocked. See
[Servers, WSL and containers](/docs/servers-and-containers/).

```bash
keylo headless add deploy-key db-password --sync    # choose secrets; --sync keeps them current
keylo headless publish --to FOLDER                  # write them (asks for a passphrase)
keylo headless                                      # what's published, and whether it's current
```
