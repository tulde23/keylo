---
title: Troubleshooting
description: Common problems and how to fix them.
---

Start with these two commands:

- `keylo status` shows the version, the session, the data folder and which store is in use.
- `keylo log` shows Keylo's recent errors and warnings (never secret values). In the app:
  **Settings → Diagnostics**.

| Problem | What to do |
|---|---|
| "Windows Hello isn't available" | Set up a PIN or fingerprint in Windows **Settings → Accounts → Sign-in options**, or run `keylo config hello never`. |
| An agent's Keylo tools don't appear | Restart the app (in Claude Code, run `/mcp`). Check the **Agents** page, or run `keylo mcp` in a terminal. |
| "The access key … isn't valid" | The key was revoked, expired or replaced. Make a new one on the **Agents** page and connect the app again. |
| An approval window never appeared | It may be behind other windows. Without the app installed, it's a system dialog; on Linux that needs `zenity` or `kdialog` and a desktop session. |
| A secret is refused for a command or site | It has [site or command rules](/docs/egress-and-command-rules/) that don't include it. Widen them, or use the allowed program on its own (no pipes or `&&`). |
| "Keylo's settings were changed outside Keylo" | Something edited Keylo's files directly on this device. (Changes you make in Keylo on your other devices don't cause this.) The last approved version is in effect. Run `keylo policy review NAME`, or choose **Review** in the app, then accept or discard the change. See [Signed policy](/docs/security/signed-policy/). |
| Sync says **Sync held** | Many secrets, or all of them, are missing on one device. Choose **Review and delete everywhere…** or **Restore them**. See [Sync](/docs/sync/#when-many-secrets-are-deleted-at-once). |
| "Keylo's vault is missing" | See [Keylo's vault is missing](#keylos-vault-is-missing). |
| "Keylo's vault … is damaged" or "Couldn't open Keylo's vault" | See [Keylo's vault is damaged](#keylos-vault-is-damaged). |
| "… was changed outside Keylo, so it isn't trusted" | See [The vault was changed outside Keylo](#the-vault-was-changed-outside-keylo). |
| "Keylo's vault key is missing", or the phone's key is missing or was invalidated | See [The vault's key is missing](#the-vaults-key-is-missing). |
| A synced secret has a conflict | Choose **Resolve** on the banner and pick a version. |
| Android: "Google doesn't recognize this copy of Keylo" when you choose Google Drive | Google doesn't recognize this copy of the app yet, so it can't open Google Drive. That's on Keylo's side, not your phone's: try again later. Sync still works on your computers. |
| Android: Keylo is the autofill service, but Chrome still offers Google's passwords | In Chrome, open **Settings → Autofill services** and choose **Autofill using another service**. Keylo's **Settings → Use Keylo in Chrome** opens it. |
| Android: **Import → Choose an app** says no app can share its passwords yet | No password manager on your device offers to share with Keylo yet. Export your passwords to a file from your old password manager, then tap **Choose an export file**. |
| The mobile app won't unlock | Keylo needs a screen lock. Set a PIN, pattern, password or passcode in your device's settings. |
| Android: the Unlock button keeps spinning | Update Keylo. Older versions could wait for a fingerprint prompt that Android never showed after the app came back from the background. Now Keylo asks only when it's on screen, and a tap on **Unlock** always asks again. |
| "1Password CLI (op) isn't installed" or "isn't signed in" | Install `op`, then turn on **Integrate with 1Password CLI** in the 1Password app. |
| macOS or Linux: the app says a vault's command-line tool (`bw`, `op`, `aws`…) isn't installed, but it works in Terminal | Update Keylo. Older versions opened from the Dock, Finder or a desktop menu didn't look in Homebrew's or npm's folders. Now Keylo also looks where your login shell does. If it's still not found, check that `which bw` (or the tool's name) prints a path in a new Terminal window, then quit and reopen Keylo. |
| AWS: "no region chosen" | Pass `--region`, set one (`keylo provider set aws region …`), or give your profile a region. |
| AWS: credentials expired | `aws sso login --profile NAME`. |
| "Keylo's vault is locked" | Open the app and unlock it, or run `keylo unlock`. For unattended use, set `KEYLO_PASSPHRASE_FILE`. |
| Linux: the keyring isn't available | Use Keylo from your desktop session, unlock the keyring, or switch to the vault file with `KEYLO_STORE=file`. |
| macOS: `keylo: command not found` | In Keylo, choose **Settings → Command line → Install the keylo command**, then open a new Terminal window. If you installed with Homebrew, run `brew link` or reinstall the cask. |
| macOS: "keylo-mac isn't installed" | Run `keylo` from inside Keylo.app (or the link to it), not a copy elsewhere. |
| macOS keeps asking for keychain access | Choose **Always Allow**. |
| Copying fails on Linux | Install `wl-clipboard` (Wayland) or `xclip` (X11). Without a desktop there's no clipboard: use `keylo get`. |

## When the vault can't open

Keylo remembers that you had a vault. The first time a vault opens, Keylo writes a small file next
to it, `keylo.db.marker` (`vault.db.marker` on Linux). It holds no secrets, only the fact that a vault existed, how its key is
kept, and when. So if the vault file disappears or gets damaged, Keylo never quietly starts a new,
empty one. It tells you what happened and offers a way back. Nothing is deleted on your other
devices.

### The ways back

The desktop app and the mobile app show a recovery screen with these choices:

- **Restore from sync.** If this device syncs, Keylo starts a new vault and brings back everything
  from your sync folder. On a phone, you can also join sync again with a code from another device.
- **Restore from a backup file.** Pick a `.keylo` backup and type its password. Keylo checks the
  password first, then starts a new vault and restores the backup into it.
- **Start a new vault.** An empty vault. The old file is kept as `keylo.db.damaged-<date and time>`
  (`vault.db.damaged-…` on Linux) in the same folder, even when it's empty. Keylo never deletes it.
- **Show the vault folder** (desktop) opens Keylo's data folder, so you can see or copy the old file.

From a terminal, or on a server:

```bash
keylo recover               # what happened, and the ways back
keylo recover --new-vault   # a new, empty vault; the old file is kept aside
keylo sync                  # then bring your secrets back from your other devices
keylo restore FILE          # or from a backup
```

The keylo command and AI agents never make a new vault on their own. Until you choose one of the
ways back, they stop with a message that points here.

### Keylo's vault is missing

The vault file (`keylo.db`) is gone or empty, but Keylo knows a vault was there. This can happen
after a cleanup tool, a sync or backup app that moved files, or a restore of an older copy of your
user folder. First check the [data folder](/docs/reference/configuration/#data-folder): if you
moved `keylo.db` yourself, put it back. Otherwise, choose a way back above.

### Keylo's vault is damaged

The file is there, but Keylo can't read it. It might not be a vault anymore (a disk error, or a file
written over it), or its key inside is missing. "Couldn't open Keylo's vault" is often the same
problem. In a terminal, `keylo` adds "Keylo's vault file looks damaged. Run 'keylo recover'" under
the error. Keylo never replaces a damaged file. Restore from sync or a backup, or start a new vault.
The damaged file is kept, in case a support person can help.

### The vault was changed outside Keylo

Keylo checks the whole vault each time it opens. If rows were added, removed, changed or put back
from an older copy by something other than Keylo, it refuses to trust it. If you restored an old copy
of `keylo.db` on purpose, that's the cause: put the newer file back, or restore from sync or a backup.
If you didn't, treat it as a warning, restore from sync or a backup, and consider the
[panic button](/docs/panic-button/).

### The vault's key is missing

The vault is there, but the key that opens it is gone. On Windows that shows as "Couldn't open
Keylo's vault". On a Mac or Linux it's "Keylo's vault key is missing". On a phone, "This phone's key
for Keylo is missing" or "was invalidated". Keylo won't make a new key by itself, because a new key
can never open the old vault. A master passphrase or an emergency code doesn't help here: both sit
inside the operating system's protection, not beside it. Restore from sync or a backup, or start a new vault.

## Things that lose your vault's key

Your vault's key is kept by your computer account or your phone. These things can remove it, and
with it the vault:

- Resetting your Windows password from outside your account (by an administrator, or with a reset
  tool). Changing it yourself while signed in is fine.
- Removing your phone's screen lock or passcode.
- Adding a fingerprint or face while **Require biometrics** is on.
- Deleting Keylo's `keylo-master-key` item from the Keychain (Mac) or the keyring (Linux).
- Installing the operating system again, or moving to a new computer or phone without bringing
  your secrets.

:::tip[Keep a second copy]
Turn on [sync](/docs/sync/) with another device, or keep a [backup](/docs/import-export-backup/#backups)
somewhere other than this device. Either one makes every problem on this page easy to fix.
:::

Still stuck? See [Support](/support/).
