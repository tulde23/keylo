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
| A secret is refused for a command or site | It has [egress or command rules](/docs/egress-and-command-rules/) that don't include it. Widen them, or use the allowed program on its own (no pipes or `&&`). |
| "Keylo's settings were changed outside Keylo" | Something edited Keylo's files directly on this device. (Changes you make in Keylo on your other devices don't cause this.) The last approved version is in effect. Run `keylo policy review NAME`, or choose **Review** in the app, then accept or discard the change. See [Signed policy](/docs/security/signed-policy/). |
| Sync says **Sync held** | Many secrets were deleted on one device. Choose **Review and delete everywhere…** or **Restore them**. See [Sync](/docs/sync/#when-many-secrets-are-deleted-at-once). |
| A synced secret has a conflict | Choose **Resolve** on the banner and pick a version. |
| The mobile app says Google Drive sign-in isn't set up | This build of the mobile app can't use Google Drive yet. On iPhone, choose the folder in Files instead. |
| The mobile app won't unlock | Keylo needs a screen lock. Set a PIN, pattern, password or passcode in your device's settings. |
| Android: the Unlock button keeps spinning | Update Keylo. Older versions could wait for a fingerprint prompt that Android never showed after the app came back from the background. Now Keylo asks only when it's on screen, and a tap on **Unlock** always asks again. |
| "1Password CLI (op) isn't installed" or "isn't signed in" | Install `op`, then turn on **Integrate with 1Password CLI** in the 1Password app. |
| AWS: "no region chosen" | Pass `--region`, set one (`keylo provider set aws region …`), or give your profile a region. |
| AWS: credentials expired | `aws sso login --profile NAME`. |
| "Keylo's vault is locked" | Open the app and unlock it, or run `keylo unlock`. For unattended use, set `KEYLO_PASSPHRASE_FILE`. |
| Linux: the keyring isn't available | Use Keylo from your desktop session, unlock the keyring, or switch to the vault file with `KEYLO_STORE=file`. |
| macOS: `keylo: command not found` | In Keylo, choose **Settings → Command line → Install the keylo command**, then open a new Terminal window. If you installed with Homebrew, run `brew link` or reinstall the cask. |
| macOS: "keylo-mac isn't installed" | Run `keylo` from inside Keylo.app (or the link to it), not a copy elsewhere. |
| macOS keeps asking for keychain access | Choose **Always Allow**. |
| Copying fails on Linux | Install `wl-clipboard` (Wayland) or `xclip` (X11). Without a desktop there's no clipboard: use `keylo get`. |

Still stuck? See [Support](/support/).
