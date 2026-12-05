---
title: The desktop app
description: A tour of the Keylo app on Windows, macOS and Linux.
---

![The Keylo app's Home page: a search box, pinned folders and secrets, and recent secrets](../../../assets/screens/desktop-home.png)

Open **Keylo** from the Start menu, Applications or your desktop's app menu. Only one copy runs at a
time.

## Unlocking

Keylo opens locked. Choose **Unlock** (or press Enter) for your identity check. Keylo locks again
when your screen locks, and when your session ends.

## The top bar

- **Home**: search and browse your secrets.
- **Activity**: the activity log of every use and change.
- **Agents**: connect AI apps, manage access keys and sandboxes. See
  [Connect your AI apps](/docs/connect-agents/).
- **Security**: your security score and what's behind it.
- On the right: the command palette (**Ctrl+K**, or **⌘K** on a Mac), **New**, **Import** (files, a
  folder, or items from another vault), **Lock** (**Ctrl+L**) and **Settings**.

## Home

Type to search names, folders, usernames, notes and other non-secret fields. Values are never
searched. Your folders are listed beside the search, with your pinned folders and secrets and your
recent secrets below.

With a folder open, **New** files the new secret in that folder; you can still change it.

Choose a secret to open its details. From there you can:

- copy the main value or any field (the clipboard clears itself after 30 seconds);
- show values, edit, pin, move, push to another vault, or delete;
- copy ready-made `keylo run` commands under **Use it in a command**.

## The footer

The footer shows how many secrets and folders you have, how many were used today, and the
[sync status](/docs/sync/#the-sync-status). On the right are the version (opens **About**) and your
security score (opens **Security**).

## Activity

The **Activity** page lists every use of a secret and every change to your vault. Filter it by:

- **All**, **Uses** or **Changes**;
- who: **Everyone**, **You**, **Agents** or **Approved**;
- an app or key, an action, and a time range;

and group it by day, secret, who or program.

## Security

The **Security** page gives a score from 0 to 100 and the settings behind it, each with a
**Learn more** explanation. A lower score means a wider attack surface, not a mistake: many choices
are a fair trade between safety and convenience. `keylo audit` shows the same score in a terminal.

## Settings

| Tab | What's there |
|---|---|
| General | When to check it's you, session length, clipboard timeout, how long to keep the activity log, the master passphrase |
| Appearance | Color theme; light, dark or match your system |
| Access keys | Keys that let agents use secrets |
| Secret types | Your own types, and icons and colors for built-in ones |
| Vault providers | 1Password and AWS settings, and AWS environments |
| Sync | [Sync your devices](/docs/sync/) |
| Headless access | Secrets and folders you publish for servers, WSL, containers and SSH sessions. See [Servers, WSL and containers](/docs/servers-and-containers/) |
| Backup & import | Backups, and importing or exporting passwords |
| Diagnostics | Keylo's own error log (never values) |
| Help | How Keylo works, and a link to these docs |
| About | Version, updates and where your data is |

## Keyboard

- **Ctrl+N** (**⌘N**): new secret.
- **Ctrl+K** (**⌘K**): command palette and search.
- **Ctrl+L** (**⌘L**): lock.
- **Esc**: close a panel or dialog.
