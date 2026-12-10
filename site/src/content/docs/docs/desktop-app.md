---
title: The desktop app
description: A tour of the Keylo app on Windows, macOS and Linux.
---

![The Keylo app's Home page: the folder list on the left, and a search box in the middle](../../../assets/screens/desktop-home.png)

Open **Keylo** from the Start menu, Applications or your desktop's app menu. Only one copy runs at a
time.

## Unlocking

Keylo opens locked. Choose **Unlock** (or press Enter) for your identity check. Keylo locks again
when your screen locks, and when your session ends.

## The top bar

- **Home**: search and browse your secrets.
- **Agents**: connect AI apps, manage their access keys and sandboxes, and see or stop the Keylo
  programs running on this computer. See [Connect your AI apps](/docs/connect-agents/).
- **Apps**: programs that sign in with your passwords and one-time codes, such as a trading tool.
  They show up as icons on a desktop: double-click one to start it (no prompt: the click is your
  approval), and the dock shows what's running. Keylo starts them with only the secrets you pick. See [Apps Keylo starts](/docs/launch-apps/).
- **Security**: your security score, a password check, duplicates to tidy up, the activity log and a
  password generator.
- The **ⓘ** beside a page or section title says what it's for, with a link to its guide here.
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

## Security

The **Security** page has six sections, listed down the left side. Score, Setup, Passwords and Doctor show a badge with what needs attention.

- **Score**: a score from 0 to 100, what helps it, and what to fix first. A lower score means a
  wider attack surface, not a mistake: many choices are a fair trade between safety and convenience.
  `keylo audit` shows the same score in a terminal.
- **Setup**: each setting behind the score, with a **Learn more** explanation.
- **Passwords**: checks every saved password for weak, reused and old ones (not changed in over a
  year), and lists logins without one-time codes, ID documents agents can reach, and secrets agents
  can use with no limits. It runs on this device and sends nothing anywhere. It asks for your
  identity check first, because it reads every password.
- **Doctor**: finds secrets saved more than once, out-of-date copies, and look-alikes that are
  different accounts, and helps you combine or rename them. See [Doctor](/docs/doctor/).
- **Activity**: every use of a secret and every change to your vault. Filter it by **All**,
  **Uses** or **Changes**; by who (**Everyone**, **You**, **Agents** or **Approved**); by app or key,
  action and time range. Group it by day, secret, who or program. It updates by itself every few
  seconds while it's open. The refresh button next to the title updates it now.
  - If you [sync](/docs/sync/#shared-activity), choose **This device** or **All devices**. All devices
    adds what your other devices shared, each entry marked with the device it came from. Entries
    from a device you removed stay, marked **(removed)**. Your other devices' activity arrives when
    this device syncs. Until another device has shared something, All devices says so. Phones share
    only the changes made on them.
  - A warning at the top flags a burst of reads (30 or more within 10 minutes) or reads at an hour
    another device doesn't usually use secrets, in the past week.
  - Another device's access keys can't be revoked from here. Do that on that device.
- **Tools**: make a random password or passphrase.
- **Panic button**: for when you think an account, a device or your vault was exposed. It cuts off
  access, removes your other devices, replaces the vault key and lists the passwords to change. See
  [Panic button](/docs/panic-button/).

### The Score page

- **Right now** shows whether Keylo is unlocked and when it locks again, how many agents are
  connected (with their icons), when this device last synced and with how many devices, and how
  your rules are signed. **Lock now** locks Keylo right away.
- **The ring** shows your score and its band. The line under it says what you reach by fixing the
  items below.
- **Fix these first** lists what lowers your score the most, with the points each one adds. Click
  one to open a panel on the right. It says what Keylo found, why it matters and how to fix it.
  Where it can, one button fixes it, such as **Use 15 minutes** for a long unlock window or **Limit**
  for an agent key that can use everything. Otherwise the button takes you to the right setting.
  **Learn more** explains the topic, and **Related activity** shows recent uses that show the risk,
  such as what a broad key used. **Open in Activity** shows the full log.
- **What's protecting you** lists what's already set up well. A check mark means it's a strength. A
  dash means it's fine but optional, like a master passphrase.

## Settings

| Tab | What's there |
|---|---|
| General | The master passphrase and what it does to your score, when to check it's you, session length, how long changes from the keylo command go through without asking, clipboard timeout, how long to keep the activity log, and **Keep activity on this device** (don't [share it with your other devices](/docs/sync/#shared-activity)) |
| Appearance | Light, dark or match your system, and one of ten color themes |
| Access keys | Keys that let agents use secrets, and how keys work |
| Secret types | Your own types, icons and colors for built-in ones, and which types are [app only](/docs/app-only/) |
| Vault providers | Connect 1Password or AWS, and set up AWS environments |
| Sync | [Sync your devices](/docs/sync/) |
| Headless access | Secrets and folders you publish for servers, WSL, containers and SSH sessions. See [Servers, WSL and containers](/docs/servers-and-containers/) |
| Command line (macOS) | Whether the `keylo` command is on your PATH, and **Install the keylo command** or **Remove**. See [Install](/docs/install/#macos) |
| Backup & import | Backups, and importing or exporting passwords |
| Diagnostics | Keylo's own error log (never values), with a summary of the last 24 hours, search and filters |
| Help | How Keylo works, in short topics that link to the right setting |
| About | Version, updates, build details and where your data is |

Changing when Keylo checks it's you always asks for your identity check first, even if it's set to
never ask.

## Keyboard

- **Ctrl+N** (**⌘N**): new secret.
- **Ctrl+K** (**⌘K**): command palette and search.
- **Ctrl+L** (**⌘L**): lock.
- **F5** or **Ctrl+R** (**⌘R**): refresh the screen. Keylo also picks up changes by itself, such as
  when you come back to its window or a sync finishes.
- **Esc**: close a panel or dialog.
