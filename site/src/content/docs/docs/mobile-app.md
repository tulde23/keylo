---
title: The mobile app
description: Keylo Vault for Android and iPhone. Your secrets on your phone or tablet, behind your fingerprint or face.
---

**Keylo Vault** is Keylo for your phone and tablet. It keeps your logins, keys, cards, notes and one-time codes
in an encrypted vault on the device, and can [sync with Keylo on your computer](/docs/sync/).

:::note[Availability]
The Android app is in testing on Google Play. The iPhone app is coming soon.
:::

<div class="phone-shots">

![The mobile app's list: secrets in folders, with folder chips above](../../../assets/screens/phone-list.png)

![A login open in the mobile app: its password hidden, and the current one-time code with a countdown](../../../assets/screens/phone-detail.png)

</div>

## Getting started

1. Open Keylo and choose **Create my vault**.
2. Confirm with your fingerprint, face or screen lock.

Your phone or tablet needs a screen lock (a PIN, pattern, password or passcode). Keylo keeps its key behind it,
so it won't open without one. If you don't have one, Keylo shows you how to set it up.

## What you can do

- **Add secrets** with **+**. Pick a type (Login, API key, Credit card and the rest), a name, an
  optional folder, the fields and notes.
- **Search** names, folders, usernames and other non-secret fields. Values are never searched. Tap a
  folder above the list to show only its secrets.
- **Open a secret** to see its fields. Secret fields stay hidden until you choose **Reveal**.
- **Copy** a field. A copied password or code is removed from the clipboard after 30 seconds, if
  it's still there, and never goes to your other devices.
- **One-time codes**: a login with a one-time code shows the current code and a countdown.
- **Edit** or **Delete** a secret.

Secrets show the same icons and colors as on your computer: a secret's own, or else its folder's
(see [Organize your vault](/docs/organize/)), or else its type's. Pictures you upload as icons on
your computer arrive with [sync](/docs/sync/). You set icons and colors in the desktop app.

## Locking

Keylo is always locked when it starts. It locks again when it leaves the screen for longer than
you chose in **Settings → Lock Keylo**: immediately, or after 1, 5 or 15 minutes (1 minute by
default). **Lock now** in Settings locks it at once.

## How it protects your secrets

- The vault's key is kept in the device's secure hardware: the **Android Keystore** (hardware-backed)
  or the iPhone's **Secure Enclave**. It's released only after your fingerprint, face or screen lock.
- Secret values are encrypted with AES-256-GCM. A secret's name, folder, type, username and other
  non-secret fields are stored unencrypted inside the app's private storage, so the app can list them.
- The vault isn't included in device backups. To move to a new device, use [sync](/docs/sync/).
- Keylo keeps an activity log of changes made on mobile, as on your computer.

## Settings

| Setting | What it does |
|---|---|
| Lock Keylo | How long Keylo can be off screen before it locks |
| Clear copied values | 15 seconds, 30 seconds (the default), 1 minute or 2 minutes |
| Theme | The desktop app's color themes: Quiet violet (the default), Graphite, Ocean, Evergreen or Ember |
| Light or dark | Match your device (the default), light or dark |
| Sync with your computer | Turn on [sync](/docs/sync/) |
| Vault key | Shows where the key is kept on this device |

## What the mobile app doesn't do (yet)

- It doesn't work with AI agents. Agents use Keylo on your computer.
- It has no access keys, linked vaults, import or backups. Use the desktop app for those.
