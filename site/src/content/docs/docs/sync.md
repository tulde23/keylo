---
title: Sync your devices
description: Keep the same secrets on your computers and phone, through a folder in your own cloud storage.
---

Sync is optional. When you turn it on, each device writes its own encrypted file into a folder you
choose, and reads the other devices' files. Keylo has no server: the folder lives in storage you
already use, and that service only ever sees encrypted files.

- **Computers only:** any synced folder works: Google Drive, iCloud Drive, OneDrive, Dropbox, a
  network share, or Syncthing.
- **With your phone:** use a folder in **Google Drive** (Android or iPhone) or **iCloud Drive**
  (iPhone), so the phone can reach it too.

:::caution
The linking code unlocks everything in the sync folder. Don't send it by email or chat, and don't
save it in the sync folder.
:::

## On your first computer

1. Open **Settings → Sync** and choose **Start syncing…**.
2. Pick a new, empty folder inside your synced storage, for example `G:\My Drive\Keylo`.
3. Give this device a name, and start.

From a terminal: `keylo sync create "G:\My Drive\Keylo"`.

## Add another computer

1. On the first computer, choose **Add a device…**, then **Show the code**. Keylo checks it's you
   first.
2. On the other computer, open **Settings → Sync → Join another device…**, choose the same folder
   (as it appears on that computer), and type the code.

From a terminal: `keylo sync code` on the first computer, then `keylo sync join FOLDER` on the other.

The joining computer keeps the secrets it already has. If both have a secret with the same name but
different contents, the joining computer's copy is kept as a [conflict](#when-two-devices-change-the-same-secret).

## Add your phone

1. On your computer, choose **Add a device…**, open the **QR code** tab and choose **Show the QR code**.
2. On your phone, open Keylo, then **Settings → Sync with your computer**.
3. Choose **Scan the QR code** and point the camera at your screen. You can also paste the linking
   code instead.
4. Choose the folder:
   - **Android:** tap **Choose in Google Drive…**, sign in with Google, allow Keylo to use your Drive,
     and pick the sync folder. Keylo marks the folder that holds its sync files.
   - **iPhone:** tap **Choose in Files…**, then pick the folder in iCloud Drive, or in Google Drive (install
     the Google Drive app first so it shows up in Files).
5. Give the phone a name and choose **Join**.

On Android, Keylo talks to Google Drive directly, and only uses its access to read and write Keylo's
files in the folder you picked. See [Privacy](/privacy/).

## When it syncs

- **Desktop:** every 30 seconds while Keylo is unlocked, and within seconds when another device's
  file changes. **Sync now** (or `keylo sync`) syncs at once.
- **Phone:** when you unlock, when Keylo comes back on screen, and while it's open. It doesn't sync
  in the background.
- Keylo never syncs while locked.

## The sync status

The desktop app's footer shows the sync status, such as **Synced 2 min ago**, **Syncing…**,
**Sync held** or **Sync failed**. Click it to open **Settings → Sync**. `keylo sync status` shows the
folder, the devices and the last result.

## What syncs

**Syncs:** every secret with its value and details, linked secrets (the link, not the other vault's
values), moves and renames, custom types, folders with their icons, colors, descriptions and rules,
and uploaded icons.

**Doesn't sync:** access keys and what they cover, the activity log, settings, pins and recent
secrets. These belong to each device, so an agent's key on one computer does nothing on another.

A change to a secret's or folder's [rules](/docs/egress-and-command-rules/) made on another device
doesn't take effect on this one until you approve it here. Until then, that secret can't be used by
agents. See [Signed policy](/docs/security/signed-policy/).

## When two devices change the same secret

The newest change wins on every device, and the other version is kept. The desktop app shows a
banner, **Resolve**, that opens **Resolve sync conflicts**. For each secret you can keep the current
version, use the other device's, compare the values, or keep both under separate names. Nothing is
lost without you choosing.

## When many secrets are deleted at once

Deleting a secret deletes it on every device. But a sync that would delete more than half of your
secrets (and more than five) is **held**, because that's what a reset or broken device looks like.
The app says how many secrets were deleted on this device and aren't synced, and offers:

- **Review and delete everywhere…**: check the list and confirm, and they're deleted on every
  device. Keylo saves a backup of them first.
- **Restore them**: bring them back on this device from the sync folder.

The phone shows the same choices. From a terminal: `keylo sync --delete-missing` or
`keylo sync --restore-missing`.

## Removing a device

- **Stop syncing here…** (or `keylo sync leave`) stops syncing on this device. Its secrets stay.
- `keylo sync forget DEVICE` removes another device's file from the folder.

Forgetting a device doesn't take back its code. To lock out a device you no longer trust, stop
syncing everywhere and start a new sync folder, which makes a new code.

## Limits

- **Trust is all or nothing.** Every device with the code can read and change every synced secret.
- **Sync is for one person.** It isn't for sharing secrets with other people.
- How sync is encrypted is in [Encryption at rest](/docs/security/encryption/#sync).
