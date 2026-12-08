---
title: Sync your devices
description: Keep the same secrets on your computers, phones and tablets, through a folder in your own cloud storage.
---

Sync is optional. When you turn it on, each device writes its own encrypted file into a folder you
choose, and reads the other devices' files. Keylo has no server: the folder lives in storage you
already use, and that service only ever sees encrypted files.

- **Computers only:** any synced folder works: Google Drive, iCloud Drive, OneDrive, Dropbox, a
  network share, or Syncthing.
- **With a phone or tablet:** use a folder in **Google Drive** (Android, iPhone or iPad) or **iCloud Drive**
  (iPhone), so the device can reach it too.

<figure class="diagram" data-diagram="sync">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="Each device writes its own encrypted file into a folder in your cloud storage and reads the others. The storage service only sees encrypted files. The linking code is the sync key; you move it between devices yourself, by QR code or typing.">
<defs><marker id="sync-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="sync-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="sync-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="270" y="90" width="280" height="120" rx="10" fill="#14121B" stroke="#2A2635" stroke-width="1"/>
<text x="410" y="130" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Sync folder</text>
<text x="410" y="147" font-size="11.5" fill="#B8B2C8" text-anchor="middle">in Google Drive, iCloud Drive…</text>
<text x="410" y="164" font-size="11.5" fill="#B8B2C8" text-anchor="middle">keylo-sync.json</text>
<text x="410" y="180" font-size="11.5" fill="#B8B2C8" text-anchor="middle">devices/&lt;id&gt;.keylo-sync (one each)</text>
<rect x="20" y="20" width="190" height="60" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="115" y="46" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Windows PC</text>
<text x="115" y="64" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes devices/pc…</text>
<rect x="20" y="210" width="190" height="60" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="115" y="236" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Mac</text>
<text x="115" y="254" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes devices/mac…</text>
<rect x="610" y="110" width="190" height="80" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="705" y="138" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Phone or tablet</text>
<text x="705" y="155" font-size="11.5" fill="#B8B2C8" text-anchor="middle">writes its own file;</text>
<text x="705" y="172" font-size="11.5" fill="#B8B2C8" text-anchor="middle">reads the others</text>
<path d="M212,56 L266,110" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="250" y="62" font-size="12" fill="#D0CBDD" text-anchor="start" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M212,236 L266,196" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="240" y="236" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M606,150 L554,150" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#sync-a)"/>
<text x="580" y="142" font-size="12" fill="#D0CBDD" text-anchor="middle" stroke="#17151F" stroke-width="4" paint-order="stroke">write</text>
<path d="M266,128 L214,72" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#sync-m)"/>
<path d="M266,180 L214,222" fill="none" stroke="#8C869B" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#sync-m)"/>
<text x="410" y="236" font-size="12" fill="#B8B2C8" text-anchor="middle">The service sees only encrypted files:</text>
<text x="410" y="254" font-size="12" fill="#B8B2C8" text-anchor="middle">AES-256-GCM under the sync key.</text>
<text x="610" y="230" font-size="12" fill="#B8B2C8" text-anchor="start">The linking code is that key.</text>
<text x="610" y="248" font-size="12" fill="#B8B2C8" text-anchor="start">You carry it: QR code or typed.</text>
</svg>
<figcaption>No Keylo server is involved. Solid arrows write a device&#x27;s own file; dashed arrows read the others.</figcaption>
</figure>

:::caution
The linking code unlocks everything in the sync folder. Don't send it by email or chat, and don't
save it in the sync folder.
:::

## On your first computer

1. Open **Settings → Sync** and choose **Start syncing**.
2. Pick a new, empty folder inside your synced storage, for example `G:\My Drive\Keylo`.
3. Give this device a name, and start.

From a terminal: `keylo sync create "G:\My Drive\Keylo"`.

## Add another computer

1. On the first computer, choose **Add a device**, then **Show the code**. Keylo checks it's you
   first, then shows a QR code and the code to type, side by side.
2. On the other computer, open **Settings → Sync → Join another device**, choose the same folder
   (as it appears on that computer), and type the code.

From a terminal: `keylo sync code` on the first computer, then `keylo sync join FOLDER` on the other.

The joining computer keeps the secrets it already has. If both have a secret with the same name but
different contents, the joining computer's copy is kept as a [conflict](#when-two-devices-change-the-same-secret).

## Add a phone or tablet

1. On your computer, choose **Add a device**, then **Show the code**.
2. On your phone or tablet, open Keylo, then **Settings → Sync with your computer**.
3. Choose **Scan the QR code** and point the camera at your screen. You can also paste the linking
   code instead.
4. Choose the folder:
   - **Android:** tap **Choose in Google Drive…**, sign in with Google, allow Keylo to use your Drive,
     and pick the sync folder. Keylo marks the folder that holds its sync files.
   - **iPhone:** tap **Choose in Files…**, then pick the folder in iCloud Drive, or in Google Drive (install
     the Google Drive app first so it shows up in Files).
5. Give the device a name and choose **Join**.

On Android, Keylo talks to Google Drive directly, and only uses its access to read and write Keylo's
files in the folder you picked. See [Privacy](/privacy/).

## When it syncs

- **Desktop:** every 30 seconds while Keylo is unlocked, and within seconds when another device's
  file changes. **Sync now** (or `keylo sync`) syncs at once.
- **Mobile:** when you unlock, when Keylo comes back on screen, and while it's open. It doesn't sync
  in the background.
- Keylo never syncs while locked.

## The sync status

The desktop app's footer shows the sync status, such as **Synced 2 min ago**, **Syncing…**,
**Sync held** or **Sync failed**. Click it to open **Settings → Sync**. `keylo sync status` shows the
folder, the devices and the last result.

## What syncs

**Syncs:** every secret with its value and details, moves and renames, custom types, folders with
their icons, colors, descriptions and rules, and uploaded icons. Whether a secret or folder is
[app only](/docs/app-only/) syncs too.

**Doesn't sync:** access keys and what they cover, the activity log, settings, pins and recent
secrets. These belong to each device, so an agent's key on one computer does nothing on another.
[Linked secrets](/docs/linked-vaults/) don't sync either. Each one stays on the device where you
made it, because another device may not have that vault's tool or be signed in to it.

Earlier versions of Keylo synced links. After you update, each device removes the links it got from
another device the first time it syncs. The device that made a link keeps it.

A change to a secret's or folder's [rules](/docs/egress-and-command-rules/) that you made in Keylo
on another device applies here as it arrives. You approved it there, so you aren't asked again. Only
a change made outside Keylo, such as someone editing Keylo's files by hand, waits for your review, and
it's never sent to your other devices. See [Signed policy](/docs/security/signed-policy/#sync).

## When two devices change the same secret

If two devices change different things before they sync, Keylo merges them. For example, a new value
on one device and new notes on the other both stay, and so do a login's username changed on one and
its password on the other. Folders and types merge the same way: an icon changed on one device and a
new folder made on another both stay.

If both devices change the same field in different ways, the newest change wins on every device. For
a secret, the other version is kept. The desktop app shows a banner, **Resolve**, that opens **Resolve sync conflicts**. For each secret you can keep the current
version, use the other device's, compare the values, or keep both under separate names. Nothing is
lost without you choosing.

The mobile app shows a banner too, and **Settings → Sync conflicts**. For each secret, choose
**Keep this** on the version you want. See [The mobile app](/docs/mobile-app/#when-a-secret-changed-in-two-places).

## When many secrets are deleted at once

Deleting a secret deletes it on every device. But a sync that would delete more than half of your
secrets (and more than five) is **held**, because that's what a reset or broken device looks like.
The app says how many secrets were deleted on this device and aren't synced, and offers:

- **Review and delete everywhere…**: check the list and confirm, and they're deleted on every
  device. Keylo saves a backup of them first.
- **Restore them**: bring them back on this device from the sync folder.

The mobile app shows the same choices. From a terminal: `keylo sync --delete-missing` or
`keylo sync --restore-missing`.

## Removing a device

- **Stop syncing…**, at the bottom of **Settings → Sync** (or `keylo sync leave`), stops syncing on this device. Its secrets stay.
- The trash button on another device's card (or `keylo sync forget DEVICE`) removes its file from the folder.

Forgetting a device doesn't take back its code. To lock out a device you no longer trust, stop
syncing everywhere and start a new sync folder, which makes a new code.

## Limits

- **Trust is all or nothing.** Every device with the code can read and change every synced secret.
- **Sync is for one person.** It isn't for sharing secrets with other people.
- How sync is encrypted is in [Encryption at rest](/docs/security/encryption/#sync).
